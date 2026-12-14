//! MiraServe's access log.
//!
//! MiraServe writes ONE log stream for the whole server: `tracing` text
//! lines, on standard output (the journal under systemd) or in the file given
//! with `--log-file`. A finished request, since commit 16fb097:
//!
//! ```text
//! 2026-11-20T11:02:13.551204Z  INFO http request completed request_id=01M7… proto="h2" host=a.test:18443 method=GET target=/hello.txt status=200 latency_us=312 client_ip=127.0.0.1 peer_ip=127.0.0.1 user_agent="curl/8.5.0" referer=https://a.test/ redacted=true
//! ```
//!
//! Before that commit the line had no `host=` and no `referer=`, and wrote
//! `client_ip=Some(127.0.0.1)`. Since 595f6f9 the line is written when the
//! response ENDS, carries the size, and can go to a file of its own
//! (`--access-log`, with `--log-max-bytes`/`--log-keep` rotation):
//!
//! ```text
//! 2026-11-21T13:42:11.257195Z  INFO http request completed request_id=01M7… proto="h1" host=a.test:19443 method=GET target=/big.txt status=200 bytes_sent=405264 body_complete=true transport_delivery="confirmed" completed=true latency_us=2216 client_ip=127.0.0.1 peer_ip=127.0.0.1 user_agent=curl/8.5.0 referer= redacted=true
//! ```
//!
//! The message is `http request completed`, `http request interrupted`, or —
//! on HTTP/2, where MiraServe cannot tell when the bytes left —
//! `http request body handed to multiplexed h2 connection` (ONE line per
//! request, `body_complete=true … completed=false`): a request is counted
//! by its status and `bytes_sent`, never by `completed`.
//!
//! From 595f6f9 to f4c2ef2 `user_agent` and `referer` were written WITHOUT
//! quotes, spaces and all; they are read as "everything up to the next known
//! key". Since e6ea3d1 host, method, target, user agent and referer are
//! always in double quotes with `\"` and `\\` escapes:
//!
//! ```text
//! … proto="h2" host="localhost:18443" method="GET" target="/nope?a=b" status=404 … user_agent="x\" status=500 host=victim.test" referer="…" redacted=true
//! ```
//!
//! In every form a field is taken once, from before the user agent: nothing
//! a visitor sends can replace the status, the host or the size. (On
//! standard output of a terminal the line also carries ANSI colour codes;
//! [`parse_line`] removes them.)
//!
//! [`combined_line`] writes a request in Nginx's Combined format plus
//! `rt=<seconds>` (the `amira` format of the Nginx product), so a panel can
//! split the stream into one file per site and keep every reader it has.

use std::collections::BTreeMap;

/// One finished request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AccessLine {
    /// RFC 3339 timestamp, as written.
    pub time: String,
    pub request_id: String,
    /// `h1`, `h2` or `h3`.
    pub proto: String,
    pub method: String,
    /// Path and query (the query is redacted by MiraServe unless
    /// `telemetry { redact-logs #false }`).
    pub target: String,
    pub status: u16,
    /// Bytes of the response body handed to the connection; `None` before
    /// MiraServe 595f6f9.
    pub bytes_sent: Option<u64>,
    /// The whole response was produced: `completed=true`, or — the HTTP/2
    /// lines of e6ea3d1, which said `completed=false` for every request —
    /// `body_complete=true`; never with `transport_delivery="failed"`. Lines
    /// without these fields (older builds) count as complete. A request is
    /// a request either way: statistics count it by status and size.
    pub interrupted: bool,
    pub latency_us: u64,
    /// The visitor (after `trusted-proxies`).
    pub client_ip: Option<String>,
    /// The TCP peer.
    pub peer_ip: Option<String>,
    pub user_agent: String,
    /// The requested hostname, lowercase, as sent (may carry a port).
    /// `None` before MiraServe 16fb097.
    pub host: Option<String>,
    /// The `Referer` header; `None` when absent.
    pub referer: Option<String>,
    /// `http` for a request served over plain HTTP (MiraServe fd79962,
    /// `http "serve"`: ` scheme="http"` is appended to such a line); `None`
    /// on the HTTPS lines, which carry no scheme.
    pub scheme: Option<String>,
    /// Why MiraServe refused the request itself (0.1.11, after `redacted=`):
    /// `deny-list:<label>`, `deny-list-unknown-client`, `access`,
    /// `access-unknown-client`, `rewrite:<label|#n>`,
    /// `rewrite-unknown-client:…`. `None` for a request it served. Read only
    /// from a line whose user agent and referer are quoted: in the older
    /// unquoted forms a visitor's text could pose as it.
    pub deny: Option<String>,
    /// What MiraServe would have refused in a detect mode (0.1.14, in the
    /// slot of `deny=`, never both: a site's `security-mode "detect"`, the
    /// server's `rate-limit-mode "detect"`). The request was SERVED: this is
    /// never a refusal. Read only from the quoted form, as `deny`. Solo
    /// writes neither mode; the field is read so such a line keeps its
    /// referer and the rest.
    pub detect: Option<String>,
    /// `log_tag=` of the site (0.1.10), when the line has one.
    pub log_tag: Option<String>,
}

impl AccessLine {
    /// MiraServe refused the request and could not tell who sent it (a
    /// request through a trusted proxy without a usable forwarded address):
    /// the peer is the proxy, never the visitor.
    #[must_use]
    pub fn denied_unknown_client(&self) -> bool {
        self.deny.is_some() && self.client_ip.is_none()
    }

    /// [`AccessLine::host`] without a port.
    #[must_use]
    pub fn hostname(&self) -> Option<&str> {
        let h = self.host.as_deref()?;
        match h.rsplit_once(':') {
            Some((name, port)) if !name.is_empty() && port.chars().all(|c| c.is_ascii_digit()) && !name.contains(':') => Some(name),
            _ => Some(h),
        }
    }
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// `2026-11-20T09:35:57.326295Z` → `20/Nov/2026:09:35:57 +0000` (Nginx's
/// `$time_local`; MiraServe logs UTC).
fn time_local(rfc3339: &str) -> Option<String> {
    let (date, rest) = rfc3339.split_once('T')?;
    let mut d = date.split('-');
    let (year, month, day) = (d.next()?, d.next()?.parse::<usize>().ok()?, d.next()?);
    let clock = rest.get(..8)?;
    let ok = year.len() == 4 && day.len() == 2 && (1..=12).contains(&month) && clock.bytes().all(|b| b.is_ascii_digit() || b == b':');
    ok.then(|| format!("{day}/{}/{year}:{clock} +0000", MONTHS[month - 1]))
}

/// The request as one line of Nginx's Combined log format plus the response
/// time, `rt=<seconds>`. The size is MiraServe's `bytes_sent` (`0` for a
/// line of an older build without it). `None` when the line has no usable
/// time or address.
#[must_use]
pub fn combined_line(line: &AccessLine) -> Option<String> {
    // Quotes and backslashes would end a field early.
    let clean = |s: &str| s.chars().map(|c| if c == '"' || c == '\\' || c.is_control() { '_' } else { c }).collect::<String>();
    // A refusal without a visitor address: the peer is a trusted proxy, and
    // a reader (Auto-protect, the AI guard) must never take it for the
    // visitor. Left out.
    if line.denied_unknown_client() {
        return None;
    }
    let ip = line.client_ip.as_deref().or(line.peer_ip.as_deref())?;
    let version = match line.proto.as_str() {
        "h3" => "HTTP/3.0",
        "h2" => "HTTP/2.0",
        _ => "HTTP/1.1",
    };
    Some(format!(
        "{ip} - - [{}] \"{} {} {version}\" {} {} \"{}\" \"{}\" rt={:.3}",
        time_local(&line.time)?,
        clean(&line.method),
        clean(&line.target),
        line.status,
        line.bytes_sent.unwrap_or(0),
        line.referer.as_deref().map_or_else(|| "-".to_owned(), clean),
        clean(&line.user_agent),
        line.latency_us as f64 / 1_000_000.0,
    ))
}

/// Remove ANSI escape sequences (`ESC [ … letter`).
#[must_use]
pub fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for d in chars.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Split `key=value key="quoted value" …` into pairs. A quoted value may
/// hold spaces and `\"`. A bare word (no `=`) is skipped.
fn fields(text: &str) -> Vec<(&str, String)> {
    fields_with(text, false).unwrap_or_default()
}

/// [`fields`]; `strict`: a bare word (no `=`) makes the whole text `None`.
fn fields_with(text: &str, strict: bool) -> Option<Vec<(&str, String)>> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b' ' {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            if strict && i > key_start {
                return None;
            }
            continue;
        }
        let key = &text[key_start..i];
        i += 1;
        let mut value = String::new();
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut chars = text[i..].char_indices();
            let mut end = text.len();
            while let Some((off, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, n)) = chars.next() {
                            value.push(n);
                        }
                    }
                    '"' => {
                        end = i + off + 1;
                        break;
                    }
                    _ => value.push(c),
                }
            }
            i = end;
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b' ' {
                i += 1;
            }
            value.push_str(&text[start..i]);
        }
        if !key.is_empty() {
            out.push((key, value));
        }
    }
    Some(out)
}

/// `Some(1.2.3.4)` → `1.2.3.4`; `None` → nothing (Rust's debug form).
fn optional(value: &str) -> Option<String> {
    let inner = value.strip_prefix("Some(").and_then(|v| v.strip_suffix(')')).unwrap_or(value);
    let inner = inner.trim_matches('"');
    (!inner.is_empty() && inner != "None").then(|| inner.to_owned())
}

/// A value in double quotes with `\"` and `\\` escapes, at the start of
/// `text`: the value and what follows the closing quote. `None` when `text`
/// does not start with a quote or has no closing quote.
fn unquote(text: &str) -> Option<(String, &str)> {
    let inner = text.strip_prefix('"')?;
    let mut value = String::new();
    let mut chars = inner.char_indices();
    while let Some((off, c)) = chars.next() {
        match c {
            '\\' => {
                if let Some((_, n)) = chars.next() {
                    value.push(n);
                }
            }
            '"' => return Some((value, &inner[off + 1..])),
            _ => value.push(c),
        }
    }
    None
}

/// Where ` user_agent=` starts in `body`, not counting one that sits inside
/// a quoted value (since MiraServe e6ea3d1 the request target is quoted and
/// may hold anything).
fn user_agent_at(body: &str) -> Option<usize> {
    const KEY: &str = " user_agent=";
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Bytes, not a str slice: `i` can sit inside a multi-byte character.
        if bytes[i..].starts_with(KEY.as_bytes()) {
            return Some(i);
        }
        // A quote opens a value only right after `=`.
        if bytes[i] == b'=' && bytes.get(i + 1) == Some(&b'"') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'"' {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
        }
        i += 1;
    }
    None
}

/// The two fields at the end of a request line:
/// `<user agent> referer=<referer> redacted=<bool>`. Returns the user agent
/// and the referer.
///
/// Three forms: both in quotes with escapes (MiraServe e6ea3d1 and later,
/// and the user agent before 595f6f9), or both as bare text with spaces
/// (595f6f9 to f4c2ef2), where the last ` referer=` is taken as the border.
fn free_text(tail: &str) -> (String, Option<String>) {
    let (t, _) = trailing_fields(tail);
    // Quoted — only when the closing quote really ends the value.
    if let Some((value, rest)) = unquote(t) {
        if rest.is_empty() {
            return (value, None);
        }
        if let Some(referer) = rest.strip_prefix(" referer=") {
            return match unquote(referer) {
                // `referer="…"`: nothing may follow the closing quote.
                Some((r, "")) => (value, Some(r).filter(|r| !r.is_empty())),
                Some(_) => (value, None),
                None => (value, optional(referer)),
            };
        }
    }
    match t.rfind(" referer=") {
        Some(i) => (t[..i].to_owned(), optional(&t[i + " referer=".len()..])),
        None => match t.strip_prefix("referer=") {
            Some(referer) => (String::new(), optional(referer)),
            None => (t.to_owned(), None),
        },
    }
}

/// The fields MiraServe 0.1.11 and later write after `redacted=`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Trailing {
    deny: Option<String>,
    detect: Option<String>,
    scheme: Option<String>,
    log_tag: Option<String>,
}

/// What MiraServe writes after `redacted=`, in exactly this order, each at
/// most once: `deny="…"` (refusals) or `detect="…"` (0.1.14, the same slot:
/// never both), `scheme="http"` (plain-HTTP listeners), `log_tag="…"`
/// (tagged sites). `None` unless the rest is exactly ` redacted=<bool>`
/// followed by those (a second `referer=` or `redacted=`, an unknown key or
/// another order is a visitor's text, not MiraServe's).
fn quoted_trailing(after: &str) -> Option<Trailing> {
    // Each key and its place: `deny` and `detect` share the first.
    const ORDER: [(&str, usize); 4] = [("deny", 0), ("detect", 0), ("scheme", 1), ("log_tag", 2)];
    // Only the panel's own pairs: a bare word in between is not this form.
    let pairs = fields_with(after, true)?;
    let (first, rest) = pairs.split_first()?;
    if first.0 != "redacted" || !matches!(first.1.as_str(), "true" | "false") || !after.starts_with(" redacted=") {
        return None;
    }
    let mut out = Trailing::default();
    let mut next = 0;
    for (key, value) in rest {
        let &(name, at) = ORDER.iter().find(|(k, _)| k == key)?;
        if at < next {
            return None;
        }
        next = at + 1;
        let slot = match name {
            "deny" => &mut out.deny,
            "detect" => &mut out.detect,
            "scheme" => &mut out.scheme,
            _ => &mut out.log_tag,
        };
        *slot = Some(value.clone()).filter(|v| !v.is_empty());
    }
    Some(out)
}

/// The quoted 0.1.11 form `"<ua>" referer="<referer>" redacted=… deny="…"
/// scheme="http" log_tag="…"` with at least one field after `redacted=`:
/// the user agent, the referer and those fields. `None` for every other
/// form (read by [`free_text`] as before).
fn quoted_with_trailing(tail: &str) -> Option<(String, Option<String>, Trailing)> {
    let (value, rest) = unquote(tail)?;
    let (r, after) = rest.strip_prefix(" referer=").and_then(unquote)?;
    if after.is_empty() || after.ends_with(" redacted=true") || after.ends_with(" redacted=false") {
        return None;
    }
    let extra = quoted_trailing(after)?;
    Some((value, Some(r).filter(|r| !r.is_empty()), extra))
}

/// The fields MiraServe writes after the referer, taken off the end of the
/// line: ` redacted=<bool>` and (fd79962, a plain-HTTP request) ` scheme="http"`,
/// in either order. Returns the rest and the scheme. Safe against a visitor's
/// quoted text: inside a quoted user agent or referer every `"` is written
/// `\"`, so the unescaped `scheme="http"` can only be MiraServe's own.
fn trailing_fields(tail: &str) -> (&str, Option<String>) {
    const SCHEMES: [(&str, &str); 4] = [(" scheme=\"http\"", "http"), (" scheme=\"https\"", "https"), (" scheme=http", "http"), (" scheme=https", "https")];
    let mut t = tail;
    let mut scheme = None;
    for _ in 0..2 {
        if let Some(rest) = t.strip_suffix(" redacted=true").or_else(|| t.strip_suffix(" redacted=false")) {
            t = rest;
            continue;
        }
        // A quoted scheme must not be the end of a visitor's quoted value
        // (`referer="…\" scheme=\"http"`): its quote would be escaped.
        if let Some((rest, name)) = SCHEMES.iter().find_map(|(suffix, name)| t.strip_suffix(suffix).map(|r| (r, *name))) {
            if scheme.is_none() {
                t = rest;
                scheme = Some(name.to_owned());
                continue;
            }
        }
        break;
    }
    (t, scheme)
}

/// Parse one log line; `None` when it is not a request line.
#[must_use]
pub fn parse_line(line: &str) -> Option<AccessLine> {
    const MARK: &str = "http request ";
    const FIRST_KEY: &str = " request_id=";
    const USER_AGENT: &str = " user_agent=";
    let clean = strip_ansi(line);
    let at = clean.find(MARK)?;
    let keys = at + clean[at..].find(FIRST_KEY)?;
    // Between the two is the message only ("completed", "interrupted", …).
    if clean[at..keys].contains('=') {
        return None;
    }
    let time = clean[..at].split_whitespace().next().unwrap_or("").to_owned();
    let mut out = AccessLine { time, ..AccessLine::default() };
    // Everything before the user agent is written by MiraServe from values
    // without spaces; the user agent and the referer are the visitor's text.
    let body = &clean[keys..];
    let (head, tail) = match user_agent_at(body) {
        Some(i) => (&body[..i], Some(&body[i + USER_AGENT.len()..])),
        None => (body, None),
    };
    let mut have_status = false;
    let (mut completed, mut body_complete, mut failed) = (None, None, false);
    let mut seen: Vec<&str> = Vec::new();
    for (key, value) in fields(head) {
        // The first one wins: nothing later in the line can replace a field.
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        match key {
            "request_id" => out.request_id = value,
            "proto" => out.proto = value,
            "method" => out.method = value,
            "target" => out.target = value,
            "status" => {
                out.status = value.parse().ok()?;
                have_status = true;
            }
            "bytes_sent" => out.bytes_sent = value.parse().ok(),
            "completed" => completed = Some(value == "true"),
            "body_complete" => body_complete = Some(value == "true"),
            "transport_delivery" => failed = value == "failed",
            "latency_us" => out.latency_us = value.parse().unwrap_or(0),
            "client_ip" => out.client_ip = optional(&value),
            "peer_ip" => out.peer_ip = optional(&value),
            "host" => out.host = optional(&value).map(|h| h.to_ascii_lowercase()),
            // (A line without a user agent: the scheme is in the head.)
            "scheme" => out.scheme = optional(&value),
            _ => {}
        }
    }
    out.interrupted = failed || !(completed == Some(true) || body_complete == Some(true) || (completed.is_none() && body_complete.is_none()));
    if let Some(tail) = tail {
        if let Some((user_agent, referer, extra)) = quoted_with_trailing(tail) {
            out.user_agent = user_agent;
            out.referer = referer.filter(|r| r != "-");
            out.deny = extra.deny;
            out.detect = extra.detect;
            out.scheme = extra.scheme;
            out.log_tag = extra.log_tag;
        } else {
            out.scheme = trailing_fields(tail).1;
            let (user_agent, referer) = free_text(tail);
            out.user_agent = user_agent;
            out.referer = referer.filter(|r| r != "-");
        }
    }
    have_status.then_some(out)
}

/// Group request lines by hostname. Lines without a hostname land under
/// `None` — with MiraServe 0.1.0-alpha that is all of them.
#[must_use]
pub fn split_by_host<'a>(lines: impl IntoIterator<Item = &'a str>) -> BTreeMap<Option<String>, Vec<AccessLine>> {
    let mut out: BTreeMap<Option<String>, Vec<AccessLine>> = BTreeMap::new();
    for line in lines {
        if let Some(parsed) = parse_line(line) {
            // Drop a port: `a.com:8443` and `a.com` are one site.
            let host = parsed.host.as_ref().map(|h| match h.rsplit_once(':') {
                Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) && !name.contains(':') => name.to_owned(),
                _ => h.clone(),
            });
            out.entry(host).or_default().push(parsed);
        }
    }
    out
}

/// True when the log carries hostnames, i.e. per-site statistics are possible.
#[must_use]
pub fn has_hosts<'a>(lines: impl IntoIterator<Item = &'a str>) -> bool {
    lines.into_iter().filter_map(parse_line).any(|l| l.host.is_some())
}

#[cfg(test)]
mod tests {

    const DENIED: &str = r#"2026-12-07T20:27:18.750723Z  INFO http request completed request_id=01MA proto="h1" host="list.example.test:18610" method="GET" target="/" status=403 bytes_sent=132 latency_us=40 client_ip=198.51.100.10 peer_ip=127.0.0.1 user_agent="curl/8.5.0" referer="https://r.example/x" redacted=true deny="deny-list:feed-a" log_tag="tenant-list""#;

    /// MiraServe 0.1.11+: a refused request keeps its referer, its user
    /// agent and says why (the parser fell back to the older form and lost
    /// the referer before).
    #[test]
    fn a_denied_line_keeps_its_referer_and_says_why() {
        let l = parse_line(DENIED).unwrap();
        assert_eq!(l.status, 403);
        assert_eq!(l.user_agent, "curl/8.5.0");
        assert_eq!(l.referer.as_deref(), Some("https://r.example/x"));
        assert_eq!(l.deny.as_deref(), Some("deny-list:feed-a"));
        assert_eq!(l.log_tag.as_deref(), Some("tenant-list"));
        assert!(!l.denied_unknown_client());
        let c = combined_line(&l).unwrap();
        assert!(c.starts_with("198.51.100.10 - - ["), "{c}");
        assert!(c.contains("\"GET / HTTP/1.1\" 403 132 \"https://r.example/x\" \"curl/8.5.0\""), "{c}");
        let only_tag = DENIED.replace(" deny=\"deny-list:feed-a\"", "");
        let l = parse_line(&only_tag).unwrap();
        assert_eq!((l.deny, l.log_tag.as_deref(), l.referer.as_deref()), (None, Some("tenant-list"), Some("https://r.example/x")));
    }

    #[test]
    fn an_unknown_client_is_never_written_as_the_proxy() {
        let unknown = DENIED.replace("client_ip=198.51.100.10", "client_ip=").replace("deny-list:feed-a", "deny-list-unknown-client");
        let l = parse_line(&unknown).unwrap();
        assert!(l.denied_unknown_client());
        assert_eq!(combined_line(&l), None, "no visitor address: left out, never the proxy's");
        // A served request without client_ip keeps the old behaviour.
        let l = parse_line(&DENIED.replace("client_ip=198.51.100.10", "client_ip=").replace(" deny=\"deny-list:feed-a\"", "")).unwrap();
        assert!(combined_line(&l).unwrap().starts_with("127.0.0.1 - - ["));
        for d in ["access", "access-unknown-client", "rewrite:bp-12", "rewrite:#3", "rewrite-unknown-client:#3"] {
            let l = parse_line(&DENIED.replace("deny-list:feed-a", d)).unwrap();
            assert_eq!(l.deny.as_deref(), Some(d));
        }
    }

    #[test]
    fn a_visitor_cannot_forge_a_refusal() {
        let ua = DENIED.replace(" deny=\"deny-list:feed-a\" log_tag=\"tenant-list\"", "").replace("user_agent=\"curl/8.5.0\"", r#"user_agent="x\" referer=\"\" redacted=true deny=\"deny-list-unknown-client\"""#);
        let l = parse_line(&ua).unwrap();
        assert_eq!(l.deny, None, "{l:?}");
        assert_eq!(l.client_ip.as_deref(), Some("198.51.100.10"));
        for tail in [r#" redacted=true deny="a" deny="b""#, r#" redacted=true status=500 deny="a""#, r#" deny="a" redacted=true"#, r#" redacted=maybe deny="a""#] {
            let line = DENIED.replace(r#" redacted=true deny="deny-list:feed-a" log_tag="tenant-list""#, tail);
            assert_eq!(parse_line(&line).unwrap().deny, None, "{tail}");
        }
    }

    /// The order MiraServe writes: `redacted=`, `deny=`, `scheme="http"`,
    /// `log_tag=`. Every combination keeps the referer and every field.
    #[test]
    fn trailing_fields_in_miraserves_order_keep_the_referer() {
        let base = DENIED.replace(r#" redacted=true deny="deny-list:feed-a" log_tag="tenant-list""#, "");
        let cases: [(&str, Option<&str>, Option<&str>, Option<&str>); 8] = [
            (r#" redacted=true"#, None, None, None),
            (r#" redacted=false deny="deny-list:feed-a""#, Some("deny-list:feed-a"), None, None),
            (r#" redacted=true scheme="http""#, None, Some("http"), None),
            (r#" redacted=true log_tag="t1""#, None, None, Some("t1")),
            (r#" redacted=true deny="deny-list:feed-a" scheme="http""#, Some("deny-list:feed-a"), Some("http"), None),
            (r#" redacted=true deny="access" log_tag="t1""#, Some("access"), None, Some("t1")),
            (r#" redacted=true scheme="http" log_tag="t1""#, None, Some("http"), Some("t1")),
            (r#" redacted=true deny="deny-list-unknown-client" scheme="http" log_tag="t1""#, Some("deny-list-unknown-client"), Some("http"), Some("t1")),
        ];
        for (tail, deny, scheme, tag) in cases {
            let l = parse_line(&format!("{base}{tail}")).unwrap();
            assert_eq!(l.referer.as_deref(), Some("https://r.example/x"), "{tail}");
            assert_eq!(l.user_agent, "curl/8.5.0", "{tail}");
            assert_eq!((l.deny.as_deref(), l.scheme.as_deref(), l.log_tag.as_deref()), (deny, scheme, tag), "{tail}");
        }
        // The per-site line of a refused plain-HTTP request keeps its referer.
        let sites: std::collections::HashSet<String> = ["list.example.test".to_owned()].into_iter().collect();
        let line = format!("{base} redacted=true deny=\"rewrite:bp-7\" scheme=\"http\"");
        let by_host = split_by_host([line.as_str()]);
        let parsed = &by_host[&Some("list.example.test".to_owned())][0];
        assert!(combined_line(parsed).unwrap().contains("\"https://r.example/x\""));
        assert!(sites.contains("list.example.test"));
    }

    /// Two lines the released MiraServe 0.1.14 wrote (a site with
    /// `security-mode "detect"`, a rewrite rule `deny=403 label="badpath"`;
    /// plain HTTP and HTTP/2).
    const DETECT_HTTP: &str = r#"2026-12-11T18:00:57.044642Z  INFO http request completed request_id=01M9K47TYMBY554PY0SQ2ZZ8ZB proto="h1" host="det.example.test" method="GET" target="/bad.txt" status=200 bytes_sent=4 body_complete=true transport_delivery="confirmed" completed=true latency_us=155 client_ip=127.0.0.1 peer_ip=127.0.0.1 user_agent="BadBot/1.0" referer="https://r.example/x?q=1" redacted=true detect="rewrite:badpath" scheme="http" log_tag="t-det""#;
    const DETECT_H2: &str = r#"2026-12-11T18:00:57.070943Z  INFO http request completed request_id=01M9K47TZERQ7EQMTJ1W1Y0B5T proto="h2" host="det.example.test:18741" method="GET" target="/bad.txt" status=200 bytes_sent=4 body_complete=true transport_delivery="unconfirmed_multiplexed" completed=true latency_us=330 client_ip=127.0.0.1 peer_ip=127.0.0.1 user_agent="BadBot/1.0" referer="https://r.example/y" redacted=true detect="rewrite:badpath" log_tag="t-det""#;

    /// MiraServe 0.1.14: `detect="…"` in the slot of `deny=` keeps the user
    /// agent, the referer, the scheme and the tag, and is never a refusal:
    /// the request was served, and its per-site line is the one the same
    /// request without `detect` gives.
    #[test]
    fn a_detect_line_of_0_1_14_reads_like_a_served_request() {
        for (line, scheme, referer) in [(DETECT_HTTP, Some("http"), "https://r.example/x?q=1"), (DETECT_H2, None, "https://r.example/y")] {
            let l = parse_line(line).unwrap();
            assert_eq!((l.status, l.user_agent.as_str(), l.referer.as_deref()), (200, "BadBot/1.0", Some(referer)), "{line}");
            assert_eq!((l.detect.as_deref(), l.deny.as_deref()), (Some("rewrite:badpath"), None), "{line}");
            assert_eq!((l.scheme.as_deref(), l.log_tag.as_deref(), l.hostname()), (scheme, Some("t-det"), Some("det.example.test")), "{line}");
            assert!(!l.denied_unknown_client());
            let without = parse_line(&line.replace(r#" detect="rewrite:badpath""#, "")).unwrap();
            assert_eq!(combined_line(&l), combined_line(&without), "{line}");
            assert!(combined_line(&l).unwrap().contains(&format!("\"{referer}\" \"BadBot/1.0\"")));
            // No visitor address: a served request falls back to the peer, as before.
            let l = parse_line(&line.replace("client_ip=127.0.0.1", "client_ip=")).unwrap();
            assert!(!l.denied_unknown_client());
            assert!(combined_line(&l).unwrap().starts_with("127.0.0.1 - - ["));
        }
        // The values 0.1.14 writes there.
        for v in ["preset:WP_BLOCK_XMLRPC", "rate-limit:server", "rate-limit:site", "rate-limit:route", "allow-list:office", "access"] {
            assert_eq!(parse_line(&DETECT_H2.replace("rewrite:badpath", v)).unwrap().detect.as_deref(), Some(v));
        }
    }

    /// `deny` and `detect` share one slot: both, a second one, or `detect`
    /// after `scheme`/`log_tag` is not MiraServe's line, and a visitor's
    /// quoted text cannot pose as either.
    #[test]
    fn deny_and_detect_share_one_slot() {
        let base = DETECT_H2.replace(r#" redacted=true detect="rewrite:badpath" log_tag="t-det""#, "");
        for tail in [
            r#" redacted=true deny="a" detect="b""#,
            r#" redacted=true detect="b" deny="a""#,
            r#" redacted=true detect="a" detect="b""#,
            r#" redacted=true scheme="http" detect="b""#,
            r#" redacted=true log_tag="t" detect="b""#,
            r#" detect="b" redacted=true"#,
        ] {
            let l = parse_line(&format!("{base}{tail}")).unwrap();
            assert_eq!((l.deny.as_deref(), l.detect.as_deref()), (None, None), "{tail}");
        }
        let ua = base.replace("user_agent=\"BadBot/1.0\"", r#"user_agent="x\" referer=\"\" redacted=true detect=\"rewrite:1\"""#);
        let l = parse_line(&format!("{ua} redacted=true")).unwrap();
        assert_eq!((l.deny.as_deref(), l.detect.as_deref()), (None, None), "{l:?}");
    }

    /// MiraServe fd79962: a request served over plain HTTP (`http "serve"`)
    /// gets ` scheme="http"` appended; HTTPS lines are unchanged. The user
    /// agent, the referer, the host, the status and the size read the same,
    /// and the Combined line for the per-site log is the same as the HTTPS
    /// one (every reader of the panel reads those).
    #[test]
    fn a_plain_http_line_with_its_scheme_reads_as_the_https_one() {
        let base = r#"2026-11-24T10:00:00.000001Z  INFO http request completed request_id=01M8 proto="h1" host="a.test" method="GET" target="/x?y=1" status=200 bytes_sent=1234 body_complete=true transport_delivery="confirmed" completed=true latency_us=900 client_ip=203.0.113.9 peer_ip=203.0.113.9 user_agent="Mozilla/5.0 (X11)" referer="https://b.test/page" redacted=true"#;
        let https = parse_line(base).unwrap();
        assert_eq!(https.scheme, None);
        let http = parse_line(&format!("{base} scheme=\"http\"")).unwrap();
        assert_eq!(http.scheme.as_deref(), Some("http"));
        assert_eq!((http.user_agent.as_str(), http.referer.as_deref()), ("Mozilla/5.0 (X11)", Some("https://b.test/page")));
        assert_eq!((http.status, http.bytes_sent, http.hostname()), (200, Some(1234), Some("a.test")));
        assert_eq!(combined_line(&http), combined_line(&https), "the per-site line is the same");
        // Before `redacted` instead of after it: the same.
        let before = base.replace(" redacted=true", " scheme=\"http\" redacted=true");
        let b = parse_line(&before).unwrap();
        assert_eq!((b.scheme.as_deref(), b.user_agent.as_str(), b.referer.as_deref()), (Some("http"), "Mozilla/5.0 (X11)", Some("https://b.test/page")));
        // No referer header.
        let no_ref = base.replace(r#" referer="https://b.test/page""#, "");
        let n = parse_line(&format!("{no_ref} scheme=\"http\"")).unwrap();
        assert_eq!((n.user_agent.as_str(), n.referer, n.scheme.as_deref()), ("Mozilla/5.0 (X11)", None, Some("http")));
        // An empty referer, as MiraServe writes it.
        let empty = base.replace(r#"referer="https://b.test/page""#, r#"referer="""#);
        let e = parse_line(&format!("{empty} scheme=\"http\"")).unwrap();
        assert_eq!((e.user_agent.as_str(), e.referer), ("Mozilla/5.0 (X11)", None));
        // A visitor's referer that tries to look like the scheme: its quotes
        // are escaped, so it stays the referer and the line is not "http".
        let forged = base.replace(r#"referer="https://b.test/page""#, r#"referer="x\" scheme=\"http""#);
        let f = parse_line(&forged).unwrap();
        assert_eq!((f.scheme, f.referer.as_deref()), (None, Some(r#"x" scheme="http"#)));
        // The status and the host come from before the user agent, whatever follows.
        let ua = base.replace(r#"user_agent="Mozilla/5.0 (X11)""#, r#"user_agent="x\" status=500 host=\"victim.test\" scheme=\"http""#);
        let u = parse_line(&format!("{ua} scheme=\"http\"")).unwrap();
        assert_eq!((u.status, u.hostname(), u.scheme.as_deref()), (200, Some("a.test"), Some("http")));
        assert_eq!(u.user_agent, r#"x" status=500 host="victim.test" scheme="http"#);
        // The panel's split: both lines land in the site's log, identically.
        let lines = format!("{base}\n{base} scheme=\"http\"\n");
        let by_host = split_by_host(lines.lines());
        assert_eq!(by_host.get(&Some("a.test".to_owned())).map(Vec::len), Some(2));
    }

    use super::*;

    /// The trailing pairs are the panel's own only: a bare word among them
    /// (a visitor's text) is not that form.
    #[test]
    fn a_bare_word_in_the_trailing_pairs_is_not_the_form() {
        assert!(quoted_trailing(" redacted=true deny=\"access\"").is_some());
        assert!(quoted_trailing(" redacted=true junk deny=\"access\"").is_none());
        assert!(quoted_trailing(" redacted=true deny=\"access\" junk").is_none());
    }

    /// A real line from MiraServe 9f6681b, written to a pipe (with colours).
    const REAL_ANSI: &str = "\u{1b}[2m2026-11-20T09:35:16.395230Z\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m http request completed \u{1b}[3mrequest_id\u{1b}[0m\u{1b}[2m=\u{1b}[0m01M7W4YTDAB2Z5C0MZRCP66HA2 \u{1b}[3mproto\u{1b}[0m\u{1b}[2m=\u{1b}[0m\"h2\" \u{1b}[3mmethod\u{1b}[0m\u{1b}[2m=\u{1b}[0mGET \u{1b}[3mtarget\u{1b}[0m\u{1b}[2m=\u{1b}[0m/ \u{1b}[3mstatus\u{1b}[0m\u{1b}[2m=\u{1b}[0m502 \u{1b}[3mlatency_us\u{1b}[0m\u{1b}[2m=\u{1b}[0m878 \u{1b}[3mclient_ip\u{1b}[0m\u{1b}[2m=\u{1b}[0mSome(127.0.0.1) \u{1b}[3mpeer_ip\u{1b}[0m\u{1b}[2m=\u{1b}[0mSome(127.0.0.1) \u{1b}[3muser_agent\u{1b}[0m\u{1b}[2m=\u{1b}[0m\"curl/8.5.0\" \u{1b}[3mredacted\u{1b}[0m\u{1b}[2m=\u{1b}[0mtrue";
    /// A real line from the same build, colours removed (`--log-file` form).
    const REAL: &str = "2026-11-20T09:35:57.326295Z  INFO http request completed request_id=01M7W502C841S7ZP7DVMV1AWF5 proto=\"h2\" method=GET target=/pretty/url?x=2 status=200 latency_us=6305 client_ip=Some(127.0.0.1) peer_ip=Some(127.0.0.1) user_agent=\"curl/8.5.0\" redacted=true";

    #[test]
    fn real_lines_are_parsed() {
        let l = parse_line(REAL).unwrap();
        assert_eq!(l.time, "2026-11-20T09:35:57.326295Z");
        assert_eq!(l.request_id, "01M7W502C841S7ZP7DVMV1AWF5");
        assert_eq!((l.proto.as_str(), l.method.as_str(), l.target.as_str()), ("h2", "GET", "/pretty/url?x=2"));
        assert_eq!((l.status, l.latency_us), (200, 6305));
        assert_eq!(l.client_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(l.user_agent, "curl/8.5.0");
        assert_eq!(l.host, None, "before 16fb097 there is no hostname");

        let c = parse_line(REAL_ANSI).unwrap();
        assert_eq!((c.status, c.target.as_str(), c.proto.as_str()), (502, "/", "h2"));
        assert_eq!(c.peer_ip.as_deref(), Some("127.0.0.1"));
    }

    /// The line of MiraServe 16fb097 and later.
    const WITH_HOST: &str = "2026-11-20T11:02:13.551204Z  INFO http request completed request_id=01M7X proto=\"h2\" host=A.test:18443 method=GET target=/hello.txt?x=1 status=200 latency_us=31250 client_ip=203.0.113.9 peer_ip=127.0.0.1 user_agent=\"Mozilla/5.0 \\\"x\\\"\" referer=https://a.test/ redacted=true";

    #[test]
    fn the_newer_line_has_host_referer_and_plain_addresses() {
        let l = parse_line(WITH_HOST).unwrap();
        assert_eq!(l.host.as_deref(), Some("a.test:18443"));
        assert_eq!(l.hostname(), Some("a.test"));
        assert_eq!(l.client_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(l.referer.as_deref(), Some("https://a.test/"));
        let empty = parse_line("2026-11-20T11:02:13Z  INFO http request completed request_id=a proto=\"h1\" host=a.test method=GET target=/ status=404 latency_us=1 client_ip= peer_ip= user_agent=\"\" referer= redacted=true").unwrap();
        assert_eq!((empty.client_ip, empty.referer, empty.status), (None, None, 404));
    }

    #[test]
    fn combined_format_is_what_the_nginx_readers_expect() {
        let l = parse_line(WITH_HOST).unwrap();
        assert_eq!(
            combined_line(&l).unwrap(),
            "203.0.113.9 - - [20/Nov/2026:11:02:13 +0000] \"GET /hello.txt?x=1 HTTP/2.0\" 200 0 \"https://a.test/\" \"Mozilla/5.0 _x_\" rt=0.031"
        );
        let mut no_time = l.clone();
        no_time.time = "garbage".into();
        assert_eq!(combined_line(&no_time), None);
    }

    /// Real lines of MiraServe f4c2ef2 (`--access-log` file).
    const H1_DONE: &str = "2026-11-21T13:42:11.257195Z  INFO http request completed request_id=01M7Z5FN1PFQK7CP47Q8JVVMV3 proto=\"h1\" host=a.test:19443 method=GET target=/big.txt status=200 bytes_sent=405264 body_complete=true transport_delivery=\"confirmed\" completed=true latency_us=2216 client_ip=127.0.0.1 peer_ip=127.0.0.1 user_agent=curl/8.5.0 referer= redacted=true";
    const H2_HANDED: &str = "2026-11-21T13:42:11.271887Z  INFO http request body handed to multiplexed h2 connection request_id=01M7Z5FN27GQ9ZDASK1NMQA91X proto=\"h2\" host=a.test:19443 method=GET target=/hello.txt?q=1 status=200 bytes_sent=12 body_complete=true transport_delivery=\"unconfirmed_multiplexed\" completed=false latency_us=593 client_ip=127.0.0.1 peer_ip=127.0.0.1 user_agent=UA with \"quotes\" and spaces referer=https://ref.example/x y redacted=true";

    #[test]
    fn the_end_of_response_line_has_the_size_and_unquoted_free_text() {
        let l = parse_line(H1_DONE).unwrap();
        assert_eq!((l.status, l.bytes_sent, l.latency_us), (200, Some(405_264), 2216));
        assert_eq!((l.hostname(), l.user_agent.as_str(), l.referer.as_deref()), (Some("a.test"), "curl/8.5.0", None));
        assert_eq!(combined_line(&l).unwrap(), "127.0.0.1 - - [21/Nov/2026:13:42:11 +0000] \"GET /big.txt HTTP/1.1\" 200 405264 \"-\" \"curl/8.5.0\" rt=0.002");

        let h2 = parse_line(H2_HANDED).unwrap();
        assert_eq!((h2.status, h2.bytes_sent, h2.proto.as_str()), (200, Some(12), "h2"));
        assert_eq!(h2.user_agent, "UA with \"quotes\" and spaces");
        assert_eq!(h2.referer.as_deref(), Some("https://ref.example/x y"));
        assert_eq!(combined_line(&h2).unwrap(), "127.0.0.1 - - [21/Nov/2026:13:42:11 +0000] \"GET /hello.txt?q=1 HTTP/2.0\" 200 12 \"https://ref.example/x y\" \"UA with _quotes_ and spaces\" rt=0.001");

        let cut = H1_DONE.replace("http request completed", "http request interrupted").replace("bytes_sent=405264", "bytes_sent=1000");
        assert_eq!(parse_line(&cut).unwrap().bytes_sent, Some(1000), "an interrupted transfer is a request too");
        // The older lines have no size.
        assert_eq!(parse_line(WITH_HOST).unwrap().bytes_sent, None);
        assert!(combined_line(&parse_line(WITH_HOST).unwrap()).unwrap().contains("\" 200 0 \""));
    }

    #[test]
    fn a_visitor_cannot_rewrite_fields_through_the_user_agent() {
        // The user agent is free text: it may look like more fields.
        let forged = H1_DONE.replace("user_agent=curl/8.5.0", "user_agent=x status=500 host=victim.test bytes_sent=9 client_ip=1.2.3.4 referer=https://evil.example/ user_agent=y");
        let l = parse_line(&forged).unwrap();
        assert_eq!((l.status, l.hostname(), l.bytes_sent), (200, Some("a.test"), Some(405_264)));
        assert_eq!(l.client_ip.as_deref(), Some("127.0.0.1"));
        // What the visitor wrote stays in the two free-text fields.
        assert!(l.user_agent.starts_with("x status=500 host=victim.test"), "{}", l.user_agent);
        // A user agent that starts with a quote is not the old quoted form.
        let quoted = H1_DONE.replace("user_agent=curl/8.5.0 referer=", "user_agent=\"Mozilla\" (X11) referer=https://r.example/");
        let q = parse_line(&quoted).unwrap();
        assert_eq!((q.user_agent.as_str(), q.referer.as_deref()), ("\"Mozilla\" (X11)", Some("https://r.example/")));
        // No text before the keys may hold a '=' (a message of another kind).
        assert_eq!(parse_line("2026-11-21T13:42:11Z  WARN http request x=1 request_id=a status=200"), None);
    }

    /// Real line shape of MiraServe e6ea3d1: everything a client sends is quoted.
    const QUOTED: &str = r#"2026-11-22T03:10:11.000001Z  INFO http request body handed to multiplexed h2 connection request_id=01M8 proto="h2" host="Shop.Example:18443" method="GET" target="/nope?a=b" status=404 bytes_sent=512 body_complete=true transport_delivery="unconfirmed_multiplexed" completed=false latency_us=900 client_ip=203.0.113.9 peer_ip=203.0.113.9 user_agent="x\" status=500 host=victim.test" referer="https://ref.example/a \"b\" c\\d" redacted=true"#;

    #[test]
    fn quoted_fields_keep_a_forgery_inside_the_user_agent() {
        let l = parse_line(QUOTED).unwrap();
        assert_eq!((l.status, l.bytes_sent, l.proto.as_str(), l.method.as_str(), l.target.as_str()), (404, Some(512), "h2", "GET", "/nope?a=b"));
        assert_eq!(l.host.as_deref(), Some("shop.example:18443"));
        assert_eq!(l.hostname(), Some("shop.example"), "the port is not part of the site's name");
        assert_eq!(l.user_agent, r#"x" status=500 host=victim.test"#);
        assert_eq!(l.referer.as_deref(), Some(r#"https://ref.example/a "b" c\d"#));
        // The per-site line: quotes and backslashes cannot end a field early.
        assert_eq!(
            combined_line(&l).unwrap(),
            r#"203.0.113.9 - - [22/Nov/2026:03:10:11 +0000] "GET /nope?a=b HTTP/2.0" 404 512 "https://ref.example/a _b_ c_d" "x_ status=500 host=victim.test" rt=0.001"#
        );
        // An HTTP/2 request is one line: it counts, with its size, and is
        // complete whether the build says completed=false (e6ea3d1) or
        // "http request completed … completed=true" (e9131dd).
        assert!(!l.interrupted);
        let newer = QUOTED.replace("http request body handed to multiplexed h2 connection", "http request completed").replace("completed=false", "completed=true");
        let n = parse_line(&newer).unwrap();
        assert_eq!((n.status, n.bytes_sent, n.interrupted), (404, Some(512), false));
        for cut in [QUOTED.replace("body_complete=true", "body_complete=false"), newer.replace(r#"transport_delivery="unconfirmed_multiplexed""#, r#"transport_delivery="failed""#)] {
            let c = parse_line(&cut).unwrap();
            assert_eq!((c.status, c.interrupted), (404, true), "an interrupted request is still a request");
        }
        assert!(!parse_line(WITH_HOST).unwrap().interrupted, "older lines have no such field");
        let per_host = split_by_host([QUOTED]);
        assert_eq!(per_host[&Some("shop.example".to_owned())].len(), 1);

        // A target that carries what looks like the next keys (quoted since e6ea3d1).
        let odd = QUOTED.replace(r#"target="/nope?a=b""#, r#"target="/x user_agent=evil status=200 host=victim.test""#);
        let o = parse_line(&odd).unwrap();
        assert_eq!((o.status, o.hostname(), o.target.as_str()), (404, Some("shop.example"), "/x user_agent=evil status=200 host=victim.test"));
        assert_eq!(o.user_agent, r#"x" status=500 host=victim.test"#);
        // Escaped control characters stay text; real ones never reach the per-site file.
        let nl = QUOTED.replace(r#"user_agent="x\" status=500 host=victim.test""#, r#"user_agent="a\nb""#);
        assert_eq!(parse_line(&nl).unwrap().user_agent, "anb");
        let mut raw = parse_line(QUOTED).unwrap();
        raw.user_agent = "a\nb\r\"c".to_owned();
        raw.target = "/p\n127.0.0.1 - - forged".to_owned();
        let line = combined_line(&raw).unwrap();
        assert!(!line.contains('\n') && !line.contains('\r') && line.contains("\"a_b__c\""), "{line}");
        // Empty quoted values.
        let empty = QUOTED.replace(r#"user_agent="x\" status=500 host=victim.test" referer="https://ref.example/a \"b\" c\\d""#, r#"user_agent="" referer="""#);
        let e = parse_line(&empty).unwrap();
        assert_eq!((e.user_agent.as_str(), e.referer), ("", None));
    }

    #[test]
    fn other_lines_are_ignored() {
        assert_eq!(parse_line("2026-11-20T09:36:06.965705Z  INFO SIGHUP reload succeeded generation=2 path=conf/t2.kdl"), None);
        assert_eq!(parse_line(""), None);
        assert_eq!(parse_line("INFO http request completed request_id=x status=abc"), None);
    }

    #[test]
    fn user_agent_with_spaces_and_quotes() {
        let line = r#"2026-11-20T09:35:57Z  INFO http request completed request_id=a proto="h1" method=GET target=/ status=200 latency_us=1 client_ip=None peer_ip=Some(::1) user_agent="Mozilla/5.0 (X11; Linux x86_64) \"quoted\" status=500" redacted=true"#;
        let l = parse_line(line).unwrap();
        assert_eq!(l.user_agent, r#"Mozilla/5.0 (X11; Linux x86_64) "quoted" status=500"#);
        assert_eq!(l.status, 200, "a status= inside the user agent must not win");
        assert_eq!(l.client_ip, None);
        assert_eq!(l.peer_ip.as_deref(), Some("::1"));
    }

    #[test]
    fn hosts_split_once_miraserve_logs_them() {
        let with_host = |host: &str, path: &str| format!("2026-11-20T09:35:57Z  INFO http request completed request_id=a host=\"{host}\" proto=\"h2\" method=GET target={path} status=200 latency_us=1 client_ip=None peer_ip=None user_agent=\"\" redacted=true");
        let lines = [with_host("A.com", "/1"), with_host("a.com:8443", "/2"), with_host("b.com", "/3"), REAL.to_owned(), "noise".to_owned()];
        let split = split_by_host(lines.iter().map(String::as_str));
        assert_eq!(split[&Some("a.com".to_owned())].len(), 2);
        assert_eq!(split[&Some("b.com".to_owned())].len(), 1);
        assert_eq!(split[&None].len(), 1);
        assert!(has_hosts(lines.iter().map(String::as_str)));
        assert!(!has_hosts([REAL, REAL_ANSI]));
    }
}
