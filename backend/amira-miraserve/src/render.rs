//! Model → MiraServe KDL.
//!
//! The output is deterministic: the same model always gives the same bytes
//! (sites in the order given, routes in a fixed order), so "did anything
//! change?" is a string compare and the file diffs cleanly.
//!
//! What MiraServe (0.1.0-alpha, commit 5d6bccf) forces on the shape:
//! - Routes match in file order, first wins, and `check --strict` refuses a
//!   route hidden by an earlier broader one — so: ACME, extra proxy routes,
//!   extra static routes, `*.php`, sub-folder front controllers, then `/*`.
//! - In a folder `index.html` is served before `index.php` (no setting).
//! - No redirect or status directive except `try-files "=<code>"`: a
//!   suspended site answers 503 through that plus an `error-pages` entry.
//! - One body limit for the whole server.

use std::collections::BTreeSet;

use crate::kdl::{self, Doc, EscapeError};
use crate::model::{
    HealthCheck, PanelPaths, ProxySpec, SecurityHeaders, ServerModel, SiteKind, SiteModel, TlsPair,
};

/// MiraServe refuses a body limit above 1 GiB.
pub const MAX_BODY_BYTES: u64 = 1024 * 1024 * 1024;

/// Path the panel's ACME client is asked for by the certificate authority.
pub const ACME_ROUTE: &str = "/.well-known/acme-challenge/*";

/// A value that cannot go into the configuration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RenderError {
    #[error(transparent)]
    Escape(#[from] EscapeError),
    #[error("{0}")]
    Invalid(String),
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, RenderError> {
    Err(RenderError::Invalid(msg.into()))
}

/// Line range (1-based, inclusive) of one site block in a rendered file, to
/// map a `miraserve check` error location back to the site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteSpan {
    pub id: String,
    pub first_line: usize,
    pub last_line: usize,
    /// How many `site` blocks the site wrote (2 with a host redirect).
    pub blocks: usize,
}

/// A site left out of the file, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedSite {
    pub id: String,
    pub reason: String,
}

/// A complete configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    pub text: String,
    pub spans: Vec<SiteSpan>,
    /// Sites that could not be rendered (bad value, no hostname left).
    pub skipped: Vec<SkippedSite>,
}

impl Rendered {
    /// The site whose block holds `line`, if any.
    #[must_use]
    pub fn site_at_line(&self, line: usize) -> Option<&str> {
        self.spans.iter().find(|s| (s.first_line..=s.last_line).contains(&line)).map(|s| s.id.as_str())
    }

    /// The site that wrote the `index`-th `site` block of the file (counted
    /// from 0, as in the `path` of a `miraserve check` issue: `site[3].root`).
    #[must_use]
    pub fn site_at_block(&self, index: usize) -> Option<&str> {
        let mut next = 0;
        for span in &self.spans {
            next += span.blocks;
            if index < next {
                return Some(span.id.as_str());
            }
        }
        None
    }
}

// ── value checks ────────────────────────────────────────────────────────────
// `miraserve check` is the judge; these give a clear message early and keep
// values that would be confusing (not dangerous: `kdl::string` handles that)
// out of the file.

/// A DNS hostname (`a.example.com`), a wildcard (`*.example.com`), an IPv4
/// address or an IPv6 address in brackets (`[2001:db8::1]`, MiraServe
/// cdfc7bc). MiraServe matches hosts case-insensitively; the model keeps
/// them lowercase so duplicates are found.
pub fn check_hostname(host: &str) -> Result<(), RenderError> {
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        // The form a browser sends in `Host`: compressed, lowercase, no zone.
        return match inner.parse::<std::net::Ipv6Addr>() {
            Ok(addr) if addr.to_string() == inner => Ok(()),
            _ => invalid(format!("'{host}' is not an IPv6 address in its short lowercase form")),
        };
    }
    let rest = host.strip_prefix("*.").unwrap_or(host);
    let ok = !rest.is_empty()
        && host.len() <= 253
        && !rest.starts_with('.')
        && !rest.ends_with('.')
        && !rest.contains("..")
        && rest.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        });
    if ok { Ok(()) } else { invalid(format!("'{host}' is not a valid hostname (lowercase letters, digits, '-' and '.')")) }
}

/// An absolute path made of plain characters, with no `..`, no empty or
/// hidden segment. (MiraServe refuses hidden segments in a document root.)
pub fn check_abs_path(field: &str, path: &str) -> Result<(), RenderError> {
    let ok = path.starts_with('/')
        && path.len() > 1
        && path.len() <= 1024
        && path[1..].trim_end_matches('/').split('/').all(|seg| {
            !seg.is_empty()
                && seg != ".."
                && !seg.starts_with('.')
                && seg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@' | ':' | ' '))
        });
    if ok { Ok(()) } else { invalid(format!("{field} '{path}' is not a plain absolute path")) }
}

/// An exact (`/a/b`), prefix (`/a/*`, `/*`) or extension (`*.php`) pattern.
pub fn check_pattern(pattern: &str) -> Result<(), RenderError> {
    let plain = |s: &str| s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '~'));
    let ok = if let Some(ext) = pattern.strip_prefix("*.") {
        !ext.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric())
    } else if let Some(prefix) = pattern.strip_suffix("/*") {
        (prefix.is_empty() || prefix.starts_with('/')) && plain(prefix) && !prefix.contains("//") && !prefix.split('/').any(|s| s == "..")
    } else {
        pattern.starts_with('/') && plain(pattern) && !pattern.contains("//") && !pattern.split('/').any(|s| s == "..")
    };
    if ok && pattern.len() <= 512 { Ok(()) } else { invalid(format!("'{pattern}' is not a valid route pattern (exact '/a', prefix '/a/*' or extension '*.ext')")) }
}

/// `http://host[:port][/path]` or `https://…` with plain characters only.
pub fn check_upstream_url(url: &str) -> Result<(), RenderError> {
    let rest = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://"));
    let ok = rest.is_some_and(|r| {
        let authority = r.split('/').next().unwrap_or("");
        !authority.is_empty()
            && r.len() <= 512
            && r.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '/' | '[' | ']'))
            && !r.split('/').any(|s| s == "..")
    });
    if ok { Ok(()) } else { invalid(format!("'{url}' is not a valid upstream (http://host:port or https://host:port)")) }
}

/// Why MiraServe would refuse `cidr` as a trusted proxy, or `None`.
/// (It refuses `/0`, IPv4 prefixes shorter than /8 and IPv6 shorter than /16.)
#[must_use]
pub fn trusted_proxy_problem(cidr: &str) -> Option<String> {
    let (addr, prefix) = match cidr.split_once('/') {
        // A prefix that is not a number is a problem, never "fine".
        Some((a, p)) => match p.parse::<u8>() {
            Ok(n) => (a, n),
            Err(_) => return Some(format!("'{cidr}' has no valid prefix length")),
        },
        None => (cidr, if cidr.contains(':') { 128 } else { 32 }),
    };
    match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) if prefix > 32 => Some(format!("'{cidr}': IPv4 prefix above /32")),
        Ok(std::net::IpAddr::V4(_)) if prefix < 8 => Some(format!("'{cidr}': IPv4 range wider than /8 is refused by MiraServe")),
        Ok(std::net::IpAddr::V6(_)) if prefix > 128 => Some(format!("'{cidr}': IPv6 prefix above /128")),
        Ok(std::net::IpAddr::V6(_)) if prefix < 16 => Some(format!("'{cidr}': IPv6 range wider than /16 is refused by MiraServe")),
        Ok(_) => None,
        Err(_) => Some(format!("'{cidr}' is not an IP address or CIDR")),
    }
}

/// A redirect target MiraServe accepts: an absolute http(s) URL with the host
/// written out, or a path starting with ONE `/`; `{path}`, `{query}`, `{uri}`
/// only after the host or the literal start of the path. (MiraServe checks
/// again: E306.) `{rest}` is refused here: see [`check_redirect_route`].
pub fn check_redirect_target(target: &str) -> Result<(), RenderError> {
    check_redirect_route("/", target)
}

/// [`check_redirect_target`] for a route: on a prefix route (`/old/*`) the
/// target may also use `{rest}`, the path after the prefix without its
/// leading `/` — after a `/`, never directly after the host.
pub fn check_redirect_route(pattern: &str, target: &str) -> Result<(), RenderError> {
    let prefix_route = pattern.ends_with("/*");
    let bad = |why: &str| invalid(format!("redirect target '{target}' {why}"));
    if target.len() > MAX_TARGET_BYTES {
        return invalid(format!("redirect target is {} bytes long; MiraServe takes {MAX_TARGET_BYTES}", target.len()));
    }
    if target.chars().any(|c| c.is_whitespace() || c == '\\' || c.is_control()) {
        return bad("must not hold spaces or backslashes");
    }
    let rest = if let Some(r) = target.strip_prefix("https://").or_else(|| target.strip_prefix("http://")) {
        // The host ends at the path, the query or the first placeholder
        // (`https://example.com{uri}` is MiraServe's own example).
        let host = r.split(['/', '?', '#', '{']).next().unwrap_or("");
        if host.is_empty() || host.contains('@') || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')) {
            return bad("needs a host name written out (no placeholder, no user)");
        }
        &r[host.len()..]
    } else if target.starts_with('/') && !target.starts_with("//") {
        if target[1..].starts_with('{') {
            return bad("must start with a fixed path before a placeholder");
        }
        target
    } else {
        return bad("must be an http(s) URL or a path starting with one '/'");
    };
    // Only the placeholders MiraServe knows.
    let mut left = rest;
    let mut at_start = true;
    while let Some(i) = left.find('{') {
        let Some(end) = left[i..].find('}') else { return bad("has an unclosed placeholder") };
        match &left[i..=i + end] {
            "{path}" | "{query}" | "{uri}" => {}
            "{rest}" if !prefix_route => return bad("uses {rest}, which only a folder redirect ('/old/*') has"),
            "{rest}" => {
                // `https://host{rest}` and `/{rest}` would let the request
                // choose the host: MiraServe refuses them (E306).
                let before = &left[..i];
                if !before.ends_with('/') || (at_start && before == "/" && target.starts_with('/')) {
                    return bad("must have a fixed path ending in '/' before {rest}");
                }
            }
            _ => return bad("may only use {path}, {query}, {uri} and {rest}"),
        }
        left = &left[i + end + 1..];
        at_start = false;
    }
    // MiraServe 215617c (E306): `{query}` only inside the query part.
    if let Some(q) = rest.find("{query}") {
        let before = &rest[..q];
        if !before.contains('?') || before.contains('#') {
            return bad("uses {query} outside the query part (it must come after a '?' and before a '#')");
        }
    }
    Ok(())
}

/// MiraServe's limits for a site's rewrite rules.
pub const MAX_REWRITE_RULES: usize = 200;
/// MiraServe's limit for a redirect or rewrite target (17ec17b: E306 / E308).
pub const MAX_TARGET_BYTES: usize = 2048;
pub const MAX_REWRITE_PATTERN_BYTES: usize = 512;

/// A rewrite target: `/` plus a literal character first (never `//`, never
/// a capture — the request must not choose the first path segment), or, for
/// a redirect, an `http(s)://` URL whose host is written out.
fn check_rewrite_target(what: &str, target: &str, allow_url: bool) -> Result<(), RenderError> {
    let bad = |why: &str| invalid(format!("rewrite {what} '{target}' {why}"));
    if target.len() > MAX_TARGET_BYTES {
        return invalid(format!("rewrite {what} is {} bytes long; MiraServe takes {MAX_TARGET_BYTES}", target.len()));
    }
    if target.is_empty() || target.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return bad("must not be empty or hold spaces");
    }
    let url_rest = target.strip_prefix("https://").or_else(|| target.strip_prefix("http://"));
    match url_rest {
        Some(rest) if allow_url => {
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')) {
                return bad("needs its host written out (no capture, no user)");
            }
        }
        Some(_) => return bad("must be a path of this site"),
        None => {
            let mut chars = target.chars();
            if chars.next() != Some('/') || matches!(chars.next(), Some('/' | '$' | '\\')) {
                return bad("must start with '/' and a literal character");
            }
            // MiraServe 215617c (E308): the router and the backend must see one path.
            if !allow_url && target.contains('#') {
                return bad("must not contain '#' (an internal target has no fragment)");
            }
        }
    }
    // `$` only as `$0`..`$9`.
    let bytes = target.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'$' && !bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            return bad("may use '$' only as $0 to $9");
        }
    }
    Ok(())
}

fn check_rewrite_regex(what: &str, pattern: &str) -> Result<(), RenderError> {
    if pattern.is_empty() || pattern.len() > MAX_REWRITE_PATTERN_BYTES {
        return invalid(format!("rewrite {what} must be 1 to {MAX_REWRITE_PATTERN_BYTES} bytes"));
    }
    Ok(())
}

/// The Nginx product's `/\.(?!well-known)` without a look-ahead (MiraServe's
/// regular expressions have none): "/." followed by anything that does not
/// begin with `well-known`.
#[must_use]
pub fn hidden_path_pattern() -> String {
    let word: Vec<char> = "well-known".chars().collect();
    let mut tail = String::new();
    for c in word.iter().rev() {
        let esc = if *c == '-' { "\\-".to_owned() } else { c.to_string() };
        tail = if tail.is_empty() { format!("(?:$|[^{esc}])") } else { format!("(?:$|[^{esc}]|{c}{tail})") };
    }
    format!("/\\.{tail}")
}

/// [`hidden_path_pattern`] as a rule: 403.
#[must_use]
pub fn hidden_path_rule() -> crate::model::RewriteRule {
    crate::model::RewriteRule::new(&hidden_path_pattern(), crate::model::RewriteAction::Deny { status: 403 })
}

/// A list file: directly in [`crate::model::DENY_LIST_DIR`], a plain name
/// ending in `.list`.
fn check_deny_list_path(path: &str) -> Result<(), RenderError> {
    let name = path.strip_prefix(crate::model::DENY_LIST_DIR).and_then(|r| r.strip_prefix('/')).unwrap_or("");
    let ok = name.len() > ".list".len()
        && name.len() <= 128
        && name.ends_with(".list")
        && !name.starts_with('.')
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.'));
    if ok { Ok(()) } else { invalid(format!("address list '{path}' is not a file directly in {}", crate::model::DENY_LIST_DIR)) }
}

/// The address-list files a configuration this renderer wrote names: the
/// `deny-list "<file>" …` and `deny-list-exempt "<file>"` lines, each file
/// once, sorted. A list path is a plain name directly in
/// [`crate::model::DENY_LIST_DIR`] (no escapes), so the line is read exactly.
/// `None` when such a line is not in that form (a damaged or foreign file).
#[must_use]
pub fn deny_list_paths(kdl_text: &str) -> Option<Vec<String>> {
    let mut out = std::collections::BTreeSet::new();
    for line in kdl_text.lines() {
        let l = line.trim_start();
        if !l.starts_with("deny-list") {
            continue;
        }
        let rest = l.strip_prefix("deny-list-exempt ").or_else(|| l.strip_prefix("deny-list "))?;
        let quoted = rest.strip_prefix('"')?;
        let path = &quoted[..quoted.find('"')?];
        check_deny_list_path(path).ok()?;
        out.insert(path.to_owned());
    }
    Some(out.into_iter().collect())
}

/// `deny-list "<file>" label="<label>"` lines (MiraServe 0.1.11): at most
/// [`crate::model::MAX_SITE_DENY_LISTS`], each file once, labels
/// [`crate::model::label_ok`] and unique.
fn write_deny_lists(doc: &mut Doc, lists: &[crate::model::DenyList]) -> Result<(), RenderError> {
    let max = crate::model::MAX_SITE_DENY_LISTS;
    if lists.len() > max {
        return invalid(format!("{} address lists on a site: MiraServe takes at most {max}", lists.len()));
    }
    for (i, list) in lists.iter().enumerate() {
        check_deny_list_path(&list.path)?;
        if lists[..i].iter().any(|d| d.path == list.path) {
            return invalid(format!("address list '{}' is named twice on a site", list.path));
        }
        if !crate::model::label_ok(&list.label) {
            return invalid(format!("address list label '{}' is not 1-32 characters a-z, 0-9, '-', '_'", list.label));
        }
        if lists[..i].iter().any(|d| d.label == list.label) {
            return invalid(format!("address list label '{}' is used twice on a site", list.label));
        }
        doc.leaf("deny-list", &[kdl::string("address list", &list.path)?, kdl::prop("label", &kdl::string("address list label", &list.label)?)]);
    }
    Ok(())
}

/// The `rewrite { }` block of a site. `has_root`: the site serves files
/// (`if-not-file` needs a document root).
fn write_rewrites(doc: &mut Doc, rules: &[crate::model::RewriteRule], has_root: bool) -> Result<(), RenderError> {
    use crate::model::RewriteAction;
    if rules.is_empty() {
        return Ok(());
    }
    if rules.len() > MAX_REWRITE_RULES {
        return invalid(format!("{} rewrite rules: MiraServe takes at most {MAX_REWRITE_RULES} per site", rules.len()));
    }
    doc.open("rewrite", &[]);
    for r in rules {
        check_rewrite_regex("pattern", &r.pattern)?;
        let mut entries = vec![kdl::string("rewrite pattern", &r.pattern)?];
        match &r.action {
            RewriteAction::To { path } => {
                check_rewrite_target("target", path, false)?;
                entries.push(kdl::prop("to", &kdl::string("rewrite target", path)?));
            }
            RewriteAction::Redirect { target, status } => {
                check_rewrite_target("redirect", target, true)?;
                if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                    return invalid(format!("rewrite redirect status {status} is not 301, 302, 303, 307 or 308"));
                }
                entries.push(kdl::prop("redirect", &kdl::string("rewrite redirect", target)?));
                // Always written: MiraServe's default is 301, Apache's is 302.
                entries.push(kdl::prop("status", &status.to_string()));
            }
            RewriteAction::Deny { status } => {
                if !matches!(status, 403 | 404 | 410) {
                    return invalid(format!("rewrite deny status {status} is not 403, 404 or 410"));
                }
                entries.push(kdl::prop("deny", &status.to_string()));
            }
            RewriteAction::Pass => entries.push(kdl::prop("pass", &kdl::boolean(true))),
        }
        let file_tests = [r.if_not_file, r.if_not_regular_file, r.if_file, r.if_regular_file].iter().filter(|b| **b).count();
        if file_tests > 1 {
            return invalid("a rewrite rule takes one file test ('if-not-file', 'if-not-regular-file', 'if-file' or 'if-regular-file')");
        }
        if (r.if_file || r.if_regular_file) && !has_root {
            return invalid("a rewrite rule with a file test needs a site that serves files");
        }
        if r.if_file {
            entries.push(kdl::prop("if-file", &kdl::boolean(true)));
        }
        if r.if_regular_file {
            entries.push(kdl::prop("if-regular-file", &kdl::boolean(true)));
        }
        if r.if_not_file || r.if_not_regular_file {
            if !has_root {
                return invalid("a rewrite rule with a file test needs a site that serves files");
            }
            entries.push(kdl::prop(if r.if_not_file { "if-not-file" } else { "if-not-regular-file" }, &kdl::boolean(true)));
        }
        if let Some(host) = &r.host {
            check_hostname(host)?;
            entries.push(kdl::prop("host", &kdl::string("rewrite host", host)?));
        }
        if let Some(method) = &r.method {
            if method.is_empty() || method.len() > 16 || !method.chars().all(|c| c.is_ascii_uppercase()) {
                return invalid(format!("rewrite method '{method}' is not an upper-case method name"));
            }
            entries.push(kdl::prop("method", &kdl::string("rewrite method", method)?));
        }
        if let Some(query) = &r.query {
            check_rewrite_regex("query pattern", query)?;
            entries.push(kdl::prop("query", &kdl::string("rewrite query", query)?));
        }
        if let Some(h) = &r.header {
            check_header_name(&h.name)?;
            check_rewrite_regex("header pattern", &h.pattern)?;
            entries.push(kdl::prop("header", &kdl::string("rewrite header", &format!("{}={}", h.name, h.pattern))?));
        }
        if !r.keep_query {
            entries.push(kdl::prop("keep-query", &kdl::boolean(false)));
        }
        if let Some(label) = &r.label {
            if !crate::model::label_ok(label) {
                return invalid(format!("rewrite rule label '{label}' is not 1-32 characters a-z, 0-9, '-', '_' (starting with a letter or digit)"));
            }
            if rules.iter().filter(|o| o.label.as_deref() == Some(label.as_str())).count() > 1 {
                return invalid(format!("rewrite rule label '{label}' is used twice in one site"));
            }
            entries.push(kdl::prop("label", &kdl::string("rewrite rule label", label)?));
        }
        if r.conds.is_empty() {
            doc.leaf("rule", &entries);
            continue;
        }
        if r.conds.len() > crate::model::MAX_REWRITE_CONDS {
            return invalid(format!("{} conditions on one rewrite rule: MiraServe takes at most {}", r.conds.len(), crate::model::MAX_REWRITE_CONDS));
        }
        doc.open("rule", &entries);
        for c in &r.conds {
            use crate::model::CondSubject;
            check_rewrite_regex("condition pattern", &c.pattern)?;
            let pattern = kdl::string("rewrite condition", &c.pattern)?;
            match (c.subject, c.negate) {
                (CondSubject::Header, negate) => {
                    check_header_name(&c.name)?;
                    doc.leaf(if negate { "not-header" } else { "header" }, &[kdl::string("rewrite header name", &c.name)?, pattern]);
                }
                (CondSubject::Query, negate) => doc.leaf(if negate { "not-query" } else { "query" }, &[pattern]),
                (CondSubject::Host, negate) => doc.leaf(if negate { "not-host" } else { "host" }, &[pattern]),
                (CondSubject::ClientIp, negate) => {
                    check_ip_source(&c.pattern, false)?;
                    doc.leaf(if negate { "not-client-ip" } else { "client-ip" }, &[pattern]);
                }
            }
        }
        doc.close();
    }
    doc.close();
    Ok(())
}

/// An IP address or a CIDR range (and `all` when `all_ok`), as MiraServe's
/// `access` lines and `client-ip` conditions take it.
fn check_ip_source(source: &str, all_ok: bool) -> Result<(), RenderError> {
    if all_ok && source == "all" {
        return Ok(());
    }
    let (addr, bits) = match source.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (source, None),
    };
    let ip: std::net::IpAddr = addr.parse().map_err(|_| RenderError::Invalid(format!("'{source}' is not an IP address or a CIDR range")))?;
    if let Some(bits) = bits {
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let ok = !bits.is_empty() && bits.len() <= 3 && bits.chars().all(|c| c.is_ascii_digit()) && bits.parse::<u8>().is_ok_and(|b| b <= max);
        if !ok {
            return invalid(format!("'{source}' has no valid prefix length"));
        }
    }
    Ok(())
}

/// Headers MiraServe refuses to change (E309): message framing and the
/// connection.
pub const FORBIDDEN_RESPONSE_HEADERS: [&str; 10] = ["content-length", "content-encoding", "content-range", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer", "proxy-connection"];

/// A response header name MiraServe takes: an HTTP token (RFC 9110), not
/// one of [`FORBIDDEN_RESPONSE_HEADERS`].
pub fn check_response_header_name(name: &str) -> Result<(), RenderError> {
    let token = !name.is_empty() && name.len() <= 128 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !token {
        return invalid(format!("'{}' is not a header name", name.escape_debug()));
    }
    if FORBIDDEN_RESPONSE_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
        return invalid(format!("the header {name} describes the message or the connection; it cannot be changed"));
    }
    Ok(())
}

/// `headers { set "N" "v"; add "N" "v"; remove "N" }`.
fn write_headers(doc: &mut Doc, changes: &[crate::model::HeaderChange]) -> Result<(), RenderError> {
    use crate::model::HeaderAction;
    if changes.is_empty() {
        return Ok(());
    }
    if changes.len() > crate::model::MAX_HEADER_CHANGES {
        return invalid(format!("{} header changes: MiraServe takes at most {} per block", changes.len(), crate::model::MAX_HEADER_CHANGES));
    }
    doc.open("headers", &[]);
    for c in changes {
        check_response_header_name(&c.name)?;
        let name = kdl::string("header name", &c.name)?;
        match c.action {
            HeaderAction::Remove => doc.leaf("remove", &[name]),
            action => {
                if c.value.len() > crate::model::MAX_HEADER_VALUE_BYTES || c.value.chars().any(|ch| ch.is_control()) {
                    return invalid(format!("the value of header {} is longer than {} bytes or holds control characters", c.name, crate::model::MAX_HEADER_VALUE_BYTES));
                }
                let value = kdl::string("header value", &c.value)?;
                doc.leaf(if action == HeaderAction::Set { "set" } else { "add" }, &[name, value]);
            }
        }
    }
    doc.close();
    Ok(())
}

/// `access { allow "…"; deny "…" }`.
fn write_access(doc: &mut Doc, rules: &[crate::model::AccessRule]) -> Result<(), RenderError> {
    if rules.is_empty() {
        return Ok(());
    }
    if rules.len() > crate::model::MAX_ACCESS_RULES {
        return invalid(format!("{} access lines: MiraServe takes at most {}", rules.len(), crate::model::MAX_ACCESS_RULES));
    }
    doc.open("access", &[]);
    for r in rules {
        check_ip_source(&r.source, true)?;
        doc.leaf(if r.allow { "allow" } else { "deny" }, &[kdl::string("access source", &r.source)?]);
    }
    doc.close();
    Ok(())
}

/// `basic-auth "<file>" realm="…"`: an absolute path without `..`, a realm
/// of 1-128 characters without quotes, backslashes or control characters.
fn write_basic_auth(doc: &mut Doc, auth: &crate::model::BasicAuth) -> Result<(), RenderError> {
    // A hidden folder is fine here (cPanel keeps them in `~/.htpasswds`);
    // `.`, `..` and empty segments are not.
    let p = &auth.users_file;
    let path_ok = p.starts_with('/')
        && p.len() > 1
        && p.len() <= 1024
        && p[1..].split('/').all(|seg| !seg.is_empty() && seg != "." && seg != ".." && seg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@')));
    if !path_ok {
        return invalid(format!("basic-auth users file '{p}' is not a plain absolute path"));
    }
    let realm_ok = !auth.realm.is_empty() && auth.realm.chars().count() <= 128 && !auth.realm.chars().any(|c| c.is_control() || c == '"' || c == '\\');
    if !realm_ok {
        return invalid("a basic-auth realm has 1-128 characters without quotes, backslashes or control characters");
    }
    doc.leaf("basic-auth", &[kdl::string("basic-auth users file", &auth.users_file)?, kdl::prop("realm", &kdl::string("basic-auth realm", &auth.realm)?)]);
    Ok(())
}

/// Every part of a site's [`Guard`](crate::model::Guard).
fn write_guard(doc: &mut Doc, guard: &crate::model::Guard) -> Result<(), RenderError> {
    write_access(doc, &guard.access)?;
    if let Some(auth) = &guard.basic_auth {
        write_basic_auth(doc, auth)?;
    }
    write_headers(doc, &guard.headers)
}

fn check_header_name(name: &str) -> Result<(), RenderError> {
    let ok = !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok { Ok(()) } else { invalid(format!("rewrite header name '{name}' is not a header name")) }
}

/// A literal text as a regular expression: every character that means
/// something in a pattern gets a backslash. (Letters, digits, `-`, `_`, `/`
/// and non-ASCII letters mean nothing outside a class and stay.)
#[must_use]
pub fn regex_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if c.is_ascii() && !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/')) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Hotlink protection as ONE rewrite rule, the same decision the Nginx
/// product takes with `valid_referers [none] server_names <names…>`:
///
/// - only addresses that end in `.<extension>` (any case) are looked at;
/// - a `Referer` of `http://` or `https://` + one of `names` (any case),
///   followed by `/`, `:` (a port) or the end, is accepted — a name inside
///   a longer hostname or in the path is not;
/// - a request without `Referer` is accepted when `allow_empty`, refused
///   otherwise; any other `Referer` is refused;
/// - refused = 403, or a 302 to `redirect_to` (without the query string).
///
/// `names` are the site's own hostnames and the extra allowed domains.
/// They are checked (letters, digits, `.`, `-`) AND escaped.
///
/// # Errors
/// A name or extension that is not one, or more names than fit in
/// MiraServe's limits (16 conditions of 512 bytes).
pub fn hotlink_rule(names: &[String], extensions: &[String], allow_empty: bool, redirect_to: Option<&str>) -> Result<crate::model::RewriteRule, RenderError> {
    use crate::model::{RewriteAction, RewriteCond, RewriteRule};
    if extensions.is_empty() {
        return invalid("hotlink protection needs at least one file extension");
    }
    for e in extensions {
        if e.is_empty() || e.len() > 16 || !e.chars().all(|c| c.is_ascii_alphanumeric()) {
            return invalid(format!("'{e}' is not a file extension"));
        }
    }
    let pattern = format!(r"(?i)\.(?:{})$", extensions.join("|"));
    check_rewrite_regex("hotlink pattern", &pattern).map_err(|_| RenderError::Invalid("too many file extensions for one hotlink rule".to_owned()))?;

    let mut alternatives = Vec::new();
    for raw in names {
        let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        let host = name.as_str();
        let label_ok = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if host.is_empty() || host.len() > 253 || !host.split('.').all(label_ok) {
            return invalid(format!("'{raw}' is not a domain name"));
        }
        let alt = regex_literal(host);
        if !alternatives.contains(&alt) {
            alternatives.push(alt);
        }
    }
    if alternatives.is_empty() {
        return invalid("hotlink protection needs at least one allowed domain");
    }

    let action = match redirect_to {
        Some(url) => RewriteAction::Redirect { target: url.to_owned(), status: 302 },
        None => RewriteAction::Deny { status: 403 },
    };
    let mut rule = RewriteRule::new(&pattern, action);
    rule.keep_query = redirect_to.is_none();
    if allow_empty {
        // "The request has a Referer header" (also an empty one).
        rule.conds.push(RewriteCond::header("Referer", "^", false));
    }
    // "…and it is none of the allowed ones." As many names per condition
    // as fit in one pattern; all conditions must hold.
    const HEAD: &str = "(?i)^https?://(?:";
    const TAIL: &str = ")(?:[/:]|$)";
    let mut group = String::new();
    for alt in alternatives {
        if HEAD.len() + alt.len() + TAIL.len() > MAX_REWRITE_PATTERN_BYTES {
            return invalid("an allowed domain is too long for a hotlink rule");
        }
        if !group.is_empty() && HEAD.len() + group.len() + 1 + alt.len() + TAIL.len() > MAX_REWRITE_PATTERN_BYTES {
            rule.conds.push(RewriteCond::header("Referer", &format!("{HEAD}{group}{TAIL}"), true));
            group.clear();
        }
        if !group.is_empty() {
            group.push('|');
        }
        group.push_str(&alt);
    }
    rule.conds.push(RewriteCond::header("Referer", &format!("{HEAD}{group}{TAIL}"), true));
    if rule.conds.len() > crate::model::MAX_REWRITE_CONDS {
        return invalid("too many allowed domains for one hotlink rule on MiraServe (the names must fit in 15 conditions of 512 bytes)");
    }
    Ok(rule)
}

fn check_listen_addr(addr: &str) -> Result<(), RenderError> {
    let ok = addr.rsplit_once(':').is_some_and(|(host, port)| {
        port.parse::<u16>().is_ok_and(|p| p > 0)
            && host.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '[' | ']'))
    });
    if ok { Ok(()) } else { invalid(format!("'{addr}' is not a listen address (':443', '127.0.0.1:8443', '[::]:443')")) }
}

fn check_name(field: &str, name: &str) -> Result<(), RenderError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && name != "root";
    if ok { Ok(()) } else { invalid(format!("{field} '{name}' is not a valid unprivileged account name")) }
}

fn secs(n: u32) -> String {
    format!("\"{n}s\"")
}

// ── server ──────────────────────────────────────────────────────────────────

/// The body limit written for the server: the largest of the server's own
/// and every site's, capped at what MiraServe accepts. `None`: MiraServe's
/// default (10 MiB).
#[must_use]
pub fn effective_body_limit(server: &ServerModel, sites: &[SiteModel]) -> Option<u64> {
    server
        .limits
        .max_body_bytes
        .into_iter()
        .chain(sites.iter().filter_map(|s| s.max_body_bytes))
        .max()
        .map(|b| b.clamp(1024, MAX_BODY_BYTES))
}

fn write_tls(doc: &mut Doc, pair: Option<&TlsPair>, extra: &[(&'static str, bool)], label: &str) -> Result<(), RenderError> {
    if pair.is_none() && extra.is_empty() {
        return Ok(());
    }
    doc.open("tls", &[]);
    if let Some(pair) = pair {
        check_abs_path(&format!("{label} certificate"), &pair.cert)?;
        check_abs_path(&format!("{label} private key"), &pair.key)?;
        doc.leaf("cert", &[kdl::string("certificate path", &pair.cert)?]);
        doc.leaf("key", &[kdl::string("private key path", &pair.key)?]);
    }
    for (name, value) in extra {
        doc.leaf(name, &[kdl::boolean(*value)]);
    }
    doc.close();
    Ok(())
}

/// The `server { }` block. `body_limit` comes from [`effective_body_limit`].
pub fn render_server(server: &ServerModel, body_limit: Option<u64>) -> Result<String, RenderError> {
    if server.listeners.is_empty() {
        return invalid("the web server needs at least one listener");
    }
    let mut doc = Doc::new();
    doc.comment("Managed by Amira (amira-miraserve). Do not edit: the panel rewrites this file.");
    doc.open("server", &[]);
    for l in &server.listeners {
        check_listen_addr(&l.addr)?;
        let mut entries = vec![kdl::string("listen address", &l.addr)?];
        if l.redirect_https {
            entries.push(kdl::prop("redirect-https", &kdl::boolean(true)));
        } else {
            if l.protocols.is_empty() {
                return invalid(format!("listener '{}' has no protocol", l.addr));
            }
            let mut protos = l.protocols.clone();
            protos.sort_by(|a, b| b.cmp(a));
            protos.dedup();
            let list: Vec<&str> = protos.iter().map(|p| p.as_str()).collect();
            entries.push(kdl::prop("protocols", &kdl::string("protocols", &list.join(","))?));
        }
        doc.leaf("listen", &entries);
    }
    if server.default_tls.is_some() || server.tls12 || !server.pqc_hybrid {
        doc.open("tls", &[]);
        if server.tls12 {
            doc.leaf("min-version", &["\"1.2\"".to_owned()]);
        }
        if let Some(pair) = &server.default_tls {
            check_abs_path("default certificate", &pair.cert)?;
            check_abs_path("default private key", &pair.key)?;
            doc.leaf("cert", &[kdl::string("certificate path", &pair.cert)?]);
            doc.leaf("key", &[kdl::string("private key path", &pair.key)?]);
        }
        if !server.pqc_hybrid {
            doc.leaf("pqc-hybrid", &[kdl::boolean(false)]);
        }
        doc.close();
    }

    if let Some(webroot) = &server.acme_webroot {
        check_abs_path("ACME webroot", webroot)?;
        doc.leaf("acme-webroot", &[kdl::string("ACME webroot", webroot)?]);
    }
    if let Some(exempt) = &server.deny_list_exempt {
        check_deny_list_path(exempt)?;
        doc.leaf("deny-list-exempt", &[kdl::string("exempt list", exempt)?]);
    }

    doc.open("sandbox", &[]);
    if let Some(user) = &server.sandbox.user {
        check_name("sandbox user", user)?;
        doc.leaf("user", &[kdl::string("sandbox user", user)?]);
    }
    if let Some(group) = &server.sandbox.group {
        check_name("sandbox group", group)?;
        doc.leaf("group", &[kdl::string("sandbox group", group)?]);
    }
    doc.leaf("landlock", &[kdl::boolean(server.sandbox.landlock)]);
    doc.leaf("seccomp", &[kdl::string("seccomp", server.sandbox.seccomp.as_str())?]);
    for (name, trees) in [("read-tree", &server.sandbox.read_trees), ("socket-tree", &server.sandbox.socket_trees)] {
        let mut sorted: Vec<&String> = trees.iter().collect();
        sorted.sort();
        sorted.dedup();
        if sorted.is_empty() {
            continue;
        }
        let mut entries = Vec::with_capacity(sorted.len());
        for tree in sorted {
            check_abs_path("sandbox tree", tree)?;
            entries.push(kdl::string("sandbox tree", tree)?);
        }
        doc.leaf(name, &entries);
    }
    doc.close();

    if server.upstream_response_timeout_secs.is_some() || server.min_response_rate_bps.is_some() {
        doc.open("timeouts", &[]);
        if let Some(t) = server.upstream_response_timeout_secs {
            doc.leaf("upstream-response-timeout", &[secs(t.clamp(1, 3600))]);
        }
        if let Some(rate) = server.min_response_rate_bps {
            doc.leaf("min-response-rate-bytes-per-sec", &[rate.max(1).to_string()]);
        }
        doc.close();
    }

    let lim = &server.limits;
    if body_limit.is_some() || lim.max_connections.is_some() || lim.max_connections_per_ip.is_some() || !lim.trusted_proxies.is_empty() {
        doc.open("limits", &[]);
        if let Some(bytes) = body_limit {
            let kib = bytes.clamp(1024, MAX_BODY_BYTES).div_ceil(1024);
            doc.leaf("max-body-bytes", &[format!("\"{kib}KiB\"")]);
        }
        if let Some(n) = lim.max_connections {
            doc.leaf("max-connections", &[n.to_string()]);
        }
        if let Some(n) = lim.max_connections_per_ip {
            doc.leaf("max-connections-per-ip", &[n.to_string()]);
        }
        if !lim.trusted_proxies.is_empty() {
            let mut cidrs: Vec<&String> = lim.trusted_proxies.iter().collect();
            cidrs.sort();
            cidrs.dedup();
            let mut entries = Vec::with_capacity(cidrs.len());
            for cidr in cidrs {
                if let Some(problem) = trusted_proxy_problem(cidr) {
                    return invalid(format!("trusted proxy {problem}"));
                }
                entries.push(kdl::string("trusted proxy", cidr)?);
            }
            doc.leaf("trusted-proxies", &entries);
        }
        doc.close();
    }
    let mut roots: Vec<&String> = server.allow_docroots.iter().collect();
    roots.sort();
    roots.dedup();
    for root in roots {
        check_abs_path("allowed document root", root)?;
        doc.leaf("allow-docroot", &[kdl::string("allowed document root", root)?]);
    }
    doc.close();
    Ok(doc.finish())
}

// ── site ────────────────────────────────────────────────────────────────────

fn write_proxy(doc: &mut Doc, proxy: &ProxySpec, primary_host: &str) -> Result<(), RenderError> {
    if proxy.upstreams.is_empty() {
        return invalid("a proxy needs at least one upstream");
    }
    doc.open("reverse-proxy", &[]);
    for up in &proxy.upstreams {
        check_upstream_url(&up.url)?;
        let mut entries = vec![kdl::string("upstream", &up.url)?];
        if up.weight > 1 {
            entries.push(kdl::prop("weight", &up.weight.min(1000).to_string()));
        }
        doc.leaf("upstream", &entries);
    }
    if proxy.upstreams.len() > 1 || proxy.policy != crate::model::LbPolicy::RoundRobin {
        doc.leaf("lb-policy", &[kdl::string("policy", proxy.policy.as_str())?]);
    }
    if proxy.streaming {
        doc.leaf("streaming-flush", &["\"immediate\"".to_owned()]);
    }
    if proxy.preserve_host {
        doc.leaf("preserve-host", &[kdl::boolean(true)]);
    }
    if proxy.strip_prefix {
        doc.leaf("strip-prefix", &[kdl::boolean(true)]);
    }
    if !proxy.websocket {
        doc.leaf("allow-upgrades", &[kdl::boolean(false)]);
    }
    if let Some(hc) = &proxy.health_check {
        write_health_check(doc, hc, proxy.preserve_host.then_some(primary_host))?;
    }
    if let Some(t) = proxy.response_timeout_secs {
        doc.leaf("upstream-response-timeout", &[secs(t.clamp(1, 3600))]);
    }
    if let Some(t) = proxy.body_idle_timeout_secs {
        doc.leaf("upstream-body-idle-timeout", &[secs(t.clamp(1, 86_400))]);
    }
    doc.close();
    Ok(())
}

fn write_health_check(doc: &mut Doc, hc: &HealthCheck, host: Option<&str>) -> Result<(), RenderError> {
    let path_ok = hc.path.starts_with('/')
        && hc.path.len() <= 512
        && hc.path.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '~' | '?' | '=' | '&' | '%'));
    if !path_ok {
        return invalid(format!("health check path '{}' must start with '/' and hold plain URL characters", hc.path));
    }
    let interval = hc.interval_secs.clamp(1, 3600);
    let mut entries = vec![kdl::prop("path", &kdl::string("health check path", &hc.path)?), kdl::prop("interval", &secs(interval))];
    if let Some(t) = hc.timeout_secs {
        // MiraServe wants the timeout strictly below the interval.
        if interval > 1 {
            entries.push(kdl::prop("timeout", &secs(t.clamp(1, interval - 1))));
        }
    }
    if let Some(n) = hc.unhealthy_threshold {
        entries.push(kdl::prop("unhealthy-threshold", &n.clamp(1, 100).to_string()));
    }
    if let Some(host) = host {
        // Required with preserve-host, refused without it.
        entries.push(kdl::prop("host", &kdl::string("health check host", host)?));
    }
    doc.leaf("health-check", &entries);
    Ok(())
}

fn try_files(doc: &mut Doc, pattern: &str, candidates: &[&str]) -> Result<(), RenderError> {
    doc.open("route", &[kdl::string("route pattern", pattern)?]);
    let mut entries = Vec::with_capacity(candidates.len());
    for c in candidates {
        entries.push(kdl::string("try-files candidate", c)?);
    }
    doc.leaf("try-files", &entries);
    doc.close();
    Ok(())
}

/// A front-controller folder: `/` or `/blog` (one or more plain segments).
fn check_front_controller(folder: &str) -> Result<(), RenderError> {
    let sub = folder.trim_matches('/');
    let ok = folder.starts_with('/')
        && sub.len() <= 200
        && (sub.is_empty()
            || sub.split('/').all(|s| !s.is_empty() && !s.starts_with('.') && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))));
    if ok { Ok(()) } else { invalid(format!("front controller folder '{folder}' is not a plain path")) }
}

/// Exact patterns first, then prefixes from the longest to the shortest, so
/// no route hides a later one.
fn pattern_rank(pattern: &str) -> (u8, std::cmp::Reverse<usize>, String) {
    let kind = if pattern.starts_with("*.") {
        1
    } else if pattern.ends_with("/*") {
        2
    } else {
        0
    };
    (kind, std::cmp::Reverse(pattern.len()), pattern.to_owned())
}

/// The site's block(s), with the hostnames in `hosts` (the caller removes
/// the ones another site already owns): one `site { }` block, and a second
/// one for the names of [`SiteModel::host_redirect`].
pub fn render_site_with_hosts(site: &SiteModel, hosts: &[String], panel: &PanelPaths) -> Result<String, RenderError> {
    render_site_blocks(site, hosts, panel).map(|(text, _)| text)
}

/// The names of `hosts` that only redirect, and the redirect.
fn redirecting_hosts<'a>(site: &'a SiteModel, hosts: &[String]) -> Option<(Vec<String>, &'a crate::model::HostRedirect)> {
    let hr = site.host_redirect.as_ref().filter(|_| !site.suspended)?;
    let names: Vec<String> = hosts.iter().skip(1).filter(|h| hr.hosts.contains(h)).cloned().collect();
    (!names.is_empty()).then_some((names, hr))
}

/// The site's rewrite rules as the names that only redirect run them:
/// first match wins, so the order and every exception stay. A refusal
/// without a file test is kept as it is; any other rule without a file test
/// becomes a plain `pass` with the same pattern and conditions (a request it
/// matches is not refused by a later rule, and goes on to the redirect).
/// These names serve no files, so a refusal with a file test is left out,
/// and the rules after the first other rule with a file test are not
/// copied (that test decided which of them the site reaches). The panel's
/// own refusals — the AI Security Guard's paths, Bot Protection, the
/// certificate authority's path, hotlink protection — come before the site's
/// and the imported rules, so they always stay. Passes after the last
/// refusal are dropped: no refusal, no rules. Pure.
fn redirect_block_rules(rules: &[crate::model::RewriteRule]) -> Vec<crate::model::RewriteRule> {
    let mut out: Vec<crate::model::RewriteRule> = Vec::new();
    for r in rules {
        let file_test = r.if_not_file || r.if_not_regular_file || r.if_file || r.if_regular_file;
        match (&r.action, file_test) {
            (crate::model::RewriteAction::Deny { .. }, false) => out.push(r.clone()),
            (crate::model::RewriteAction::Deny { .. }, true) => {}
            (_, true) => break,
            (_, false) => out.push(crate::model::RewriteRule { action: crate::model::RewriteAction::Pass, keep_query: true, label: None, ..r.clone() }),
        }
    }
    while out.last().is_some_and(|r| !matches!(r.action, crate::model::RewriteAction::Deny { .. })) {
        out.pop();
    }
    out
}

/// The block of the hostnames that only redirect.
fn render_host_redirect(site: &SiteModel, names: &[String], hr: &crate::model::HostRedirect, panel: &PanelPaths) -> Result<String, RenderError> {
    check_redirect_target(&hr.target)?;
    if !hr.target.starts_with("https://") && !hr.target.starts_with("http://") {
        return invalid(format!("host redirect target '{}' must name the host to go to", hr.target));
    }
    if !matches!(hr.status, 301 | 302 | 307 | 308) {
        return invalid(format!("redirect status {} is not 301, 302, 307 or 308", hr.status));
    }
    let mut entries = Vec::with_capacity(names.len());
    for name in names {
        check_hostname(name)?;
        entries.push(kdl::string("hostname", name)?);
    }
    let mut doc = Doc::new();
    doc.comment(&format!("site {} (names that redirect)", site.id));
    doc.open("site", &entries);
    doc.leaf("security-headers", &[kdl::string("security headers", site.security_headers.as_str())?]);
    let tls_extra: &[(&'static str, bool)] = if site.compat_tls_1_2 { &[("compat-tls-1-2", true)] } else { &[] };
    write_tls(&mut doc, site.tls.as_ref(), tls_extra, "site")?;
    // A refused address is refused on these names too.
    write_deny_lists(&mut doc, &site.deny_lists)?;
    // The names that redirect answer plain HTTP as the site does (no
    // password here: they only redirect).
    write_http(&mut doc, site.http, false);
    // A request the site refuses (Bot Protection, the AI Security Guard,
    // hotlink protection, its own and its imported refusal rules) is refused
    // on these names too, before the redirect ([`redirect_block_rules`]),
    // with the certificate authority's path passed first as on the site.
    let rules = redirect_block_rules(&site.rewrites);
    if !rules.is_empty() {
        let mut all = Vec::with_capacity(rules.len() + 1);
        if panel.acme_webroot.is_some() {
            all.push(crate::model::RewriteRule::new(r"^/\.well-known/acme-challenge/", crate::model::RewriteAction::Pass));
        }
        all.extend(rules);
        write_rewrites(&mut doc, &all, false)?;
    }
    // The certificate of the site names these hosts too: they must answer
    // the certificate authority themselves.
    if let Some(webroot) = &panel.acme_webroot {
        check_abs_path("ACME webroot", webroot)?;
        doc.open("route", &[kdl::string("route pattern", ACME_ROUTE)?]);
        doc.leaf("root", &[kdl::string("ACME webroot", webroot)?]);
        doc.open("static", &[]);
        doc.close();
        doc.close();
    }
    doc.open("route", &[kdl::string("route pattern", "/*")?]);
    let mut redirect = vec![kdl::string("redirect target", &hr.target)?];
    if hr.status != 301 {
        redirect.push(kdl::prop("status", &hr.status.to_string()));
    }
    doc.leaf("redirect", &redirect);
    doc.close();
    doc.close();
    Ok(doc.finish())
}

/// A site's `http` node (MiraServe 0.1.3): `http "redirect"`, `http "serve"`,
/// or `http "serve" credentials=#true` when the site has a password and
/// asked for it over plain HTTP. `None` writes nothing.
fn write_http(doc: &mut Doc, mode: Option<crate::model::HttpMode>, password: bool) {
    match mode {
        None => {}
        Some(crate::model::HttpMode::Redirect) => doc.leaf("http", &["\"redirect\"".to_owned()]),
        Some(crate::model::HttpMode::Serve { credentials }) => {
            let mut entries = vec!["\"serve\"".to_owned()];
            if credentials && password {
                entries.push(kdl::prop("credentials", &kdl::boolean(true)));
            }
            doc.leaf("http", &entries);
        }
    }
}

/// [`render_site_with_hosts`], and how many `site` blocks were written.
fn render_site_blocks(site: &SiteModel, hosts: &[String], panel: &PanelPaths) -> Result<(String, usize), RenderError> {
    if hosts.is_empty() {
        return invalid("the site has no hostname");
    }
    if let Some((names, hr)) = redirecting_hosts(site, hosts) {
        let own: Vec<String> = hosts.iter().filter(|h| !names.contains(h)).cloned().collect();
        let mut plain = site.clone();
        plain.host_redirect = None;
        let (mut text, blocks) = render_site_blocks(&plain, &own, panel)?;
        text.push('\n');
        text.push_str(&render_host_redirect(site, &names, hr, panel)?);
        return Ok((text, blocks + 1));
    }
    let mut seen = BTreeSet::new();
    let mut host_entries = Vec::with_capacity(hosts.len());
    for host in hosts {
        check_hostname(host)?;
        if seen.insert(host.as_str()) {
            host_entries.push(kdl::string("hostname", host)?);
        }
    }
    let primary = hosts[0].as_str();

    let mut doc = Doc::new();
    doc.comment(&format!("site {}", site.id));
    doc.open("site", &host_entries);

    let php = matches!(site.kind, SiteKind::Php { .. });
    if site.wordpress_hardened && php && !site.suspended {
        doc.leaf("preset", &["\"wordpress-hardened\"".to_owned()]);
    }
    doc.leaf("security-headers", &[kdl::string("security headers", site.security_headers.as_str())?]);
    let tls_extra: &[(&'static str, bool)] = if site.compat_tls_1_2 { &[("compat-tls-1-2", true)] } else { &[] };
    write_tls(&mut doc, site.tls.as_ref(), tls_extra, "site")?;
    // Plain HTTP (MiraServe 0.1.3). `credentials` only with the password it
    // is about (a suspended site has none).
    let password = !site.suspended && site.guard.basic_auth.is_some();
    write_http(&mut doc, site.http, password);
    // Address lists apply while the site is suspended too.
    write_deny_lists(&mut doc, &site.deny_lists)?;
    // The site's guard (headers, visitor list, password); a suspended site
    // answers its 503 page to everyone.
    if !site.suspended {
        write_guard(&mut doc, &site.guard)?;
        // A custom error page never names the users file or its folder
        // (an error page is served as it is).
        if let Some(auth) = &site.guard.basic_auth {
            let folder = auth.users_file.rsplit_once('/').map_or("", |(d, _)| d);
            if let Some(page) = site.error_pages.values().find(|p| **p == auth.users_file || (!folder.is_empty() && p.starts_with(&format!("{folder}/")))) {
                return invalid(&format!("the error page '{page}' is the users file or in its folder"));
            }
        }
        // (A suspended site serves the panel's page: no owner folder.)
        if let Some(dir) = &site.owner_dir {
            if !dir.starts_with('/') || dir.len() < 2 || dir.ends_with('/') || dir.split('/').any(|c| c == ".." || c == ".") || dir.contains("//") {
                return invalid(&format!("owner-dir '{dir}' must be an absolute folder path without '.', '..' or a trailing '/'"));
            }
            // MiraServe 39c87f3: an absolute error page of an owner-dir site
            // must be inside the account (else it is ignored) — refused here.
            if let Some(page) = site.error_pages.values().find(|p| p.starts_with('/') && !p.starts_with(&format!("{dir}/"))) {
                return invalid(&format!("the error page '{page}' is outside the site's owner-dir '{dir}'"));
            }
            doc.leaf("owner-dir", &[kdl::string("owner-dir", dir)?]);
        }
    }

    // What the site serves, or the suspended page in its place.
    let suspended_root = if site.suspended {
        match &panel.suspended_root {
            Some(root) => Some(root.as_str()),
            None => return invalid("the site is suspended and no suspended page is configured"),
        }
    } else {
        None
    };

    let site_root: Option<&str> = match (&site.kind, suspended_root) {
        (_, Some(root)) => Some(root),
        (SiteKind::Static { root, .. } | SiteKind::Php { root, .. }, None) => Some(root.as_str()),
        (SiteKind::ReverseProxy { .. } | SiteKind::LoadBalancer { .. }, None) => None,
    };
    if let Some(root) = site_root {
        check_abs_path("document root", root)?;
        doc.leaf("root", &[kdl::string("document root", root)?]);
    }
    // A PHP site looks for index.php first (MiraServe ad2c52e), as the Nginx
    // template does: the placeholder index.html of a new site no longer
    // hides an application put next to it.
    if php && suspended_root.is_none() {
        doc.leaf("index", &["\"index.php\"".to_owned(), "\"index.html\"".to_owned(), "\"index.htm\"".to_owned()]);
    }

    // Error pages. A relative path is read inside the document root, so a
    // site without one (a proxy) can only use absolute paths.
    let mut pages: Vec<(u16, String)> = Vec::new();
    if let Some(root) = suspended_root {
        pages.push((503, format!("{}/index.html", root.trim_end_matches('/'))));
    } else {
        for (&status, path) in &site.error_pages {
            if !(400..=599).contains(&status) {
                return invalid(format!("error page status {status} is not between 400 and 599"));
            }
            if path.starts_with('/') {
                // The panel's own copies of an owner-dir site live in
                // `<home>/.amira/error-pages/<site>/` (Solo): that one hidden
                // folder, at exactly that place, is allowed; every other
                // segment is checked as usual.
                let parts: Vec<&str> = path.splitn(5, '/').collect();
                if parts.len() == 5 && parts[1] == "home" && parts[3] == ".amira" && parts[4].starts_with("error-pages/") {
                    check_abs_path("error page", &format!("/home/{}/amira/{}", parts[2], parts[4]))?;
                } else {
                    check_abs_path("error page", path)?;
                }
            } else if site_root.is_none() {
                continue;
            } else {
                let ok = !path.is_empty()
                    && path.split('/').all(|s| !s.is_empty() && s != ".." && !s.starts_with('.') && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')));
                if !ok {
                    return invalid(format!("error page '{path}' is not a plain path inside the document root"));
                }
            }
            pages.push((status, path.clone()));
        }
    }
    if !pages.is_empty() {
        doc.open("error-pages", &[]);
        for (status, path) in &pages {
            doc.leaf("page", &[status.to_string(), kdl::string("error page", path)?]);
        }
        doc.close();
    }

    // Rewrite rules run before every route — also before the ACME route
    // below. So the first rule passes the certificate authority's requests
    // on unchanged, and a customer's catch-all cannot take them. (MiraServe's
    // built-in ACME responder answers before the rules; the panel's client
    // writes its tokens to a webroot instead, and those need this rule —
    // measured on cae664d.)
    // A suspended site has no rules.
    // A site that serves files refuses hidden paths (`/.env`,
    // `/.git/config`, `/sub/.htaccess`) with 403, as the Nginx product's
    // `location ~ /\.(?!well-known) { deny all; }` does. MiraServe 149324c
    // hides them from static serving, but a try-files fallback would hand
    // them to the front controller (`/index.php`) or the SPA page.
    // The rule is FIRST after the certificate authority's path, so an
    // imported front-controller rule (`^(.*)$ → /index.php`) never sees
    // such a path. `/.well-known/…` is not refused, so a customer's rule for
    // it (Nextcloud's carddav) still runs.
    let hidden = suspended_root.is_none() && matches!(site.kind, SiteKind::Static { .. } | SiteKind::Php { .. });
    if suspended_root.is_none() && (!site.rewrites.is_empty() || hidden) {
        let mut rules = Vec::with_capacity(site.rewrites.len() + 2);
        if panel.acme_webroot.is_some() {
            rules.push(crate::model::RewriteRule::new(r"^/\.well-known/acme-challenge/", crate::model::RewriteAction::Pass));
        }
        if hidden {
            rules.push(hidden_path_rule());
        }
        rules.extend(site.rewrites.iter().cloned());
        write_rewrites(&mut doc, &rules, site_root.is_some())?;
    }

    // 1. The panel's ACME client (HTTP-01). MiraServe's port-80 listener
    //    sends the authority's request to HTTPS, where this route answers.
    if let Some(webroot) = &panel.acme_webroot {
        check_abs_path("ACME webroot", webroot)?;
        doc.open("route", &[kdl::string("route pattern", ACME_ROUTE)?]);
        doc.leaf("root", &[kdl::string("ACME webroot", webroot)?]);
        doc.open("static", &[]);
        doc.close();
        doc.close();
    }

    if suspended_root.is_some() {
        // Every path — script names too — answers 503 with the suspended
        // page (`respond`, MiraServe e9131dd; before it `*.php` had to be
        // sent to `/` with a 307 first).
        doc.open("route", &[kdl::string("route pattern", "/*")?]);
        doc.leaf("respond", &["503".to_owned()]);
        doc.close();
        doc.close();
        return Ok((doc.finish(), 1));
    }

    let mut used: BTreeSet<String> = BTreeSet::new();
    used.insert(ACME_ROUTE.to_owned());

    // 2. Redirects: exact paths, then file types, then folders from the
    //    longest. MiraServe takes the first route that matches, so an exact
    //    redirect wins over the site's PHP and file routes below.
    let mut redirects: Vec<_> = site.redirects.iter().collect();
    redirects.sort_by_key(|r| pattern_rank(&r.pattern));
    for r in redirects {
        check_pattern(&r.pattern)?;
        check_redirect_route(&r.pattern, &r.target)?;
        if !matches!(r.status, 301 | 302 | 307 | 308) {
            return invalid(format!("redirect status {} is not 301, 302, 307 or 308", r.status));
        }
        if !used.insert(r.pattern.clone()) {
            return invalid(format!("route '{}' is defined twice", r.pattern));
        }
        doc.open("route", &[kdl::string("route pattern", &r.pattern)?]);
        let mut entries = vec![kdl::string("redirect target", &r.target)?];
        if r.status != 301 {
            entries.push(kdl::prop("status", &r.status.to_string()));
        }
        doc.leaf("redirect", &entries);
        doc.close();
    }
    let whole_site_redirect = site.redirects.iter().any(|r| r.pattern == "/*");

    // 3. Extra proxied paths, 4. extra static paths.
    let mut proxy_routes: Vec<_> = site.proxy_routes.iter().collect();
    proxy_routes.sort_by_key(|r| pattern_rank(&r.pattern));
    for r in proxy_routes {
        check_pattern(&r.pattern)?;
        if r.pattern == "/*" || r.pattern.starts_with("*.") {
            return invalid(format!("extra route '{}' would take the whole site", r.pattern));
        }
        if r.proxy.strip_prefix && !r.pattern.ends_with("/*") {
            return invalid(format!("route '{}' removes its prefix, so it must be a folder route ('/tool/*')", r.pattern));
        }
        if !used.insert(r.pattern.clone()) {
            return invalid(format!("route '{}' is defined twice", r.pattern));
        }
        doc.open("route", &[kdl::string("route pattern", &r.pattern)?]);
        write_proxy(&mut doc, &r.proxy, primary)?;
        write_headers(&mut doc, &r.headers)?;
        doc.close();
    }
    let mut static_routes: Vec<_> = site.static_routes.iter().collect();
    static_routes.sort_by_key(|r| pattern_rank(&r.pattern));
    for r in static_routes {
        check_pattern(&r.pattern)?;
        if r.pattern == "/*" || r.pattern.starts_with("*.") {
            return invalid(format!("extra route '{}' would take the whole site", r.pattern));
        }
        if !used.insert(r.pattern.clone()) {
            return invalid(format!("route '{}' is defined twice", r.pattern));
        }
        check_abs_path("static route root", &r.root)?;
        doc.open("route", &[kdl::string("route pattern", &r.pattern)?]);
        doc.leaf("root", &[kdl::string("static route root", &r.root)?]);
        doc.open("static", &[]);
        doc.close();
        doc.close();
    }

    // A redirect of every path leaves nothing for the site's own routes
    // (MiraServe refuses a route hidden by an earlier one).
    if whole_site_redirect {
        doc.close();
        return Ok((doc.finish(), 1));
    }

    // 5. The site's own content.
    match &site.kind {
        SiteKind::Static { spa_fallback, .. } => {
            if *spa_fallback {
                try_files(&mut doc, "/*", &["{path}", "{path}/", "/index.html"])?;
            } else {
                try_files(&mut doc, "/*", &["{path}", "{path}/", "=404"])?;
            }
        }
        SiteKind::Php { fpm_socket, front_controllers, spa_fallback, fastcgi_timeout_secs, max_streamed_answers, .. } => {
            check_abs_path("PHP-FPM socket", fpm_socket)?;
            let mut entries = vec![kdl::string("PHP-FPM socket", &format!("unix:{fpm_socket}"))?];
            if let Some(t) = fastcgi_timeout_secs {
                entries.push(kdl::prop("timeout", &secs((*t).clamp(1, 300))));
            }
            // MiraServe 0.1.2: answers above 32 MiB are streamed, each
            // holding a worker of the pool; this pool's own cap (1..10000).
            if let Some(n) = max_streamed_answers {
                entries.push(kdl::prop("max-streamed-answers", &(*n).clamp(1, 10_000).to_string()));
            }
            // MiraServe 811ab8d: a request that was handed to PHP-FPM and
            // lost (a graceful reload of the pool drops connections for a
            // moment) is answered with 502 unless this is set; with it a
            // GET, HEAD or OPTIONS is sent once more. POST never is.
            entries.push(kdl::prop("replay-safe-methods", &kdl::boolean(true)));
            doc.open("route", &[kdl::string("route pattern", "*.php")?]);
            doc.leaf("fastcgi-pass", &entries);
            doc.close();

            let mut folders: BTreeSet<String> = BTreeSet::new();
            for f in front_controllers {
                check_front_controller(f)?;
                folders.insert(f.trim_matches('/').to_owned());
            }
            let root_fc = folders.remove("");
            // Longest sub-folder first.
            let mut subs: Vec<String> = folders.into_iter().collect();
            subs.sort_by_key(|s| (std::cmp::Reverse(s.len()), s.clone()));
            for sub in subs {
                let pattern = format!("/{sub}/*");
                if !used.insert(pattern.clone()) {
                    continue;
                }
                let fallback = format!("/{sub}/index.php?{{query}}");
                try_files(&mut doc, &pattern, &["{path}", "{path}/", &fallback])?;
            }
            if root_fc {
                try_files(&mut doc, "/*", &["{path}", "{path}/", "/index.php?{query}"])?;
            } else if *spa_fallback {
                try_files(&mut doc, "/*", &["{path}", "{path}/", "/index.html"])?;
            } else {
                // A folder's index.php is found by `{path}/` (the document
                // root too since MiraServe 16fb097).
                try_files(&mut doc, "/*", &["{path}", "{path}/", "=404"])?;
            }
        }
        SiteKind::ReverseProxy { proxy } | SiteKind::LoadBalancer { proxy } => {
            if proxy.strip_prefix {
                return invalid("a site's own proxy cannot remove a prefix (there is none on '/*')");
            }
            doc.open("route", &[kdl::string("route pattern", "/*")?]);
            write_proxy(&mut doc, proxy, primary)?;
            doc.close();
        }
    }
    doc.close();
    Ok((doc.finish(), 1))
}

/// One `site { }` block with all of the site's own hostnames.
pub fn render_site(site: &SiteModel, panel: &PanelPaths) -> Result<String, RenderError> {
    render_site_with_hosts(site, &site.hosts, panel)
}

/// The whole file: the server block, then every site that renders. A
/// hostname belongs to the first site that names it; a later site loses that
/// alias (two Nginx blocks with the same `server_name` only warn, MiraServe
/// refuses the file). Sites that cannot be rendered are listed in
/// [`Rendered::skipped`], not written.
pub fn render_config(server: &ServerModel, sites: &[SiteModel], panel: &PanelPaths) -> Result<Rendered, RenderError> {
    let mut text = render_server(server, effective_body_limit(server, sites))?;
    let mut spans = Vec::new();
    let mut skipped = Vec::new();
    let mut taken: BTreeSet<String> = BTreeSet::new();
    let mut ids: BTreeSet<&str> = BTreeSet::new();

    // Primary hostnames are reserved first: a site never loses its own name
    // to another site's alias.
    let primaries: BTreeSet<&str> = sites.iter().filter_map(|s| s.hosts.first().map(String::as_str)).collect();

    for site in sites {
        if !ids.insert(site.id.as_str()) {
            skipped.push(SkippedSite { id: site.id.clone(), reason: "another site has the same id".to_owned() });
            continue;
        }
        let mut hosts: Vec<String> = Vec::new();
        for (i, host) in site.hosts.iter().enumerate() {
            let is_alias = i > 0;
            if taken.contains(host) || (is_alias && primaries.contains(host.as_str()) && site.hosts.first() != Some(host)) {
                continue;
            }
            hosts.push(host.clone());
        }
        if site.hosts.first().is_some_and(|p| hosts.first() != Some(p)) {
            skipped.push(SkippedSite {
                id: site.id.clone(),
                reason: format!("hostname '{}' is already served by another site", site.hosts[0]),
            });
            continue;
        }
        match render_site_blocks(site, &hosts, panel) {
            Ok((block, blocks)) => {
                let first_line = text.lines().count() + 2;
                text.push('\n');
                text.push_str(&block);
                spans.push(SiteSpan { id: site.id.clone(), first_line, last_line: text.lines().count(), blocks });
                taken.extend(hosts);
            }
            Err(e) => skipped.push(SkippedSite { id: site.id.clone(), reason: e.to_string() }),
        }
    }
    Ok(Rendered { text, spans, skipped })
}

/// Everything MiraServe must be able to read for `sites` that is NOT under a
/// sandbox read tree or socket tree, sorted: document roots, extra roots, PHP
/// sockets, certificate files. With Landlock on, such a path is only
/// reachable when it was in the file the server started with.
#[must_use]
pub fn landlock_paths(server: &ServerModel, sites: &[SiteModel], panel: &PanelPaths) -> Vec<String> {
    let mut set: BTreeSet<String> = BTreeSet::new();
    if let Some(t) = &server.default_tls {
        set.insert(t.cert.clone());
        set.insert(t.key.clone());
    }
    set.extend(panel.suspended_root.iter().cloned());
    set.extend(panel.acme_webroot.iter().cloned());
    set.extend(server.acme_webroot.iter().cloned());
    for site in sites {
        if let Some(t) = &site.tls {
            set.insert(t.cert.clone());
            set.insert(t.key.clone());
        }
        match &site.kind {
            SiteKind::Static { root, .. } => {
                set.insert(root.clone());
            }
            SiteKind::Php { root, fpm_socket, .. } => {
                set.insert(root.clone());
                set.insert(fpm_socket.clone());
            }
            SiteKind::ReverseProxy { .. } | SiteKind::LoadBalancer { .. } => {}
        }
        set.extend(site.static_routes.iter().map(|r| r.root.clone()));
        set.extend(site.error_pages.values().filter(|p| p.starts_with('/')).cloned());
    }
    set.into_iter().filter(|p| !server.sandbox.covers(p)).collect()
}

/// `security-headers "off"` is the only policy that makes `check --strict`
/// warn (W004); callers that allow it must accept that code.
#[must_use]
pub fn uses_headers_off(sites: &[SiteModel]) -> bool {
    sites.iter().any(|s| s.security_headers == SecurityHeaders::Off)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Listener, ProxyRoute, RedirectRoute, Sandbox, StaticRoute, Upstream};

    pub(crate) fn server() -> ServerModel {
        ServerModel {
            listeners: vec![Listener::https(":443"), Listener::http_redirect(":80")],
            default_tls: Some(TlsPair { cert: "/opt/amira-solo/ssl/panel.crt".into(), key: "/opt/amira-solo/ssl/panel.key".into() }),
            sandbox: Sandbox { user: Some("miraserve".into()), landlock: false, ..Sandbox::default() },
            limits: crate::model::Limits { max_body_bytes: Some(512 * 1024 * 1024), ..Default::default() },
            allow_docroots: vec![],
            pqc_hybrid: true,
            upstream_response_timeout_secs: None,
            min_response_rate_bps: None,
            tls12: false,
            acme_webroot: None,
            deny_list_exempt: None,
        }
    }

    fn panel() -> PanelPaths {
        PanelPaths { suspended_root: Some("/opt/amira-solo/web/suspended".into()), acme_webroot: Some("/opt/amira-solo/acme-webroot".into()) }
    }

    fn php_site(domain: &str, user: &str) -> SiteModel {
        SiteModel::new(
            domain,
            vec![domain.to_owned(), format!("www.{domain}")],
            SiteKind::Php {
                root: format!("/home/{user}/public_html/{domain}"),
                fpm_socket: format!("/run/php/php8.3-fpm-{user}.sock"),
                front_controllers: vec![],
                spa_fallback: false,
                fastcgi_timeout_secs: None,
                max_streamed_answers: None,
            },
        )
    }

    #[test]
    fn server_block_is_exact() {
        let text = render_server(&server(), Some(512 * 1024 * 1024)).unwrap();
        assert_eq!(
            text,
            "// Managed by Amira (amira-miraserve). Do not edit: the panel rewrites this file.\n\
             server {\n\
             \x20   listen \":443\" protocols=\"h2,h1\"\n\
             \x20   listen \":80\" redirect-https=#true\n\
             \x20   tls {\n\
             \x20       cert \"/opt/amira-solo/ssl/panel.crt\"\n\
             \x20       key \"/opt/amira-solo/ssl/panel.key\"\n\
             \x20   }\n\
             \x20   sandbox {\n\
             \x20       user \"miraserve\"\n\
             \x20       landlock #false\n\
             \x20       seccomp \"strict\"\n\
             \x20   }\n\
             \x20   limits {\n\
             \x20       max-body-bytes \"524288KiB\"\n\
             \x20   }\n\
             }\n"
        );
    }

    #[test]
    fn plain_php_site_is_exact() {
        let text = render_site(&php_site("a.com", "usr_a"), &panel()).unwrap();
        assert_eq!(
            text,
            "// site a.com\n\
             site \"a.com\" \"www.a.com\" {\n\
             \x20   security-headers \"standard\"\n\
             \x20   root \"/home/usr_a/public_html/a.com\"\n\
             \x20   index \"index.php\" \"index.html\" \"index.htm\"\n\
             \x20   rewrite {\n\
             \x20       rule \"^/\\\\.well-known/acme-challenge/\" pass=#true\n\
             \x20       rule \"/\\\\.(?:$|[^w]|w(?:$|[^e]|e(?:$|[^l]|l(?:$|[^l]|l(?:$|[^\\\\-]|-(?:$|[^k]|k(?:$|[^n]|n(?:$|[^o]|o(?:$|[^w]|w(?:$|[^n]))))))))))\" deny=403\n\
             \x20   }\n\
             \x20   route \"/.well-known/acme-challenge/*\" {\n\
             \x20       root \"/opt/amira-solo/acme-webroot\"\n\
             \x20       static {\n\
             \x20       }\n\
             \x20   }\n\
             \x20   route \"*.php\" {\n\
             \x20       fastcgi-pass \"unix:/run/php/php8.3-fpm-usr_a.sock\" replay-safe-methods=#true\n\
             \x20   }\n\
             \x20   route \"/*\" {\n\
             \x20       try-files \"{path}\" \"{path}/\" \"=404\"\n\
             \x20   }\n\
             }\n"
        );
    }

    /// What a request to a name that only redirects meets: the first rule
    /// whose pattern matches the path (conditions aside), as MiraServe runs
    /// them; `None` = no rule, the redirect.
    fn first_match(rules: &[crate::model::RewriteRule], path: &str) -> Option<crate::model::RewriteAction> {
        rules.iter().find(|r| regex_lite::Regex::new(&r.pattern).unwrap().is_match(path)).map(|r| r.action.clone())
    }

    #[test]
    fn the_names_that_redirect_keep_the_exceptions_of_the_refusals() {
        use crate::model::{RewriteAction as A, RewriteCond, RewriteRule as R};
        let deny = A::Deny { status: 403 };
        // The importer's own examples (amira-htaccess): a folder closed except
        // for CSS and JS, and `.php` refused except index.php.
        let closed = vec![R::new(r"^/wp\-content/plugins/x/(?:.*/)?[^/]*\.(css|js)$", A::Pass), R::new(r"^/wp\-content/plugins/x/", deny.clone())];
        let php = vec![R::new(r"^/(?:.*/)?index\.php$", A::Pass), R::new(r"^/(?:.*/)?[^/]*\.php$", deny.clone())];
        assert_eq!(redirect_block_rules(&closed), closed);
        assert_eq!(redirect_block_rules(&php), php);
        let rules = redirect_block_rules(&php);
        assert_eq!(first_match(&rules, "/index.php"), Some(A::Pass), "index.php goes on to the redirect");
        assert_eq!(first_match(&rules, "/blog/index.php"), Some(A::Pass));
        assert_eq!(first_match(&rules, "/other.php"), Some(deny.clone()));
        assert_eq!(first_match(&rules, "/about"), None);
        let rules = redirect_block_rules(&closed);
        assert_eq!(first_match(&rules, "/wp-content/plugins/x/style.css"), Some(A::Pass));
        assert_eq!(first_match(&rules, "/wp-content/plugins/x/readme.txt"), Some(deny.clone()));
        // A negated REQUEST_URI condition: the importer's pass for the
        // exempted path before the forbid; a refusal with a negated
        // condition is kept with its conditions.
        let mut not_admin = R::new("^/", deny.clone());
        not_admin.conds.push(RewriteCond::header("Cookie", "logged_in", true));
        let negated = vec![R::new("^/public(?:/|$)", A::Pass), not_admin.clone()];
        assert_eq!(redirect_block_rules(&negated), negated);
        assert_eq!(first_match(&redirect_block_rules(&negated), "/public/a.css"), Some(A::Pass));
        // A redirect or an internal rewrite without a file test: a plain pass
        // with the same pattern and conditions (no target, no label).
        let mut moved = R::new("^/old/(.*)$", A::Redirect { target: "/new/$1".into(), status: 301 });
        moved.conds.push(RewriteCond::query("^id=", false));
        moved.keep_query = false;
        let mut to = R::new("^/api/", A::To { path: "/api.php".into() });
        to.host = Some("a.com".into());
        to.label = Some("x".into());
        let out = redirect_block_rules(&[moved.clone(), to.clone(), R::new("^/", deny.clone())]);
        assert_eq!(out[0], R { action: A::Pass, keep_query: true, ..moved });
        assert_eq!(out[1], R { action: A::Pass, label: None, ..to });
        assert_eq!(out.len(), 3);
        // A rule with a file test that is not a refusal (a front controller,
        // a pass for existing files): nothing after it is copied; a refusal
        // with a file test is left out. The panel's refusals come first and
        // stay.
        let mut existing = R::new("^/", A::Pass);
        existing.if_file = true;
        let mut front = R::new("^(.*)$", A::To { path: "/index.php".into() });
        front.if_not_file = true;
        let mut bot = R::new("^/", deny.clone());
        bot.conds.push(RewriteCond::header("User-Agent", "(?i)badbot", false));
        bot.label = Some("bp-1".into());
        let mut missing_only = R::new("^/x$", A::Deny { status: 404 });
        missing_only.if_not_file = true;
        assert_eq!(redirect_block_rules(&[existing.clone(), R::new("^/", deny.clone())]), Vec::<R>::new());
        assert_eq!(redirect_block_rules(&[bot.clone(), missing_only, existing, R::new("^/private/", deny.clone())]), vec![bot.clone()]);
        assert_eq!(redirect_block_rules(&[bot.clone(), front, R::new("^/private/", deny.clone())]), vec![bot]);
        // Passes after the last refusal are dropped; only passes: nothing.
        assert_eq!(redirect_block_rules(&[R::new("^/a", A::Pass), R::new("^/b", deny.clone()), R::new("^/c", A::Pass)]), vec![R::new("^/a", A::Pass), R::new("^/b", deny.clone())]);
        assert!(redirect_block_rules(&[R::new("^/a", A::Pass), moved_only()]).is_empty());
        // Rendered: the importer's lines, in its order, before the redirect.
        let mut site = php_site("a.com", "usr_a");
        site.host_redirect = Some(crate::model::HostRedirect { hosts: vec!["www.a.com".into()], target: "https://a.com{uri}".into(), status: 301 });
        site.rewrites = closed;
        let text = render_site(&site, &panel()).unwrap();
        let (_, names) = text.split_once("(names that redirect)").unwrap();
        assert!(names.contains(concat!(
            "    rewrite {\n",
            "        rule \"^/\\\\.well-known/acme-challenge/\" pass=#true\n",
            "        rule \"^/wp\\\\-content/plugins/x/(?:.*/)?[^/]*\\\\.(css|js)$\" pass=#true\n",
            "        rule \"^/wp\\\\-content/plugins/x/\" deny=403\n",
            "    }\n",
        )), "{names}");
    }

    fn moved_only() -> crate::model::RewriteRule {
        crate::model::RewriteRule::new("^/old$", crate::model::RewriteAction::Redirect { target: "/new".into(), status: 301 })
    }

    #[test]
    fn the_names_that_redirect_refuse_what_the_site_refuses_first() {
        let mut site = php_site("a.com", "usr_a");
        site.host_redirect = Some(crate::model::HostRedirect { hosts: vec!["www.a.com".into()], target: "https://a.com{uri}".into(), status: 301 });
        // As the panel builds them: the ACME 404, a labelled User-Agent
        // refusal, a Guard path, a regex redirect, a file-test refusal.
        let mut ua = crate::model::RewriteRule::new("^/", crate::model::RewriteAction::Deny { status: 403 });
        ua.conds.push(crate::model::RewriteCond::header("User-Agent", "(?i)badbot", false));
        ua.label = Some("bp-7".into());
        let mut guard = crate::model::RewriteRule::new("^/secret\\.txt$", crate::model::RewriteAction::Deny { status: 403 });
        guard.label = Some("guard-1".into());
        let mut file_only = crate::model::RewriteRule::new("^/x$", crate::model::RewriteAction::Deny { status: 404 });
        file_only.if_not_file = true;
        site.rewrites = vec![
            crate::model::RewriteRule::new(r"^/\.well-known/acme-challenge/", crate::model::RewriteAction::Deny { status: 404 }),
            ua,
            guard,
            crate::model::RewriteRule::new("^/old$", crate::model::RewriteAction::Redirect { target: "/new".into(), status: 301 }),
            file_only,
        ];
        let text = render_site(&site, &panel()).unwrap();
        let (_, names) = text.split_once("(names that redirect)").unwrap();
        let rw = names.find("    rewrite {").expect("a rewrite block on the names that redirect");
        let block = &names[rw..names[rw..].find("\n    }\n").map(|e| rw + e).unwrap()];
        // The certificate authority first, then the refusals in the site's order.
        let at = |needle: &str| block.find(needle).unwrap_or_else(|| panic!("{needle} missing: {names}"));
        let pass = at(r#"rule "^/\\.well-known/acme-challenge/" pass=#true"#);
        let acme404 = at(r#"rule "^/\\.well-known/acme-challenge/" deny=404"#);
        let bot = at(r#"rule "^/" deny=403 label="bp-7" {"#);
        let bot_cond = at(r#"header "User-Agent" "(?i)badbot""#);
        let guard = at(r#"label="guard-1""#);
        assert!(pass < acme404 && acme404 < bot && bot < bot_cond && bot_cond < guard, "{names}");
        // No redirect rule and no file test in it (nothing is served there).
        assert!(!block.contains("/new") && !block.contains("if-not-file") && !block.contains("^/x$"), "{names}");
        // Before the routes: the ACME route and the redirect stay.
        assert!(rw < names.find("route \"/.well-known/acme-challenge/*\"").unwrap() && names.contains("redirect \"https://a.com{uri}\""), "{names}");
        // Without refusal rules: no rewrite block (the shape of 1.31.0).
        site.rewrites.retain(|r| !matches!(r.action, crate::model::RewriteAction::Deny { .. }));
        let text = render_site(&site, &panel()).unwrap();
        assert!(!text.split_once("(names that redirect)").unwrap().1.contains("rewrite {"), "{text}");
    }

    #[test]
    fn www_to_the_bare_domain_is_a_block_of_its_own() {
        let mut site = php_site("a.com", "usr_a");
        site.tls = Some(TlsPair { cert: "/var/lib/amira-solo-certs/a.com/fullchain.pem".into(), key: "/var/lib/amira-solo-certs/a.com/privkey.pem".into() });
        site.host_redirect = Some(crate::model::HostRedirect { hosts: vec!["www.a.com".into(), "not-mine.com".into()], target: "https://a.com{uri}".into(), status: 301 });
        let other = php_site("b.com", "usr_b");
        let r = render_config(&server(), &[site.clone(), other], &panel()).unwrap();
        assert!(r.text.contains("// site a.com\nsite \"a.com\" {\n"), "{}", r.text);
        assert!(
            r.text.contains(
                "// site a.com (names that redirect)\n\
                 site \"www.a.com\" {\n\
                 \x20   security-headers \"standard\"\n\
                 \x20   tls {\n\
                 \x20       cert \"/var/lib/amira-solo-certs/a.com/fullchain.pem\"\n\
                 \x20       key \"/var/lib/amira-solo-certs/a.com/privkey.pem\"\n\
                 \x20   }\n\
                 \x20   route \"/.well-known/acme-challenge/*\" {\n\
                 \x20       root \"/opt/amira-solo/acme-webroot\"\n\
                 \x20       static {\n\
                 \x20       }\n\
                 \x20   }\n\
                 \x20   route \"/*\" {\n\
                 \x20       redirect \"https://a.com{uri}\"\n\
                 \x20   }\n\
                 }\n"
            ),
            "{}",
            r.text
        );
        // `site[N]` of a check report: a.com wrote blocks 0 and 1, b.com block 2.
        assert_eq!((r.spans[0].blocks, r.spans[1].blocks), (2, 1));
        assert_eq!((r.site_at_block(0), r.site_at_block(1), r.site_at_block(2), r.site_at_block(3)), (Some("a.com"), Some("a.com"), Some("b.com"), None));
        // The bare domain to www: the first hostname never redirects, so the
        // caller puts www first.
        let mut to_www = site.clone();
        to_www.hosts = vec!["www.a.com".into(), "a.com".into()];
        to_www.host_redirect = Some(crate::model::HostRedirect { hosts: vec!["a.com".into()], target: "https://www.a.com{path}".into(), status: 302 });
        let text = render_site(&to_www, &panel()).unwrap();
        assert!(text.contains("site \"www.a.com\" {\n") && text.contains("site \"a.com\" {\n") && text.contains("redirect \"https://www.a.com{path}\" status=302\n"), "{text}");
        // A suspended site keeps all its names on the suspended page.
        let mut gone = site.clone();
        gone.suspended = true;
        assert!(render_site(&gone, &panel()).unwrap().contains("site \"a.com\" \"www.a.com\" {"));
        // A path target cannot be a host redirect.
        let mut bad = site;
        bad.host_redirect = Some(crate::model::HostRedirect { hosts: vec!["www.a.com".into()], target: "/x".into(), status: 301 });
        assert!(render_site(&bad, &panel()).is_err());
    }

    #[test]
    fn folder_redirects_may_use_rest_and_only_they() {
        assert!(check_redirect_route("/old/*", "/new/{rest}").is_ok());
        assert!(check_redirect_route("/shop/*", "https://store.example.com/{rest}?{query}").is_ok());
        assert!(check_redirect_route("/*", "https://new.example.com/base/{rest}").is_ok());
        // Not on an exact path or a file type.
        assert!(check_redirect_route("/old", "/new/{rest}").is_err());
        assert!(check_redirect_route("*.pdf", "/new/{rest}").is_err());
        assert!(check_redirect_target("/new/{rest}").is_err());
        // The request must not choose the host or the whole path.
        assert!(check_redirect_route("/old/*", "https://store.example.com{rest}").is_err());
        assert!(check_redirect_route("/old/*", "/{rest}").is_err());
        assert!(check_redirect_route("/old/*", "/new{rest}").is_err());
        assert!(check_redirect_route("/old/*", "/new/{other}").is_err());
        let mut site = php_site("a.com", "usr_a");
        site.redirects = vec![RedirectRoute { pattern: "/old/*".into(), target: "/new/{rest}".into(), status: 301 }];
        assert!(render_site(&site, &panel()).unwrap().contains("    route \"/old/*\" {\n        redirect \"/new/{rest}\"\n    }\n"));
    }

    #[test]
    fn a_tool_under_a_secret_prefix_is_proxied_without_the_prefix() {
        let mut site = SiteModel::new("panel", vec!["panel.example.com".into()], SiteKind::Static { root: "/opt/amira-solo/frontend".into(), spa_fallback: true });
        let mut proxy = ProxySpec::local_app(10042);
        proxy.strip_prefix = true;
        site.proxy_routes.push(ProxyRoute { pattern: "/terminal/10042/AbC_-123/*".into(), proxy: proxy.clone(), headers: Vec::new() });
        let text = render_site(&site, &panel()).unwrap();
        assert!(
            text.contains("    route \"/terminal/10042/AbC_-123/*\" {\n        reverse-proxy {\n            upstream \"http://127.0.0.1:10042\"\n            streaming-flush \"immediate\"\n            preserve-host #true\n            strip-prefix #true\n        }\n    }\n"),
            "{text}"
        );
        // Not on an exact path, and not as the site's own proxy.
        site.proxy_routes[0].pattern = "/terminal".into();
        assert!(render_site(&site, &panel()).is_err());
        let whole = SiteModel::new("app", vec!["app.example.com".into()], SiteKind::ReverseProxy { proxy });
        assert!(render_site(&whole, &panel()).is_err());
    }

    #[test]
    fn rewrite_rules_are_written_in_order_with_every_condition() {
        use crate::model::{HeaderCond, RewriteAction, RewriteRule};
        let mut site = php_site("a.com", "usr_a");
        let mut front = RewriteRule::new("^/(.*)$", RewriteAction::To { path: "/index.php".into() });
        front.if_not_file = true;
        let mut bots = RewriteRule::new(r"\.(jpg|png)$", RewriteAction::Deny { status: 403 });
        bots.header = Some(HeaderCond { name: "Referer".into(), pattern: r"^https?://evil\.example(?:[/:]|$)".into() });
        let mut all = RewriteRule::new(r"^/m/(\d+)$", RewriteAction::Redirect { target: "https://m.example.com/item/$1?src=\"x\"".into(), status: 302 });
        all.host = Some("a.com".into());
        all.method = Some("GET".into());
        all.query = Some("(^|&)id=".into());
        all.keep_query = false;
        site.rewrites = vec![RewriteRule::new(r"\.(bak|sql)$", RewriteAction::Deny { status: 404 }), all, bots, front];
        let text = render_site(&site, &panel()).unwrap();
        assert!(
            text.contains(concat!(
                "    rewrite {\n",
                "        rule \"^/\\\\.well-known/acme-challenge/\" pass=#true\n",
                // Hidden paths right after the certificate authority's path.
                "        rule \"/\\\\.(?:$|[^w]|w(?:$|[^e]|e(?:$|[^l]|l(?:$|[^l]|l(?:$|[^\\\\-]|-(?:$|[^k]|k(?:$|[^n]|n(?:$|[^o]|o(?:$|[^w]|w(?:$|[^n]))))))))))\" deny=403\n",
                "        rule \"\\\\.(bak|sql)$\" deny=404\n",
                "        rule \"^/m/(\\\\d+)$\" redirect=\"https://m.example.com/item/$1?src=\\\"x\\\"\" status=302 host=\"a.com\" method=\"GET\" query=\"(^|&)id=\" keep-query=#false\n",
                "        rule \"\\\\.(jpg|png)$\" deny=403 header=\"Referer=^https?://evil\\\\.example(?:[/:]|$)\"\n",
                "        rule \"^/(.*)$\" to=\"/index.php\" if-not-file=#true\n",
                "    }\n"
            )),
            "{text}"
        );
        assert!(text.find("rewrite {").unwrap() < text.find("route ").unwrap());
        // A suspended site has no rewrite block.
        let mut gone = site.clone();
        gone.suspended = true;
        assert!(!render_site(&gone, &panel()).unwrap().contains("rewrite"));

        // What the request must not be able to choose, and other bad values.
        let bad = |rule: RewriteRule| {
            let mut s = php_site("a.com", "usr_a");
            s.rewrites = vec![rule];
            render_site(&s, &panel()).is_err()
        };
        for path in ["/$1", "$1", "//evil.example/x", "https://evil.example/", "x", "/a b", "/a$x", "/a$", ""] {
            assert!(bad(RewriteRule::new("^/(.*)$", RewriteAction::To { path: path.into() })), "to={path}");
        }
        for target in ["https://$1/x", "https://user@host/x", "//evil.example", "/$1", "ftp://x/"] {
            assert!(bad(RewriteRule::new("^/(.*)$", RewriteAction::Redirect { target: target.into(), status: 301 })), "redirect={target}");
        }
        assert!(bad(RewriteRule::new("^/a$", RewriteAction::Redirect { target: "/b".into(), status: 304 })));
        assert!(bad(RewriteRule::new("^/a$", RewriteAction::Deny { status: 401 })));
        assert!(bad(RewriteRule::new("", RewriteAction::Deny { status: 403 })));
        assert!(bad(RewriteRule::new(&"a".repeat(513), RewriteAction::Deny { status: 403 })));
        let mut m = RewriteRule::new("^/a$", RewriteAction::Deny { status: 403 });
        m.method = Some("get".into());
        assert!(bad(m));
        let mut h = RewriteRule::new("^/a$", RewriteAction::Deny { status: 403 });
        h.header = Some(HeaderCond { name: "X=Y".into(), pattern: "z".into() });
        assert!(bad(h));
        // if-not-file needs files to look at.
        let mut proxied = SiteModel::new("app", vec!["app.example.com".into()], SiteKind::ReverseProxy { proxy: ProxySpec::local_app(3000) });
        let mut f = RewriteRule::new("^/a$", RewriteAction::To { path: "/b".into() });
        proxied.rewrites = vec![f.clone()];
        assert!(render_site(&proxied, &panel()).is_ok());
        f.if_not_file = true;
        proxied.rewrites = vec![f];
        assert!(render_site(&proxied, &panel()).is_err());
        // More rules than MiraServe takes (the ACME rule counts).
        let mut many = php_site("a.com", "usr_a");
        many.rewrites = (0..200).map(|i| RewriteRule::new(&format!("^/{i}$"), RewriteAction::Deny { status: 404 })).collect();
        assert!(render_site(&many, &panel()).is_err());
    }

    #[test]
    fn ipv6_addresses_in_brackets_are_hostnames() {
        for ok in ["[::1]", "[2001:db8::1]", "[fe80::1ff:fe23:4567:890a]"] {
            assert!(check_hostname(ok).is_ok(), "{ok}");
        }
        for bad in ["::1", "[::1", "[2001:DB8::1]", "[2001:0db8::1]", "[fe80::1%eth0]", "[1.2.3.4]", "[]"] {
            assert!(check_hostname(bad).is_err(), "{bad}");
        }
        let site = SiteModel::new("panel", vec!["panel.example.com".into(), "203.0.113.7".into(), "[2001:db8::7]".into()], SiteKind::Static { root: "/opt/amira-solo/frontend".into(), spa_fallback: true });
        assert!(render_site(&site, &panel()).unwrap().contains("site \"panel.example.com\" \"203.0.113.7\" \"[2001:db8::7]\" {"));
    }

    #[test]
    fn wordpress_site_has_preset_and_front_controllers_longest_first() {
        let mut site = php_site("a.com", "usr_a");
        site.wordpress_hardened = true;
        site.tls = Some(TlsPair { cert: "/opt/amira-solo/ssl/a.com/fullchain.pem".into(), key: "/opt/amira-solo/ssl/a.com/privkey.pem".into() });
        if let SiteKind::Php { front_controllers, .. } = &mut site.kind {
            *front_controllers = vec!["/blog".into(), "/".into(), "/blog/v2/".into()];
        }
        let text = render_site(&site, &panel()).unwrap();
        assert!(text.contains("    preset \"wordpress-hardened\"\n"));
        assert!(text.contains("        cert \"/opt/amira-solo/ssl/a.com/fullchain.pem\"\n"));
        let v2 = text.find("route \"/blog/v2/*\"").unwrap();
        let blog = text.find("route \"/blog/*\"").unwrap();
        let all = text.find("route \"/*\"").unwrap();
        let php = text.find("route \"*.php\"").unwrap();
        assert!(php < v2 && v2 < blog && blog < all, "{text}");
        assert!(text.contains("try-files \"{path}\" \"{path}/\" \"/blog/v2/index.php?{query}\""));
        assert!(text.contains("try-files \"{path}\" \"{path}/\" \"/index.php?{query}\""));
        assert!(!text.contains("route \"/\" {"));
    }

    #[test]
    fn values_miraserve_215617c_refuses_are_refused_here_first() {
        use crate::model::{RewriteAction, RewriteRule};
        // `{query}` outside the query part of a redirect target.
        assert!(check_redirect_route("/a", "/new?{query}").is_ok());
        assert!(check_redirect_route("/a", "/new?x=1&{query}").is_ok());
        assert!(check_redirect_route("/a", "/new?{query}#top").is_ok());
        assert!(check_redirect_route("/a/*", "https://b.example/{rest}?{query}").is_ok());
        for bad in ["/new{query}", "/n{query}?x=1", "/new#top?{query}", "https://b.example/{query}"] {
            assert!(check_redirect_route("/a", bad).is_err(), "{bad}");
        }
        // `#` in an internal rewrite target; a redirect may carry a fragment.
        let mut site = SiteModel::new("a.com", vec!["a.com".into()], SiteKind::Static { root: "/home/u/public_html/a.com".into(), spa_fallback: false });
        site.rewrites = vec![RewriteRule::new("^/a$", RewriteAction::To { path: "/b#frag".into() })];
        assert!(render_site(&site, &PanelPaths { suspended_root: None, acme_webroot: None }).is_err());
        site.rewrites = vec![RewriteRule::new("^/a$", RewriteAction::Redirect { target: "/b#frag".into(), status: 302 }), RewriteRule::new("^/c$", RewriteAction::To { path: "/b?x=%23".into() })];
        assert!(render_site(&site, &PanelPaths { suspended_root: None, acme_webroot: None }).is_ok());
    }

    #[test]
    fn rewrite_conditions_file_only_test_and_pass() {
        use crate::model::{RewriteAction, RewriteCond, RewriteRule};
        let mut site = SiteModel::new("a.com", vec!["a.com".into()], SiteKind::Static { root: "/home/u/public_html/a.com".into(), spa_fallback: false });
        let mut front = RewriteRule::new("(?i)^/app/", RewriteAction::To { path: "/app/index.php".into() });
        front.if_not_regular_file = true;
        front.conds = vec![RewriteCond::header("X-Requested-With", "^XMLHttpRequest$", true), RewriteCond::query("(^|&)raw=1", true), RewriteCond::host(r"^(www\.)?a\.com$", false)];
        site.rewrites = vec![RewriteRule::new("^/keep/", RewriteAction::Pass), front, RewriteRule::new("^/go$", RewriteAction::Redirect { target: "/there".into(), status: 303 })];
        let text = render_site(&site, &PanelPaths { suspended_root: None, acme_webroot: None }).unwrap();
        assert!(
            text.contains(concat!(
                "    rewrite {\n",
                "        rule \"/\\\\.(?:$|[^w]|w(?:$|[^e]|e(?:$|[^l]|l(?:$|[^l]|l(?:$|[^\\\\-]|-(?:$|[^k]|k(?:$|[^n]|n(?:$|[^o]|o(?:$|[^w]|w(?:$|[^n]))))))))))\" deny=403\n",
                "        rule \"^/keep/\" pass=#true\n",
                "        rule \"(?i)^/app/\" to=\"/app/index.php\" if-not-regular-file=#true {\n",
                "            not-header \"X-Requested-With\" \"^XMLHttpRequest$\"\n",
                "            not-query \"(^|&)raw=1\"\n",
                "            host \"^(www\\\\.)?a\\\\.com$\"\n",
                "        }\n",
                "        rule \"^/go$\" redirect=\"/there\" status=303\n",
                "    }\n",
            )),
            "{text}"
        );
        // Limits and contradictions are refused here, not by the server.
        let mut both = RewriteRule::new("^/x$", RewriteAction::Deny { status: 403 });
        both.if_not_file = true;
        both.if_not_regular_file = true;
        site.rewrites = vec![both];
        assert!(render_site(&site, &PanelPaths { suspended_root: None, acme_webroot: None }).is_err());
        let mut many = RewriteRule::new("^/x$", RewriteAction::Deny { status: 403 });
        many.conds = (0..17).map(|i| RewriteCond::query(&format!("a{i}"), false)).collect();
        site.rewrites = vec![many];
        assert!(render_site(&site, &PanelPaths { suspended_root: None, acme_webroot: None }).is_err());
        let mut bad_name = RewriteRule::new("^/x$", RewriteAction::Deny { status: 403 });
        bad_name.conds = vec![RewriteCond::header("Bad Name", "x", true)];
        site.rewrites = vec![bad_name];
        assert!(render_site(&site, &PanelPaths { suspended_root: None, acme_webroot: None }).is_err());
    }

    #[test]
    fn hotlink_rule_is_one_rule_with_escaped_names() {
        use crate::model::{RewriteAction, RewriteCond};
        let names = vec!["a.com".to_owned(), "www.a.com".to_owned(), "CDN.partner-site.org.".to_owned(), "a.com".to_owned()];
        let exts = vec!["jpg".to_owned(), "png".to_owned()];
        let r = hotlink_rule(&names, &exts, true, None).unwrap();
        assert_eq!(r.pattern, r"(?i)\.(?:jpg|png)$");
        assert_eq!(r.action, RewriteAction::Deny { status: 403 });
        assert_eq!(
            r.conds,
            vec![
                RewriteCond::header("Referer", "^", false),
                RewriteCond::header("Referer", r"(?i)^https?://(?:a\.com|www\.a\.com|cdn\.partner-site\.org)(?:[/:]|$)", true),
            ]
        );
        // Without "empty allowed" a request with no Referer is refused too.
        let strict = hotlink_rule(&names, &exts, false, Some("https://a.com/no-hotlink.html")).unwrap();
        assert_eq!(strict.conds.len(), 1);
        assert!(strict.conds[0].negate);
        assert_eq!(strict.action, RewriteAction::Redirect { target: "https://a.com/no-hotlink.html".into(), status: 302 });
        assert!(!strict.keep_query);
        // Not a name, not an extension, nothing to allow.
        for bad in ["a.com|evil.example", "a.com)(", "*.a.com", "a..com", "-a.com", "a.com/x", ""] {
            assert!(hotlink_rule(&[bad.to_owned()], &exts, true, None).is_err(), "{bad}");
        }
        assert!(hotlink_rule(&names, &["j|pg".to_owned()], true, None).is_err());
        assert!(hotlink_rule(&names, &[], true, None).is_err());
        assert!(hotlink_rule(&[], &exts, true, None).is_err());
        // 100 long names: several conditions, each within MiraServe's 512 bytes.
        let many: Vec<String> = (0..100).map(|i| format!("allowed-partner-number-{i}.example-domain.com")).collect();
        let r = hotlink_rule(&many, &exts, true, None).unwrap();
        assert!(r.conds.len() > 2 && r.conds.len() <= crate::model::MAX_REWRITE_CONDS);
        assert!(r.conds.iter().all(|c| c.pattern.len() <= MAX_REWRITE_PATTERN_BYTES));
        // More than fits is an error with a reason, never a silently shorter list.
        let too_many: Vec<String> = (0..100).map(|i| format!("{}-{i}.example.com", "x".repeat(55))).collect();
        assert!(hotlink_rule(&too_many, &exts, true, None).is_err());
        assert_eq!(regex_literal("a.b-c_d/e+f(g)[h]$^|\\é"), r"a\.b-c_d/e\+f\(g\)\[h\]\$\^\|\\é");
    }

    #[test]
    fn suspended_site_serves_503_and_keeps_acme_and_certificate() {
        let mut site = php_site("a.com", "usr_a");
        site.wordpress_hardened = true;
        site.suspended = true;
        site.tls = Some(TlsPair { cert: "/c/a.pem".into(), key: "/c/a.key".into() });
        site.proxy_routes.push(ProxyRoute { pattern: "/api/*".into(), proxy: ProxySpec::local_app(3000), headers: Vec::new() });
        let text = render_site(&site, &panel()).unwrap();
        assert!(text.contains("root \"/opt/amira-solo/web/suspended\""));
        assert!(text.contains("page 503 \"/opt/amira-solo/web/suspended/index.html\""));
        assert!(text.contains("    route \"/*\" {\n        respond 503\n    }\n}\n"), "{text}");
        assert!(!text.contains("*.php") && !text.contains("try-files"), "one route answers every path\n{text}");
        assert!(text.contains(ACME_ROUTE));
        assert!(text.contains("cert \"/c/a.pem\""));
        assert!(!text.contains("fastcgi-pass") && !text.contains("/home/usr_a") && !text.contains("preset") && !text.contains("/api/*"));
    }

    #[test]
    fn proxy_and_load_balancer() {
        let app = SiteModel::new("app.com", vec!["app.com".into()], SiteKind::ReverseProxy { proxy: ProxySpec::local_app(3000) });
        let text = render_site(&app, &panel()).unwrap();
        assert!(text.contains(
            "    route \"/*\" {\n        reverse-proxy {\n            upstream \"http://127.0.0.1:3000\"\n            streaming-flush \"immediate\"\n            preserve-host #true\n        }\n    }\n"
        ));
        assert!(!text.contains("\n    root "));

        let mut lb = ProxySpec::local_app(3001);
        lb.upstreams.push(Upstream { url: "http://10.0.0.5:8080".into(), weight: 3 });
        lb.policy = crate::model::LbPolicy::LeastConn;
        lb.health_check = Some(HealthCheck { path: "/health".into(), interval_secs: 5, timeout_secs: Some(9), unhealthy_threshold: None });
        let site = SiteModel::new("lb.com", vec!["lb.com".into()], SiteKind::LoadBalancer { proxy: lb });
        let text = render_site(&site, &panel()).unwrap();
        assert!(text.contains("upstream \"http://10.0.0.5:8080\" weight=3"));
        assert!(text.contains("lb-policy \"least-conn\""));
        // timeout is forced below the interval; host is added because preserve-host is on.
        assert!(text.contains("health-check path=\"/health\" interval=\"5s\" timeout=\"4s\" host=\"lb.com\""));
    }

    #[test]
    fn panel_site_routes_are_ordered_exact_then_longest_prefix() {
        let mut site = SiteModel::new("panel", vec!["panel.example.com".into()], SiteKind::Static { root: "/opt/amira-solo/frontend".into(), spa_fallback: true });
        for p in ["/api/*", "/token", "/api/v1/terminal/*", "/authorize", "/terminal/10042/*"] {
            site.proxy_routes.push(ProxyRoute { pattern: p.into(), proxy: ProxySpec::local_app(3090), headers: Vec::new() });
        }
        site.static_routes.push(StaticRoute { pattern: "/static/branding/*".into(), root: "/opt/amira-solo".into() });
        let text = render_site(&site, &panel()).unwrap();
        let pos = |needle: &str| text.find(needle).unwrap_or_else(|| panic!("{needle} missing in\n{text}"));
        assert!(pos("route \"/authorize\"") < pos("route \"/token\""));
        assert!(pos("route \"/token\"") < pos("route \"/api/v1/terminal/*\""));
        assert!(pos("route \"/api/v1/terminal/*\"") < pos("route \"/terminal/10042/*\""));
        assert!(pos("route \"/terminal/10042/*\"") < pos("route \"/api/*\""));
        assert!(pos("route \"/api/*\"") < pos("route \"/static/branding/*\""));
        assert!(pos("route \"/static/branding/*\"") < pos("route \"/*\""));
        assert!(text.contains("try-files \"{path}\" \"{path}/\" \"/index.html\""));
    }

    #[test]
    fn output_is_deterministic_and_spans_point_at_sites() {
        let sites = vec![php_site("a.com", "usr_a"), php_site("b.com", "usr_b")];
        let one = render_config(&server(), &sites, &panel()).unwrap();
        let two = render_config(&server(), &sites, &panel()).unwrap();
        assert_eq!(one, two);
        assert_eq!(one.spans.len(), 2);
        let lines: Vec<&str> = one.text.lines().collect();
        for span in &one.spans {
            assert_eq!(lines[span.first_line - 1], format!("// site {}", span.id));
            assert_eq!(lines[span.last_line - 1], "}");
            assert_eq!(one.site_at_line(span.first_line + 1), Some(span.id.as_str()));
        }
        assert_eq!(one.site_at_line(2), None);
    }

    #[test]
    fn a_hostname_goes_to_one_site_only() {
        // b.com names www.a.com as an alias; a.com owns it. blog.a.com is a
        // site of its own and also an alias of a.com: the site keeps it.
        let mut a = php_site("a.com", "usr_a");
        a.hosts.push("blog.a.com".into());
        let mut b = php_site("b.com", "usr_b");
        b.hosts.push("www.a.com".into());
        let blog = php_site("blog.a.com", "usr_a");
        let dup = php_site("a.com", "usr_x");
        let mut same_host = php_site("c.com", "usr_c");
        same_host.id = "c-copy".into();
        same_host.hosts = vec!["b.com".into()];
        let r = render_config(&server(), &[a, b, blog, dup, same_host], &panel()).unwrap();
        assert!(r.text.contains("site \"a.com\" \"www.a.com\" {"));
        assert!(r.text.contains("site \"b.com\" \"www.b.com\" {"));
        assert!(r.text.contains("site \"blog.a.com\" \"www.blog.a.com\" {"));
        assert_eq!(r.skipped.len(), 2);
        assert_eq!(r.skipped[0].reason, "another site has the same id");
        assert!(r.skipped[1].reason.contains("already served by another site"));
        assert_eq!(r.text.matches("\"www.a.com\"").count(), 1);
    }

    #[test]
    fn bad_values_are_refused_with_the_field_named() {
        let mut s = php_site("a.com", "usr_a");
        s.hosts[0] = "a.com\" {".into();
        assert!(render_site(&s, &panel()).unwrap_err().to_string().contains("not a valid hostname"));

        let mut s = php_site("a.com", "usr_a");
        if let SiteKind::Php { root, .. } = &mut s.kind {
            *root = "/home/usr_a/../etc".into();
        }
        assert!(render_site(&s, &panel()).unwrap_err().to_string().contains("document root"));

        let mut s = php_site("a.com", "usr_a");
        s.proxy_routes.push(ProxyRoute { pattern: "/*".into(), proxy: ProxySpec::local_app(1), headers: Vec::new() });
        assert!(render_site(&s, &panel()).unwrap_err().to_string().contains("whole site"));

        let mut s = SiteModel::new("x", vec!["x.com".into()], SiteKind::ReverseProxy { proxy: ProxySpec::local_app(1) });
        if let SiteKind::ReverseProxy { proxy } = &mut s.kind {
            proxy.upstreams[0].url = "ftp://x".into();
        }
        assert!(render_site(&s, &panel()).unwrap_err().to_string().contains("not a valid upstream"));

        let mut srv = server();
        srv.limits.trusted_proxies = vec!["0.0.0.0/0".into()];
        assert!(render_server(&srv, None).unwrap_err().to_string().contains("wider than /8"));
        srv.limits.trusted_proxies = vec!["173.245.48.0/20".into(), "2400:cb00::/32".into(), "127.0.0.1".into()];
        assert!(render_server(&srv, None).unwrap().contains("trusted-proxies \"127.0.0.1\" \"173.245.48.0/20\" \"2400:cb00::/32\""));
    }

    #[test]
    fn redirects_come_first_exact_before_folders_and_a_whole_site_redirect_ends_the_block() {
        use crate::model::RedirectRoute;
        let mut site = php_site("a.com", "usr_a");
        site.redirects = vec![
            RedirectRoute { pattern: "/old/*".into(), target: "https://new.example.com{uri}".into(), status: 308 },
            RedirectRoute { pattern: "/old-page".into(), target: "/new-page".into(), status: 301 },
            RedirectRoute { pattern: "*.pdf".into(), target: "/downloads".into(), status: 302 },
        ];
        let text = render_site(&site, &panel()).unwrap();
        let pos = |n: &str| text.find(n).unwrap_or_else(|| panic!("{n} missing in\n{text}"));
        assert!(pos("route \"/.well-known/acme-challenge/*\"") < pos("route \"/old-page\" {\n        redirect \"/new-page\"\n"));
        assert!(pos("route \"/old-page\"") < pos("route \"*.pdf\" {\n        redirect \"/downloads\" status=302\n"));
        assert!(pos("route \"*.pdf\"") < pos("route \"/old/*\" {\n        redirect \"https://new.example.com{uri}\" status=308\n"));
        assert!(pos("route \"/old/*\"") < pos("route \"*.php\""));

        site.redirects = vec![RedirectRoute { pattern: "/*".into(), target: "https://a.org{uri}".into(), status: 301 }];
        let text = render_site(&site, &panel()).unwrap();
        assert!(text.contains("redirect \"https://a.org{uri}\"\n") && !text.contains("fastcgi-pass") && !text.contains("try-files"), "{text}");

        for bad in ["//evil.example/x", "/{path}", "https://{path}/x", "https://user@host/x", "ftp://x/y", "/a b", "/x{evil}", "relative"] {
            site.redirects = vec![RedirectRoute { pattern: "/x".into(), target: bad.into(), status: 301 }];
            assert!(render_site(&site, &panel()).is_err(), "{bad} must be refused");
        }
        site.redirects = vec![RedirectRoute { pattern: "/x".into(), target: "/y".into(), status: 303 }];
        assert!(render_site(&site, &panel()).is_err());
    }

    #[test]
    fn tls12_is_one_server_setting() {
        let mut srv = server();
        srv.min_response_rate_bps = Some(16384);
        assert!(render_server(&srv, None).unwrap().contains("    timeouts {\n        min-response-rate-bytes-per-sec 16384\n    }\n"));
        srv.tls12 = true;
        let text = render_server(&srv, None).unwrap();
        assert!(text.contains("    tls {\n        min-version \"1.2\"\n        cert \"/opt/amira-solo/ssl/panel.crt\"\n"), "{text}");
    }

    #[test]
    fn body_limit_is_the_largest_and_capped() {
        let mut a = php_site("a.com", "usr_a");
        a.max_body_bytes = Some(2 * 1024 * 1024 * 1024);
        assert_eq!(effective_body_limit(&server(), &[a]), Some(MAX_BODY_BYTES));
        let mut srv = server();
        srv.limits.max_body_bytes = None;
        assert_eq!(effective_body_limit(&srv, &[]), None);
    }

    #[test]
    fn restart_fingerprint_follows_listeners_and_sandbox_only() {
        let a = server();
        let mut b = server();
        b.limits.max_body_bytes = Some(1);
        b.default_tls = None;
        assert_eq!(a.restart_fingerprint(), b.restart_fingerprint());
        b.listeners.push(Listener::https(":11042"));
        assert_ne!(a.restart_fingerprint(), b.restart_fingerprint());
        let mut c = server();
        c.sandbox.landlock = true;
        assert_ne!(a.restart_fingerprint(), c.restart_fingerprint());
        let mut d = c.clone();
        d.sandbox.read_trees = vec!["/home".into()];
        assert_ne!(c.restart_fingerprint(), d.restart_fingerprint());
    }

    #[test]
    fn sandbox_trees_are_written_and_cover_paths_under_them() {
        let mut srv = server();
        srv.sandbox.landlock = true;
        srv.sandbox.read_trees = vec!["/opt/amira-solo/ssl".into(), "/home".into()];
        srv.sandbox.socket_trees = vec!["/run/php".into()];
        let text = render_server(&srv, None).unwrap();
        assert!(text.contains("        landlock #true\n        seccomp \"strict\"\n        read-tree \"/home\" \"/opt/amira-solo/ssl\"\n        socket-tree \"/run/php\"\n"), "{text}");
        let mut site = php_site("a.com", "usr_a");
        site.static_routes.push(StaticRoute { pattern: "/x/*".into(), root: "/srv/www/x".into() });
        // Only what is outside the trees is left: such a path needs a restart.
        assert_eq!(landlock_paths(&srv, &[site], &PanelPaths::default()), ["/srv/www/x"]);
        assert!(!srv.sandbox.covers("/homework/x") && srv.sandbox.covers("/home"));
        srv.sandbox.read_trees = vec!["relative".into()];
        assert!(render_server(&srv, None).is_err());
    }

    /// MiraServe 0.1.2: the pool's own cap and the site's timeout on the
    /// fastcgi-pass, one spelling of the socket.
    #[test]
    fn a_php_route_carries_its_pools_streamed_answer_cap_and_its_timeout() {
        let site = |n: Option<u32>, t: Option<u32>| {
            SiteModel::new("a.com", vec!["a.com".into()], SiteKind::Php { root: "/home/u/public_html/a.com".into(), fpm_socket: "/run/php/php8.3-fpm-usr_a.sock".into(), front_controllers: vec![], spa_fallback: false, fastcgi_timeout_secs: t, max_streamed_answers: n })
        };
        let r = render_config(&server(), &[site(Some(4), Some(120))], &panel()).unwrap();
        assert!(r.text.contains("fastcgi-pass \"unix:/run/php/php8.3-fpm-usr_a.sock\" timeout=\"120s\" max-streamed-answers=4 replay-safe-methods=#true"), "{}", r.text);
        let r = render_config(&server(), &[site(None, None)], &panel()).unwrap();
        assert!(!r.text.contains("max-streamed-answers"), "None: MiraServe's default");
        let r = render_config(&server(), &[site(Some(0), Some(9999))], &panel()).unwrap();
        assert!(r.text.contains("timeout=\"300s\" max-streamed-answers=1 "), "bounds: {}", r.text);
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;
    use crate::model::{AccessRule, BasicAuth, HeaderAction, HeaderChange, RewriteCond, RewriteRule, RewriteAction};

    fn site() -> SiteModel {
        SiteModel::new("a.com", vec!["a.com".into()], SiteKind::Php { root: "/home/u/public_html/a.com".into(), fpm_socket: "/run/php/u.sock".into(), front_controllers: vec!["/".into()], spa_fallback: false, fastcgi_timeout_secs: None, max_streamed_answers: None })
    }
    fn panel() -> PanelPaths {
        PanelPaths { suspended_root: Some("/opt/s".into()), acme_webroot: None }
    }
    fn h(action: HeaderAction, name: &str, value: &str) -> HeaderChange {
        HeaderChange { action, name: name.into(), value: value.into() }
    }

    /// MiraServe 0.1.3 owner decision: the `http` node of a site, with
    /// `credentials` only on a password-protected site that serves plain
    /// HTTP; the names that only redirect carry the site's mode without it.
    #[test]
    fn the_http_node_follows_the_mode_and_the_password() {
        use crate::model::{HostRedirect, HttpMode};
        let none = render_site(&site(), &panel()).unwrap();
        assert!(!none.contains("http "), "None: nothing (a binary before 0.1.3): {none}");
        let mut s = site();
        s.http = Some(HttpMode::Redirect);
        assert!(render_site(&s, &panel()).unwrap().contains("    http \"redirect\"\n"));
        s.http = Some(HttpMode::Serve { credentials: false });
        assert!(render_site(&s, &panel()).unwrap().contains("    http \"serve\"\n"));
        // credentials asked, but no password on the site: not written.
        s.http = Some(HttpMode::Serve { credentials: true });
        assert!(render_site(&s, &panel()).unwrap().contains("    http \"serve\"\n"));
        s.guard.basic_auth = Some(BasicAuth { users_file: "/etc/amira/auth/x.htpasswd".into(), realm: "R".into() });
        let text = render_site(&s, &panel()).unwrap();
        assert!(text.contains("    http \"serve\" credentials=#true\n"), "{text}");
        // The shape the feature probe asks for.
        assert!(crate::features::HTTP_PROBES[2].ends_with("    http \"serve\" credentials=#true\n"));
        assert_eq!(crate::features::HTTP_PROBES[..2], ["    http \"redirect\"\n", "    http \"serve\"\n"]);
        // A suspended site has no password: no credentials.
        s.suspended = true;
        let text = render_site(&s, &panel()).unwrap();
        assert!(text.contains("    http \"serve\"\n") && !text.contains("credentials"), "{text}");
        // A redirect site with a password: no credentials either.
        s.suspended = false;
        s.http = Some(HttpMode::Redirect);
        let text = render_site(&s, &panel()).unwrap();
        assert!(text.contains("    http \"redirect\"\n") && !text.contains("credentials"), "{text}");
        // The names that only redirect: the site's mode, never credentials.
        let mut w = site();
        w.hosts = vec!["a.com".into(), "www.a.com".into()];
        w.guard.basic_auth = Some(BasicAuth { users_file: "/etc/amira/auth/x.htpasswd".into(), realm: "R".into() });
        w.http = Some(HttpMode::Serve { credentials: true });
        w.host_redirect = Some(HostRedirect { hosts: vec!["www.a.com".into()], target: "http://a.com{uri}".into(), status: 301 });
        let text = render_site(&w, &panel()).unwrap();
        let (own, names) = text.split_once("(names that redirect)").unwrap();
        assert!(own.contains("    http \"serve\" credentials=#true\n"), "{text}");
        assert!(names.contains("    http \"serve\"\n") && !names.contains("credentials"), "{text}");
        assert!(names.contains("redirect \"http://a.com{uri}\""), "{text}");
    }

    /// The product-neutral guard of a SITE (headers 564ece7,
    /// access dabc290, basic-auth 2c6a3fc) and a rule's file test and
    /// client-ip. Site level only (MiraServe refuses access
    /// and basic-auth in a route).
    #[test]
    fn the_owner_folder_is_written_and_checked() {
        let mut s = site();
        assert!(!render_site(&s, &PanelPaths::default()).unwrap().contains("owner-dir"));
        s.owner_dir = Some("/home/usr_a".into());
        assert!(render_site(&s, &PanelPaths::default()).unwrap().contains("    owner-dir \"/home/usr_a\"\n"));
        let mut p = site();
        p.guard.basic_auth = Some(BasicAuth { users_file: "/etc/miraserve/auth/x.htpasswd".into(), realm: "R".into() });
        p.error_pages.insert(404, "/etc/miraserve/auth/x.htpasswd".into());
        assert!(render_site(&p, &PanelPaths::default()).is_err(), "an error page that is the users file");
        p.error_pages.insert(404, "/etc/miraserve/auth/other".into());
        assert!(render_site(&p, &PanelPaths::default()).is_err(), "an error page in the users file's folder");
        let mut e = site();
        e.owner_dir = Some("/home/usr_a".into());
        e.error_pages.insert(404, "/opt/panel/errors/404.html".into());
        assert!(render_site(&e, &PanelPaths::default()).is_err(), "an error page outside owner-dir");
        e.error_pages.insert(404, "/home/usr_a/errors/404.html".into());
        assert!(render_site(&e, &PanelPaths::default()).is_ok());
        // The panel's own copies in <home>/.amira/error-pages/ are
        // allowed (only that hidden folder, only there).
        e.error_pages.insert(404, "/home/usr_a/.amira/error-pages/a.example/404.html".into());
        assert!(render_site(&e, &PanelPaths::default()).is_ok());
        for bad in ["/home/usr_a/.ssh/error-pages/404.html", "/home/usr_a/.amira/other/404.html", "/home/usr_a/x/.amira/error-pages/404.html", "/home/usr_a/.amira/error-pages/../x.html"] {
            e.error_pages.insert(404, bad.into());
            assert!(render_site(&e, &PanelPaths::default()).is_err(), "{bad}");
        }
        for bad in ["home/usr_a", "/home/../etc", "/home/usr_a/", "/", "/home//x", "/home/./x"] {
            s.owner_dir = Some(bad.into());
            assert!(render_site(&s, &PanelPaths::default()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_guard_is_written_on_the_site() {
        let mut s = site();
        s.guard.headers = vec![h(HeaderAction::Set, "Cache-Control", "public, max-age=600"), h(HeaderAction::Add, "Vary", "Cookie"), h(HeaderAction::Remove, "X-Powered-By", "")];
        s.guard.access = vec![AccessRule { allow: true, source: "198.51.100.0/24".into() }, AccessRule { allow: false, source: "all".into() }];
        s.guard.basic_auth = Some(BasicAuth { users_file: "/etc/amira/auth/x.htpasswd".into(), realm: "Members only".into() });
        let mut r = RewriteRule::new("^/x$", RewriteAction::Deny { status: 403 });
        r.if_regular_file = true;
        r.conds = vec![RewriteCond::client_ip("203.0.113.0/24", true)];
        s.rewrites = vec![r];
        let text = render_site(&s, &panel()).unwrap();
        assert!(text.contains("    access {\n        allow \"198.51.100.0/24\"\n        deny \"all\"\n    }\n    basic-auth \"/etc/amira/auth/x.htpasswd\" realm=\"Members only\"\n    headers {\n        set \"Cache-Control\" \"public, max-age=600\"\n        add \"Vary\" \"Cookie\"\n        remove \"X-Powered-By\"\n    }\n"), "{text}");
        assert!(text.contains("rule \"^/x$\" deny=403 if-regular-file=#true {\n            not-client-ip \"203.0.113.0/24\"\n        }"), "{text}");
        // Never inside a route.
        let routes = &text[text.find("    route ").unwrap()..];
        assert!(!routes.contains("access {") && !routes.contains("basic-auth") && !routes.contains("headers {"), "{text}");
        // Nothing of it while the site is suspended.
        s.suspended = true;
        let gone = render_site(&s, &panel()).unwrap();
        assert!(!gone.contains("headers {") && !gone.contains("basic-auth") && !gone.contains("access {"), "{gone}");
        // An empty guard writes nothing.
        assert!(!render_site(&site(), &panel()).unwrap().contains("headers {"));
    }

    #[test]
    fn what_miraserve_refuses_is_refused_here() {
        let bad_headers = [h(HeaderAction::Set, "Content-Length", "1"), h(HeaderAction::Set, "transfer-encoding", "x"), h(HeaderAction::Set, "X Bad", "x"), h(HeaderAction::Set, "X-A", "a\r\nX-B: b"), h(HeaderAction::Set, "X-A", &"v".repeat(4097)), h(HeaderAction::Remove, "", "")];
        for bad in bad_headers {
            let mut s = site();
            s.guard.headers = vec![bad.clone()];
            assert!(render_site(&s, &panel()).is_err(), "{bad:?}");
        }
        let mut s = site();
        s.guard.headers = (0..65).map(|i| h(HeaderAction::Set, &format!("X-{i}"), "v")).collect();
        assert!(render_site(&s, &panel()).is_err(), "more than 64 changes");
        for bad in ["10.0.0.0/33", "300.1.1.1", "all/8", "example.com", "10.0.0.1 ", ""] {
            let mut s = site();
            s.guard.access = vec![AccessRule { allow: false, source: bad.into() }];
            assert!(render_site(&s, &panel()).is_err(), "{bad}");
        }
        let mut s = site();
        s.guard.access = (0..257).map(|_| AccessRule { allow: false, source: "10.0.0.1".into() }).collect();
        assert!(render_site(&s, &panel()).is_err(), "more than 256 lines");
        for (file, realm) in [("relative/file", "R"), ("/home/u/../etc/shadow", "R"), ("/x/f", "say \"hi\""), ("/x/f", ""), ("/x/f", "a\\b")] {
            let mut s = site();
            s.guard.basic_auth = Some(BasicAuth { users_file: file.into(), realm: realm.into() });
            assert!(render_site(&s, &panel()).is_err(), "{file} {realm}");
        }
        let mut r = RewriteRule::new("^/x$", RewriteAction::Pass);
        r.if_file = true;
        r.if_not_file = true;
        let mut s = site();
        s.rewrites = vec![r];
        assert!(render_site(&s, &panel()).is_err(), "two file tests");
    }
}

#[cfg(test)]
mod hidden_path_tests {
    /// The same paths as Nginx's `location ~ /\.(?!well-known)`.
    #[test]
    fn hidden_paths_are_refused_like_nginx_does() {
        let re = regex_lite::Regex::new(&super::hidden_path_pattern()).unwrap();
        for denied in ["/.env", "/.git/config", "/sub/.htaccess", "/.", "/.w", "/.well", "/.well-know", "/.well-know/x", "/a/.wellknown", "/.x.php", "/.well-knowx/../.env"] {
            assert!(re.is_match(denied), "{denied} must be refused");
        }
        for allowed in ["/", "/index.php", "/a.b/c.txt", "/.well-known/acme-challenge/t", "/.well-known/carddav", "/.well-known", "/x/.well-known/y", "/a..b"] {
            assert!(!re.is_match(allowed), "{allowed} must not be refused");
        }
        assert!(super::hidden_path_pattern().len() < 512);
    }

}

#[cfg(test)]
mod deny_list_tests {
    use super::tests::server;
    use super::*;
    use crate::model::{DenyList, RewriteAction, RewriteCond, RewriteRule};

    fn dl(name: &str, label: &str) -> DenyList {
        DenyList { path: format!("/etc/miraserve/lists/{name}.list"), label: label.into() }
    }

    fn site() -> SiteModel {
        SiteModel::new("a.com", vec!["a.com".into()], SiteKind::Static { root: "/home/u/public_html/a.com".into(), spa_fallback: false })
    }

    /// The list files a rendered configuration names are read back exactly.
    #[test]
    fn the_lists_a_configuration_names_are_read_back() {
        let mut srv = server();
        srv.deny_list_exempt = Some("/etc/miraserve/lists/exempt-2222222222222222.list".into());
        let mut a = site();
        a.deny_lists = vec![dl("feeds-0123456789abcdef", "feeds"), dl("site-0b9c6a52-1f3e-4d5a-9c7b-2e8f00a1b2c3-3333333333333333", "site")];
        let text = render_config(&srv, &[a, site()], &PanelPaths::default()).unwrap().text;
        assert_eq!(
            deny_list_paths(&text).unwrap(),
            vec![
                "/etc/miraserve/lists/exempt-2222222222222222.list".to_owned(),
                "/etc/miraserve/lists/feeds-0123456789abcdef.list".to_owned(),
                "/etc/miraserve/lists/site-0b9c6a52-1f3e-4d5a-9c7b-2e8f00a1b2c3-3333333333333333.list".to_owned(),
            ]
        );
        let plain = render_config(&server(), &[site()], &PanelPaths::default()).unwrap().text;
        assert_eq!(deny_list_paths(&plain), Some(Vec::new()));
        for bad in ["deny-list /etc/miraserve/lists/x.list", "deny-list \"/etc/x.list\"", "deny-list \"/etc/miraserve/lists/../shadow\""] {
            assert_eq!(deny_list_paths(&format!("{plain}    {bad}\n")), None, "{bad}");
        }
    }

    /// Without lists the output is what it was before (an older MiraServe
    /// never sees the directives).
    #[test]
    fn no_lists_write_nothing() {
        let text = render_config(&server(), &[site()], &PanelPaths::default()).unwrap().text;
        assert!(!text.contains("deny-list") && !text.contains("label="), "{text}");
    }

    #[test]
    fn site_lists_and_the_exempt_list_are_written_exactly() {
        let mut srv = server();
        srv.deny_list_exempt = Some("/etc/miraserve/lists/exempt.list".into());
        let out = render_server(&srv, None).unwrap();
        assert!(out.contains("    deny-list-exempt \"/etc/miraserve/lists/exempt.list\"\n"), "{out}");
        let mut s = site();
        s.deny_lists = vec![dl("feeds", "feeds"), dl("blocks", "blocks"), dl("site-x", "site")];
        let text = render_site(&s, &PanelPaths::default()).unwrap();
        assert!(
            text.contains("    deny-list \"/etc/miraserve/lists/feeds.list\" label=\"feeds\"\n    deny-list \"/etc/miraserve/lists/blocks.list\" label=\"blocks\"\n    deny-list \"/etc/miraserve/lists/site-x.list\" label=\"site\"\n"),
            "{text}"
        );
        // A suspended site keeps its lists.
        s.suspended = true;
        assert!(render_site(&s, &PanelPaths { suspended_root: Some("/opt/s".into()), acme_webroot: None }).unwrap().contains("label=\"site\""));
        // The names that only redirect refuse the same addresses.
        let mut w = site();
        w.hosts = vec!["a.com".into(), "www.a.com".into()];
        w.host_redirect = Some(crate::model::HostRedirect { hosts: vec!["www.a.com".into()], target: "https://a.com{uri}".into(), status: 301 });
        w.deny_lists = vec![dl("feeds", "feeds")];
        let text = render_config(&server(), &[w], &PanelPaths::default()).unwrap().text;
        assert_eq!(text.matches("deny-list \"/etc/miraserve/lists/feeds.list\" label=\"feeds\"").count(), 2, "{text}");
    }

    #[test]
    fn bad_lists_are_refused() {
        let mut s = site();
        s.deny_lists = (0..5).map(|i| dl(&format!("l{i}"), &format!("x{i}"))).collect();
        assert!(render_site(&s, &PanelPaths::default()).is_err(), "more than 4 on a site");
        s.deny_lists = vec![dl("feeds", "a"), dl("feeds", "b")];
        assert!(render_site(&s, &PanelPaths::default()).is_err(), "the same file twice");
        s.deny_lists = vec![dl("feeds", "a"), dl("blocks", "a")];
        assert!(render_site(&s, &PanelPaths::default()).is_err(), "the same label twice");
        for (path, label) in [
            ("/etc/miraserve/feeds.list", "x"),
            ("/etc/miraserve/lists/../shadow.list", "x"),
            ("/etc/miraserve/lists/sub/x.list", "x"),
            ("/etc/miraserve/lists/.x.list", "x"),
            ("/etc/miraserve/lists/x.txt", "x"),
            ("/etc/miraserve/lists/X.list", "x"),
            ("/etc/miraserve/lists/x\".list", "x"),
            ("/etc/miraserve/lists/x.list", ""),
            ("/etc/miraserve/lists/x.list", "Has Space"),
            ("/etc/miraserve/lists/x.list", "-x"),
            ("/etc/miraserve/lists/x.list", &"x".repeat(33)),
        ] {
            s.deny_lists = vec![DenyList { path: path.into(), label: label.into() }];
            assert!(render_site(&s, &PanelPaths::default()).is_err(), "{path:?} {label:?}");
        }
        let mut srv = server();
        srv.deny_list_exempt = Some("/tmp/exempt.list".into());
        assert!(render_server(&srv, None).is_err(), "the exempt list outside the folder");
    }

    /// Reloads take new lists: they are no start-only setting.
    #[test]
    fn lists_are_not_start_only() {
        let mut srv = server();
        let before = srv.restart_fingerprint();
        srv.deny_list_exempt = Some("/etc/miraserve/lists/exempt.list".into());
        assert_eq!(before, srv.restart_fingerprint());
    }

    /// A labelled deny rule with a header condition, as the panel writes a
    /// User-Agent rule; labels are checked and unique per site.
    #[test]
    fn rewrite_labels_are_written_and_checked() {
        let mut s = site();
        let mut r = RewriteRule::new("^/", RewriteAction::Deny { status: 403 });
        r.label = Some("bp-12".into());
        r.conds = vec![RewriteCond::header("User-Agent", "(?i)badbot", false)];
        s.rewrites = vec![r.clone()];
        let text = render_site(&s, &PanelPaths::default()).unwrap();
        assert!(text.contains("        rule \"^/\" deny=403 label=\"bp-12\" {\n            header \"User-Agent\" \"(?i)badbot\"\n        }\n"), "{text}");
        s.rewrites = vec![r.clone(), r.clone()];
        assert!(render_site(&s, &PanelPaths::default()).is_err(), "a label twice");
        r.label = Some("Bad Label".into());
        s.rewrites = vec![r];
        assert!(render_site(&s, &PanelPaths::default()).is_err(), "a bad label");
    }
}
