//! Pure helpers for the built-in website analytics:
//! access-log line parsing, bot detection, the page-view rule, a tiny
//! user-agent parser, external referrer hosts, response-time buckets and the
//! `{key: count}` dimension maps. No I/O here, so everything is unit-tested.

use std::collections::HashMap;
use std::sync::LazyLock;

use chrono::NaiveDateTime;
use regex_lite::Regex;
use sha2::{Digest, Sha256};

/// One access-log line in the nginx `combined` format, optionally followed
/// by extra fields (Amira's `amira` format appends `rt=$request_time`).
/// Also accepts lines wrapped in an extra pair of quotes (OLS) and the
/// Common format (no referrer / user agent).
///
/// Groups: 1 ip, 2 time, 3 request line, 4 status, 5 bytes, 6 referrer,
/// 7 user agent, 8 the rest of the line.
static LOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^"?(\S+) \S+ \S+ \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?(.*)$"#,
    )
    .expect("valid log regex")
});

static RT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|\s)rt=([0-9]+(?:\.[0-9]+)?)").expect("valid rt regex"));

/// A parsed access-log line.
#[derive(Debug, Clone, PartialEq)]
pub struct LogLine {
    pub ip: String,
    /// UTC.
    pub datetime: NaiveDateTime,
    /// `-` when the request line could not be split (e.g. `"-"`, garbage).
    pub method: String,
    /// Path including the query string, as logged.
    pub url: String,
    pub status: u16,
    pub bytes: i64,
    /// `-` when absent.
    pub referrer: String,
    /// `-` when absent.
    pub user_agent: String,
    /// Response time in milliseconds, when the line has `rt=`.
    pub rt_ms: Option<f64>,
}

/// Parse one line; `None` for lines that are not access-log lines.
pub fn parse_line(line: &str) -> Option<LogLine> {
    let line = line.trim_end_matches(['\r', '\n']);
    let caps = LOG_RE.captures(line)?;
    let ip = caps.get(1)?.as_str().to_owned();
    let datetime = parse_log_datetime(caps.get(2)?.as_str())?;
    let request = caps.get(3).map_or("", |m| m.as_str());
    let mut parts = request.split_whitespace();
    let (method, url) = match (parts.next(), parts.next()) {
        (Some(m), Some(u)) => (m.to_owned(), u.to_owned()),
        _ => ("-".to_owned(), String::new()),
    };
    let status = caps.get(4)?.as_str().parse().unwrap_or(0);
    let bytes = caps
        .get(5)
        .map_or("0", |m| m.as_str())
        .parse()
        .unwrap_or(0);
    let referrer = caps.get(6).map_or("-", |m| m.as_str()).to_owned();
    let user_agent = caps.get(7).map_or("-", |m| m.as_str()).to_owned();
    let rest = caps.get(8).map_or("", |m| m.as_str());
    let rt_ms = RT_RE
        .captures(rest)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<f64>().ok())
        .map(|s| s * 1000.0);
    Some(LogLine {
        ip,
        datetime,
        method,
        url,
        status,
        bytes,
        referrer,
        user_agent,
        rt_ms,
    })
}

/// Parse a log time like `23/Feb/2026:10:15:32 +0700` into UTC.
pub fn parse_log_datetime(s: &str) -> Option<NaiveDateTime> {
    if let Ok(dt) = chrono::DateTime::parse_from_str(s, "%d/%b/%Y:%H:%M:%S %z") {
        return Some(dt.naive_utc());
    }
    let dt_part = s.split_whitespace().next()?;
    NaiveDateTime::parse_from_str(dt_part, "%d/%b/%Y:%H:%M:%S").ok()
}

// ---------------------------------------------------------------------------
// Bots
// ---------------------------------------------------------------------------

/// Case-insensitive substrings that mark a user agent as a bot: crawlers,
/// link previews, HTTP libraries, headless browsers, uptime monitors, SEO
/// and AI crawlers, vulnerability scanners.
pub const BOT_PATTERNS: &[&str] = &[
    "bot", "crawl", "spider", "slurp", "facebookexternalhit", "embedly", "preview",
    "curl", "wget", "python-requests", "python-urllib", "aiohttp", "go-http-client",
    "okhttp", "java/", "libwww", "httpclient", "axios", "node-fetch", "headless",
    "phantomjs", "lighthouse", "pingdom", "uptime", "monitor", "statuscake",
    "site24x7", "ahrefs", "semrush", "mj12", "petalbot", "bytespider", "gptbot",
    "claudebot", "anthropic", "ccbot", "perplexity", "dataforseo", "zgrab", "masscan",
    "nmap", "nikto", "sqlmap", "wpscan", "censys", "expanse",
];

/// True for empty / `-` user agents and anything matching [`BOT_PATTERNS`].
pub fn is_bot(user_agent: &str) -> bool {
    let ua = user_agent.trim();
    if ua.is_empty() || ua == "-" {
        return true;
    }
    let lower = ua.to_ascii_lowercase();
    BOT_PATTERNS.iter().any(|p| lower.contains(p))
}

// ---------------------------------------------------------------------------
// Page views
// ---------------------------------------------------------------------------

/// File extensions that are assets, not pages.
pub const ASSET_EXTENSIONS: &[&str] = &[
    "css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico",
    "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3", "wav", "pdf", "zip", "gz",
    "txt", "xml", "json",
];

/// Background calls that are never page views even though they look like pages.
const BACKGROUND_PATHS: &[&str] = &[
    "/wp-admin/admin-ajax.php",
    "/wp-cron.php",
    "/xmlrpc.php",
    "/favicon.ico",
    "/robots.txt",
];

/// Path prefixes that are background traffic (REST calls, ACME, well-known).
const BACKGROUND_PREFIXES: &[&str] = &["/wp-json/", "/.well-known/"];

/// The path without query string or fragment.
pub fn path_only(url: &str) -> &str {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    &url[..end]
}

/// A static file (stylesheet, script, image, font, media, download, feed),
/// judged by the extension of the path (query string ignored).
pub fn is_static_asset(url: &str) -> bool {
    let path = path_only(url).to_ascii_lowercase();
    let last = path.rsplit('/').next().unwrap_or("");
    match last.rsplit_once('.') {
        Some((_, ext)) => ASSET_EXTENSIONS.contains(&ext),
        None => false,
    }
}

/// A page view, for a request already known to be a person's ([`is_bot`]):
/// GET answered 2xx or 304. Other redirects are not pages (the page they
/// point to is counted when it loads; otherwise every http→https or
/// trailing-slash redirect would count the page twice). Not a static file
/// and not a background call. Same rule as Pro (amira-daemon access_log).
pub fn is_pageview(method: &str, url: &str, status: u16) -> bool {
    if method != "GET" || !((200..300).contains(&status) || status == 304) {
        return false;
    }
    let path = path_only(url);
    if !path.starts_with('/') {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if BACKGROUND_PATHS.contains(&lower.as_str())
        || BACKGROUND_PREFIXES.iter().any(|p| lower.starts_with(p))
    {
        return false;
    }
    !is_static_asset(path)
}

/// Key for the `pages` map: the path, capped at 200 characters.
pub fn page_key(url: &str) -> String {
    let p = path_only(url);
    let p = if p.is_empty() { "/" } else { p };
    truncate_chars(&readable_path(p), 200)
}

/// `path` with percent-encoding undone when it decodes to readable UTF-8
/// (Lao paths arrive as `/%e0%ba%82…/`; `%E0` and `%e0` counted as two
/// pages). Anything that does not decode cleanly is kept as it is.
fn readable_path(path: &str) -> std::borrow::Cow<'_, str> {
    if !path.contains('%') {
        return path.into();
    }
    match urlencoding::decode(path) {
        Ok(d) if !d.chars().any(char::is_control) => d.into_owned().into(),
        _ => path.into(),
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => s[..i].to_owned(),
        None => s.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Referrers
// ---------------------------------------------------------------------------

/// Map key for page views without an external referrer host.
pub const DIRECT_KEY: &str = "(direct)";

/// What a referrer means for the site `site_host`.
#[derive(Debug, PartialEq, Eq)]
pub enum Referrer {
    /// Empty or `-`: typed URL, bookmark, app, privacy settings.
    Direct,
    /// A link on the site itself (its host or `www.` of it).
    Internal,
    /// Another site: its host, lower case, without `www.` and port.
    External(String),
}

pub fn classify_referrer(referrer: &str, site_host: &str) -> Referrer {
    let r = referrer.trim();
    if r.is_empty() || r == "-" {
        return Referrer::Direct;
    }
    let after_scheme = match r.find("://") {
        Some(i) => &r[i + 3..],
        None => r,
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port.split(']').next().map(|h| format!("{h}]")).unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or("").to_owned()
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Referrer::Direct;
    }
    let site = site_host.trim_end_matches('.').to_ascii_lowercase();
    let site_bare = site.strip_prefix("www.").unwrap_or(&site);
    let bare = host.strip_prefix("www.").unwrap_or(&host);
    if bare == site_bare {
        return Referrer::Internal;
    }
    Referrer::External(truncate_chars(bare, 100))
}

// ---------------------------------------------------------------------------
// User agents
// ---------------------------------------------------------------------------

/// Browser, OS and device class from a user agent.
#[derive(Debug, PartialEq, Eq)]
pub struct UaInfo {
    pub browser: &'static str,
    pub os: &'static str,
    pub device: &'static str,
}

pub fn parse_ua(user_agent: &str) -> UaInfo {
    let ua = user_agent.to_ascii_lowercase();
    let has = |s: &str| ua.contains(s);

    let os = if has("windows") {
        "Windows"
    } else if has("iphone") || has("ipad") || has("ipod") {
        "iOS"
    } else if has("android") {
        "Android"
    } else if has("mac os x") || has("macintosh") {
        "macOS"
    } else if has("linux") || has("x11") {
        "Linux"
    } else {
        "Other"
    };

    let browser = if has("edg/") || has("edge/") || has("edga/") || has("edgios/") {
        "Edge"
    } else if has("opr/") || has("opera") {
        "Opera"
    } else if has("samsungbrowser") {
        "Samsung Internet"
    } else if has("firefox/") || has("fxios/") {
        "Firefox"
    } else if has("chrome/") || has("crios/") || has("chromium/") {
        "Chrome"
    } else if has("safari/") && has("version/") {
        "Safari"
    } else {
        "Other"
    };

    let device = if has("ipad") || has("tablet") || (has("android") && !has("mobile")) {
        "Tablet"
    } else if has("mobi") || has("iphone") || has("ipod") || has("android") {
        "Mobile"
    } else {
        "Desktop"
    };

    UaInfo { browser, os, device }
}

// ---------------------------------------------------------------------------
// Visitors
// ---------------------------------------------------------------------------

/// `sha256(daily_salt || ip || 0x00 || user_agent)`: the same client gets
/// the same key for one UTC day; across days (new salt) it cannot be linked,
/// and the key cannot be turned back into an IP address.
pub fn visitor_hash(salt: &[u8], ip: &str, user_agent: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(ip.as_bytes());
    h.update([0u8]);
    h.update(user_agent.as_bytes());
    h.finalize().to_vec()
}

// ---------------------------------------------------------------------------
// Response times
// ---------------------------------------------------------------------------

/// Upper bounds (ms, exclusive) of the response-time buckets; the last
/// bucket is everything ≥ 3 s.
pub const RT_BOUNDS_MS: [f64; 4] = [100.0, 300.0, 1000.0, 3000.0];
pub const RT_BUCKETS: usize = 5;

pub fn rt_bucket(ms: f64) -> usize {
    RT_BOUNDS_MS.iter().position(|b| ms < *b).unwrap_or(RT_BUCKETS - 1)
}

/// Estimate the 95th percentile (ms) from bucket counts by linear
/// interpolation inside the bucket that holds it (the open last bucket is
/// treated as 3–10 s). `None` without samples.
pub fn p95_from_buckets(buckets: &[i64; RT_BUCKETS]) -> Option<f64> {
    percentile_from_buckets(buckets, 0.95)
}

pub fn percentile_from_buckets(buckets: &[i64; RT_BUCKETS], q: f64) -> Option<f64> {
    let total: i64 = buckets.iter().sum();
    if total <= 0 {
        return None;
    }
    let lower = [0.0, 100.0, 300.0, 1000.0, 3000.0];
    let upper = [100.0, 300.0, 1000.0, 3000.0, 10000.0];
    let target = q * total as f64;
    let mut cum = 0.0;
    for i in 0..RT_BUCKETS {
        let c = buckets[i] as f64;
        if c > 0.0 && cum + c >= target {
            let frac = ((target - cum) / c).clamp(0.0, 1.0);
            return Some(lower[i] + frac * (upper[i] - lower[i]));
        }
        cum += c;
    }
    Some(upper[RT_BUCKETS - 1])
}

/// Read a JSONB bucket array (missing / short / garbage → zeros).
pub fn buckets_from_json(v: &serde_json::Value) -> [i64; RT_BUCKETS] {
    let mut out = [0i64; RT_BUCKETS];
    if let Some(arr) = v.as_array() {
        for (i, x) in arr.iter().take(RT_BUCKETS).enumerate() {
            out[i] = x.as_i64().unwrap_or(0).max(0);
        }
    }
    out
}

pub fn add_buckets(a: &mut [i64; RT_BUCKETS], b: &[i64; RT_BUCKETS]) {
    for i in 0..RT_BUCKETS {
        a[i] += b[i];
    }
}

// ---------------------------------------------------------------------------
// Dimension maps
// ---------------------------------------------------------------------------

/// Keys kept per dimension map per row.
pub const MAP_KEEP: usize = 500;

/// Add a JSONB `{key: count}` object into `into`.
pub fn add_json_map(into: &mut HashMap<String, i64>, v: &serde_json::Value) {
    if let Some(obj) = v.as_object() {
        for (k, c) in obj {
            if let Some(n) = c.as_i64() {
                *into.entry(k.clone()).or_insert(0) += n;
            }
        }
    }
}

/// The `n` largest entries, by count then key (deterministic).
pub fn top_n(map: &HashMap<String, i64>, n: usize) -> Vec<(String, i64)> {
    let mut v: Vec<(String, i64)> = map
        .iter()
        .filter(|(_, c)| **c > 0)
        .map(|(k, c)| (k.clone(), *c))
        .collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// Merge `existing` (JSONB) and `batch` by adding counts, keep the top
/// [`MAP_KEEP`], return as a JSONB object.
pub fn merge_trim(existing: &serde_json::Value, batch: &HashMap<String, i64>) -> serde_json::Value {
    let mut m: HashMap<String, i64> = HashMap::new();
    add_json_map(&mut m, existing);
    for (k, c) in batch {
        *m.entry(k.clone()).or_insert(0) += c;
    }
    let obj: serde_json::Map<String, serde_json::Value> = top_n(&m, MAP_KEEP)
        .into_iter()
        .map(|(k, c)| (k, serde_json::Value::from(c)))
        .collect();
    serde_json::Value::Object(obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME_WIN: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36";
    const SAFARI_IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1";
    const SAFARI_IPAD: &str = "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1";
    const SAFARI_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15";
    const FIREFOX_LINUX: &str = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0";
    const EDGE_WIN: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36 Edg/129.0.2792.79";
    const OPERA_WIN: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 OPR/114.0.0.0";
    const SAMSUNG: &str = "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36";
    const CHROME_ANDROID: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Mobile Safari/537.36";
    const ANDROID_TABLET: &str = "Mozilla/5.0 (Linux; Android 13; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36";
    const CHROME_IOS: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/129.0.6668.69 Mobile/15E148 Safari/604.1";

    #[test]
    fn parses_old_combined_line() {
        let l = parse_line(&format!(
            r#"203.0.113.9 - - [16/Oct/2026:10:15:32 +0700] "GET /menu?x=1 HTTP/1.1" 200 1234 "https://www.google.com/" "{CHROME_WIN}""#
        ))
        .unwrap();
        assert_eq!(l.ip, "203.0.113.9");
        assert_eq!(l.datetime.to_string(), "2026-10-16 03:15:32");
        assert_eq!(l.method, "GET");
        assert_eq!(l.url, "/menu?x=1");
        assert_eq!(l.status, 200);
        assert_eq!(l.bytes, 1234);
        assert_eq!(l.referrer, "https://www.google.com/");
        assert_eq!(l.user_agent, CHROME_WIN);
        assert_eq!(l.rt_ms, None);
    }

    #[test]
    fn parses_new_amira_line_with_rt() {
        let l = parse_line(
            r#"2001:db8::1 - - [16/Oct/2026:10:15:32 +0000] "POST /wp-login.php HTTP/2.0" 302 0 "-" "Mozilla/5.0 (X11; Linux x86_64)" rt=0.153"#,
        )
        .unwrap();
        assert_eq!(l.ip, "2001:db8::1");
        assert_eq!(l.method, "POST");
        assert_eq!(l.status, 302);
        assert_eq!(l.referrer, "-");
        assert!((l.rt_ms.unwrap() - 153.0).abs() < 1e-6);
    }

    #[test]
    fn parses_ols_quoted_and_common_lines() {
        let l = parse_line(
            r#""1.2.3.4 - - [16/Oct/2026:10:15:32 +0000] "GET / HTTP/1.1" 200 5 "-" "Mozilla/5.0 Firefox/131.0"""#,
        )
        .unwrap();
        assert_eq!(l.ip, "1.2.3.4");
        assert_eq!(l.user_agent, "Mozilla/5.0 Firefox/131.0");
        let c = parse_line(r#"1.2.3.4 - - [16/Oct/2026:10:15:32 +0000] "GET /a HTTP/1.0" 404 -"#)
            .unwrap();
        assert_eq!(c.bytes, 0);
        assert_eq!(c.user_agent, "-");
        assert_eq!(c.referrer, "-");
    }

    #[test]
    fn parses_escaped_quotes_and_bad_request_lines() {
        let l = parse_line(
            r#"1.2.3.4 - - [16/Oct/2026:10:15:32 +0000] "GET /q HTTP/1.1" 200 5 "-" "Evil \"agent\"" rt=1.000"#,
        )
        .unwrap();
        assert_eq!(l.user_agent, r#"Evil \"agent\""#);
        assert_eq!(l.rt_ms, Some(1000.0));
        let bad = parse_line(r#"5.6.7.8 - - [16/Oct/2026:10:15:32 +0000] "-" 400 0 "-" "-" rt=0.000"#)
            .unwrap();
        assert_eq!(bad.method, "-");
        assert_eq!(bad.status, 400);
        assert!(parse_line("garbage line").is_none());
    }

    #[test]
    fn bot_list_classes() {
        // empty
        assert!(is_bot(""));
        assert!(is_bot("-"));
        // search crawlers
        assert!(is_bot("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"));
        assert!(is_bot("Mozilla/5.0 (compatible; bingbot/2.0)"));
        assert!(is_bot("Mozilla/5.0 (compatible; Yahoo! Slurp)"));
        assert!(is_bot("Baiduspider"));
        // link previews
        assert!(is_bot("facebookexternalhit/1.1"));
        assert!(is_bot("Mozilla/5.0 (compatible; Embedly/0.2)"));
        // HTTP libraries
        for ua in ["curl/8.5.0", "Wget/1.21", "python-requests/2.31", "Python-urllib/3.12",
                   "aiohttp/3.9", "Go-http-client/1.1", "okhttp/4.12", "Java/17.0.2",
                   "libwww-perl/6.72", "Apache-HttpClient/4.5", "axios/1.6", "node-fetch/1.0"] {
            assert!(is_bot(ua), "{ua}");
        }
        // headless / audits
        assert!(is_bot("Mozilla/5.0 HeadlessChrome/120.0"));
        assert!(is_bot("PhantomJS/2.1"));
        assert!(is_bot("Mozilla/5.0 Chrome-Lighthouse"));
        // uptime monitors
        for ua in ["Pingdom.com_bot", "UptimeRobot/2.0", "Better Uptime Bot", "StatusCake",
                   "Site24x7", "Amira-Monitor/1.0"] {
            assert!(is_bot(ua), "{ua}");
        }
        // SEO + AI crawlers
        for ua in ["AhrefsBot/7.0", "SemrushBot", "MJ12bot", "PetalBot", "Bytespider",
                   "GPTBot/1.0", "ClaudeBot/1.0", "anthropic-ai", "CCBot/2.0",
                   "PerplexityBot", "DataForSeoBot"] {
            assert!(is_bot(ua), "{ua}");
        }
        // scanners
        for ua in ["zgrab/0.x", "masscan/1.3", "Nmap Scripting Engine", "Nikto",
                   "sqlmap/1.7", "WPScan v3.8", "CensysInspect/1.1", "Expanse, a Palo Alto Networks company"] {
            assert!(is_bot(ua), "{ua}");
        }
        // humans
        for ua in [CHROME_WIN, SAFARI_IPHONE, FIREFOX_LINUX, EDGE_WIN, SAMSUNG] {
            assert!(!is_bot(ua), "{ua}");
        }
    }

    #[test]
    fn pageview_rule() {
        assert!(is_pageview("GET", "/", 200));
        assert!(is_pageview("GET", "/menu", 200));
        assert!(is_pageview("GET", "/about.html", 200));
        assert!(is_pageview("GET", "/index.php?p=2", 200));
        assert!(is_pageview("GET", "/cached", 304));
        // redirects are not page views (http→https, trailing slash)
        assert!(!is_pageview("GET", "/old", 301));
        assert!(!is_pageview("GET", "/blog", 302));
        assert!(!is_pageview("GET", "/x", 307));
        assert!(is_pageview("GET", "/v1.2/notes", 200));
        // not GET
        assert!(!is_pageview("HEAD", "/", 200));
        assert!(!is_pageview("POST", "/contact", 200));
        // status
        assert!(!is_pageview("GET", "/missing", 404));
        assert!(!is_pageview("GET", "/", 500));
        // assets
        for p in ["/app.css", "/app.JS", "/x.mjs", "/a.map", "/i.png", "/i.jpg", "/i.jpeg",
                  "/i.gif", "/i.webp", "/i.avif", "/i.svg", "/f.woff2", "/f.ttf", "/v.mp4",
                  "/d.pdf", "/sitemap.xml", "/data.json", "/a.txt", "/x.zip", "/x.gz"] {
            assert!(!is_pageview("GET", p, 200), "{p}");
        }
        assert!(!is_pageview("GET", "/style.css?ver=6.6", 200));
        // background
        for p in ["/wp-admin/admin-ajax.php", "/wp-cron.php?doing=1", "/xmlrpc.php",
                  "/favicon.ico", "/robots.txt", "/wp-json/wp/v2/posts", "/.well-known/acme-challenge/x"] {
            assert!(!is_pageview("GET", p, 200), "{p}");
        }
        assert!(!is_pageview("GET", "", 200));
        assert!(is_static_asset("/a/b/app.CSS?v=2"));
        assert!(!is_static_asset("/v1.2/notes"));
        assert!(!is_static_asset("/index.php"));
        assert!(!is_static_asset("/"));
        assert_eq!(page_key("/menu?x=1#top"), "/menu");
        assert_eq!(page_key("/%e0%ba%82%e0%bb%88%e0%ba%b2%e0%ba%a7%e0%ba%aa%e0%ba%b2%e0%ba%99/?p=2"), "/ຂ່າວສານ/");
        assert_eq!(page_key("/a%ffb"), "/a%ffb");
    }

    #[test]
    fn ua_parser() {
        let t = |ua: &str| {
            let i = parse_ua(ua);
            (i.browser, i.os, i.device)
        };
        assert_eq!(t(CHROME_WIN), ("Chrome", "Windows", "Desktop"));
        assert_eq!(t(SAFARI_IPHONE), ("Safari", "iOS", "Mobile"));
        assert_eq!(t(SAFARI_IPAD), ("Safari", "iOS", "Tablet"));
        assert_eq!(t(SAFARI_MAC), ("Safari", "macOS", "Desktop"));
        assert_eq!(t(FIREFOX_LINUX), ("Firefox", "Linux", "Desktop"));
        assert_eq!(t(EDGE_WIN), ("Edge", "Windows", "Desktop"));
        assert_eq!(t(OPERA_WIN), ("Opera", "Windows", "Desktop"));
        assert_eq!(t(SAMSUNG), ("Samsung Internet", "Android", "Mobile"));
        assert_eq!(t(CHROME_ANDROID), ("Chrome", "Android", "Mobile"));
        assert_eq!(t(ANDROID_TABLET), ("Chrome", "Android", "Tablet"));
        assert_eq!(t(CHROME_IOS), ("Chrome", "iOS", "Mobile"));
        assert_eq!(t("SomethingElse/1.0"), ("Other", "Other", "Desktop"));
    }

    #[test]
    fn referrers() {
        let s = "example.com";
        assert_eq!(classify_referrer("-", s), Referrer::Direct);
        assert_eq!(classify_referrer("", s), Referrer::Direct);
        assert_eq!(classify_referrer("https://example.com/a", s), Referrer::Internal);
        assert_eq!(classify_referrer("https://www.example.com/a", s), Referrer::Internal);
        assert_eq!(classify_referrer("http://EXAMPLE.com:8080/", s), Referrer::Internal);
        assert_eq!(
            classify_referrer("https://www.google.com/search?q=x", s),
            Referrer::External("google.com".into())
        );
        assert_eq!(
            classify_referrer("https://l.facebook.com/l.php?u=1", s),
            Referrer::External("l.facebook.com".into())
        );
        assert_eq!(
            classify_referrer("android-app://com.google.android.gm/", s),
            Referrer::External("com.google.android.gm".into())
        );
        assert_eq!(
            classify_referrer("https://blog.example.com/", s),
            Referrer::External("blog.example.com".into())
        );
    }

    #[test]
    fn visitor_hash_depends_on_salt_ip_and_ua() {
        let a = visitor_hash(b"salt1", "1.2.3.4", "UA");
        assert_eq!(a.len(), 32);
        assert_eq!(a, visitor_hash(b"salt1", "1.2.3.4", "UA"));
        assert_ne!(a, visitor_hash(b"salt2", "1.2.3.4", "UA"));
        assert_ne!(a, visitor_hash(b"salt1", "1.2.3.5", "UA"));
        assert_ne!(a, visitor_hash(b"salt1", "1.2.3.4", "UA2"));
    }

    #[test]
    fn buckets_and_p95() {
        assert_eq!(rt_bucket(0.0), 0);
        assert_eq!(rt_bucket(99.9), 0);
        assert_eq!(rt_bucket(100.0), 1);
        assert_eq!(rt_bucket(999.0), 2);
        assert_eq!(rt_bucket(2999.0), 3);
        assert_eq!(rt_bucket(3000.0), 4);
        assert_eq!(rt_bucket(60000.0), 4);
        assert_eq!(p95_from_buckets(&[0; 5]), None);
        // all fast: p95 inside 0–100
        let p = p95_from_buckets(&[100, 0, 0, 0, 0]).unwrap();
        assert!((p - 95.0).abs() < 1e-9, "{p}");
        // 90 fast + 10 in 300–1000: 95th is halfway into the 3rd bucket
        let p = p95_from_buckets(&[90, 0, 10, 0, 0]).unwrap();
        assert!((p - 650.0).abs() < 1e-9, "{p}");
        // everything slow
        let p = p95_from_buckets(&[0, 0, 0, 0, 20]).unwrap();
        assert!(p > 3000.0 && p <= 10000.0);
        let b = buckets_from_json(&serde_json::json!([1, 2, "x", 4]));
        assert_eq!(b, [1, 2, 0, 4, 0]);
        let mut a = [1, 1, 1, 1, 1];
        add_buckets(&mut a, &[1, 2, 3, 4, 5]);
        assert_eq!(a, [2, 3, 4, 5, 6]);
    }

    #[test]
    fn map_merge_adds_and_trims() {
        let existing = serde_json::json!({"/a": 5, "/b": 1});
        let mut batch = HashMap::new();
        batch.insert("/a".to_owned(), 2);
        batch.insert("/c".to_owned(), 3);
        let m = merge_trim(&existing, &batch);
        assert_eq!(m["/a"], 7);
        assert_eq!(m["/b"], 1);
        assert_eq!(m["/c"], 3);

        // A page popular across many small batches is never lost: counts add.
        let mut acc = serde_json::json!({});
        for i in 0..50 {
            let mut b = HashMap::new();
            b.insert("/popular".to_owned(), 1);
            b.insert(format!("/once-{i}"), 1);
            acc = merge_trim(&acc, &b);
        }
        assert_eq!(acc["/popular"], 50);

        // Trim to MAP_KEEP, keeping the largest.
        let mut big = HashMap::new();
        for i in 0..(MAP_KEEP + 100) {
            big.insert(format!("/p{i}"), 1);
        }
        big.insert("/top".to_owned(), 1000);
        let m = merge_trim(&serde_json::json!({}), &big);
        assert_eq!(m.as_object().unwrap().len(), MAP_KEEP);
        assert_eq!(m["/top"], 1000);
        let top = top_n(&HashMap::from([("b".to_owned(), 2), ("a".to_owned(), 2), ("c".to_owned(), 5)]), 2);
        assert_eq!(top, vec![("c".to_owned(), 5), ("a".to_owned(), 2)]);
    }
}
