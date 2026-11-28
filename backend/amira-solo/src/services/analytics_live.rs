//! Analytics → Live: what is happening on the sites right now, from the
//! nginx access logs ("Live"). Same design as Pro's
//! `amira-api` `services::analytics_live`.
//!
//! - The logs are tailed **only while someone watches**: the first viewer
//!   (an SSE subscriber) starts the tailer, it stops [`IDLE_STOP`] after
//!   the last one leaves and forgets everything it held.
//! - Nothing is written to the database. The last [`WINDOW`] of requests is
//!   kept in memory (a ring buffer, at most [`MAX_EVENTS`]) for replay and
//!   for viewers who join; the stream carries a masked address
//!   (`203.0.x.x`), the full address only leaves this process through the
//!   audited reveal ([`reveal`]).
//! - Cheap: one `stat` per log per second, reading only what was appended
//!   (rotation = new inode or a shorter file → read the new file from its
//!   start); static files answered OK are counted in requests/s but not
//!   sent as events.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::error::AppError;
use crate::services::analytics_classify::{self as ac, LogLine};
use crate::services::geoip::{self, Country};

/// How far back the ring buffer (and replay) reaches.
pub const WINDOW: Duration = Duration::from_secs(15 * 60);
/// Requests a viewer gets when joining: the last five minutes.
pub const JOIN_WINDOW: Duration = Duration::from_secs(5 * 60);
/// Most events kept, whatever the window (memory bound on a busy server).
pub const MAX_EVENTS: usize = 40_000;
/// Most events sent to a joining viewer or a replay.
pub const MAX_SENT: usize = 6_000;
/// The tailer stops this long after the last viewer left (page reloads and
/// reconnects do not restart it).
pub const IDLE_STOP: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_secs(1);
const SITES_REFRESH: Duration = Duration::from_secs(30);
/// Read from the end of each log when the tailer starts, for the replay.
const BACKFILL_BYTES: u64 = 512 * 1024;
/// Most bytes read from one log per poll; a log growing faster is skipped
/// ahead (counted in `dropped`).
const MAX_READ: u64 = 4 * 1024 * 1024;
const MAX_PATH_CHARS: usize = 300;
/// Seconds of request counts kept for requests/s.
const RPS_SECONDS: usize = 10;

// ---------------------------------------------------------------------------
// Pure helpers (unit-tested)
// ---------------------------------------------------------------------------

/// An address with its host part hidden: `203.0.x.x`, `2001:db8:x:x:x:x:x:x`.
#[must_use]
pub fn mask_ip(ip: &str) -> String {
    match ip.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.x.x", o[0], o[1])
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let o = v4.octets();
                return format!("{}.{}.x.x", o[0], o[1]);
            }
            let s = v6.segments();
            format!("{:x}:{:x}:x:x:x:x:x:x", s[0], s[1])
        }
        Err(_) => "hidden".to_owned(),
    }
}

/// Known bots by user-agent token (case-insensitive substring → name),
/// checked in order: specific names before generic tools.
const BOT_NAMES: &[(&str, &str)] = &[
    ("googlebot", "Googlebot"),
    ("google-inspectiontool", "Google Inspection Tool"),
    ("adsbot-google", "Google Ads bot"),
    ("mediapartners-google", "Google AdSense"),
    ("googleother", "GoogleOther"),
    ("bingbot", "Bingbot"),
    ("bingpreview", "Bing preview"),
    ("applebot", "Applebot"),
    ("yandex", "YandexBot"),
    ("baiduspider", "Baiduspider"),
    ("duckduckbot", "DuckDuckBot"),
    ("duckassistbot", "DuckAssistBot"),
    ("slurp", "Yahoo Slurp"),
    ("facebookexternalhit", "Facebook link preview"),
    ("meta-externalagent", "Meta AI crawler"),
    ("twitterbot", "X (Twitter) link preview"),
    ("linkedinbot", "LinkedIn link preview"),
    ("telegrambot", "Telegram link preview"),
    ("whatsapp", "WhatsApp link preview"),
    ("discordbot", "Discord link preview"),
    ("slackbot", "Slack link preview"),
    ("gptbot", "GPTBot"),
    ("chatgpt-user", "ChatGPT"),
    ("oai-searchbot", "OpenAI search"),
    ("claudebot", "ClaudeBot"),
    ("claude-user", "Claude"),
    ("anthropic", "Anthropic"),
    ("perplexity", "PerplexityBot"),
    ("ccbot", "Common Crawl"),
    ("bytespider", "Bytespider"),
    ("amazonbot", "Amazonbot"),
    ("petalbot", "PetalBot"),
    ("ahrefs", "AhrefsBot"),
    ("semrush", "SemrushBot"),
    ("mj12bot", "MJ12bot"),
    ("dotbot", "DotBot"),
    ("dataforseo", "DataForSeoBot"),
    ("seznambot", "SeznamBot"),
    ("uptimerobot", "UptimeRobot"),
    ("pingdom", "Pingdom"),
    ("statuscake", "StatusCake"),
    ("site24x7", "Site24x7"),
    ("betteruptime", "Better Uptime"),
    ("lighthouse", "Lighthouse"),
    ("headlesschrome", "Headless Chrome"),
    ("wpscan", "WPScan"),
    ("sqlmap", "sqlmap"),
    ("nikto", "Nikto"),
    ("nmap", "Nmap"),
    ("masscan", "masscan"),
    ("zgrab", "zgrab"),
    ("censys", "Censys"),
    ("expanse", "Palo Alto Expanse"),
    ("nuclei", "Nuclei"),
    ("curl", "curl"),
    ("wget", "Wget"),
    ("python-requests", "Python requests"),
    ("python-urllib", "Python urllib"),
    ("aiohttp", "Python aiohttp"),
    ("go-http-client", "Go HTTP client"),
    ("okhttp", "OkHttp"),
    ("java/", "Java"),
    ("libwww-perl", "libwww-perl"),
    ("axios", "axios"),
    ("node-fetch", "node-fetch"),
    ("wordpress/", "WordPress"),
];

const SCANNERS: &[&str] = &[
    "WPScan", "sqlmap", "Nikto", "Nmap", "masscan", "zgrab", "Censys", "Palo Alto Expanse", "Nuclei",
];
const MONITORS: &[&str] = &["UptimeRobot", "Pingdom", "StatusCake", "Site24x7", "Better Uptime"];
const TOOLS: &[&str] = &[
    "curl", "Wget", "Python requests", "Python urllib", "Python aiohttp", "Go HTTP client",
    "OkHttp", "Java", "libwww-perl", "axios", "node-fetch",
];

/// The name of a known bot, for "bot crawling (Googlebot)"; None for an
/// unknown or missing user agent.
#[must_use]
pub fn bot_name(user_agent: Option<&str>) -> Option<&'static str> {
    let ua = user_agent?.to_ascii_lowercase();
    BOT_NAMES.iter().find(|(token, _)| ua.contains(token)).map(|(_, name)| *name)
}

fn extension(path: &str) -> Option<String> {
    let last = path.rsplit('/').next()?;
    let (_, ext) = last.rsplit_once('.')?;
    (!ext.is_empty() && ext.len() <= 5).then(|| ext.to_ascii_lowercase())
}

fn has_query_key(query: &str, keys: &[&str]) -> bool {
    query.split('&').any(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        keys.contains(&k.to_ascii_lowercase().as_str()) && !v.is_empty()
    })
}

/// Who made a request, for [`describe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who<'a> {
    Person,
    /// A bot, by name when known.
    Bot(Option<&'a str>),
}

/// What a request does, in plain words: "reading /ຂ່າວສານ/", "logging in
/// to WordPress", "searching", "downloading a PDF", "submitting a form",
/// "bot crawling (Googlebot)". `path` is readable (decoded) without the
/// query; `query` is the raw query string. Search terms are never shown.
#[must_use]
pub fn describe(method: &str, path: &str, query: &str, status: u16, who: Who<'_>) -> String {
    let lower = path.to_ascii_lowercase();
    let shown = if path.is_empty() { "/" } else { path };
    // The feed reads "<who> is <this>": every phrase fits after "is".
    // Scripts and unnamed bots trying a WordPress login are named as such
    // (they are the brute-force attempts worth seeing).
    if matches!(who, Who::Bot(None)) || matches!(who, Who::Bot(Some(n)) if TOOLS.contains(&n)) {
        if lower == "/wp-login.php" && method.eq_ignore_ascii_case("POST") {
            return match who {
                Who::Bot(Some(name)) => format!("trying to log in to WordPress ({name})"),
                _ => "trying to log in to WordPress".to_owned(),
            };
        }
    }
    if who == Who::Bot(None) {
        return format!("crawling {shown}");
    }
    if let Who::Bot(Some(name)) = who {
        return if SCANNERS.contains(&name) {
            format!("scanning for weaknesses ({name})")
        } else if MONITORS.contains(&name) {
            format!("checking that the site is up ({name})")
        } else if TOOLS.contains(&name) {
            format!("fetching {shown} with a script ({name})")
        } else if name.ends_with("link preview") {
            format!("making a link preview ({name})")
        } else {
            format!("bot crawling ({name})")
        };
    }
    match status {
        404 | 410 => return format!("page not found: {shown}"),
        401 | 403 => return format!("blocked from {shown}"),
        429 => return format!("slowed down (too many requests): {shown}"),
        500..=599 => return format!("server error on {shown}"),
        _ => {}
    }
    let post = method.eq_ignore_ascii_case("POST");
    if lower == "/wp-login.php" {
        return if post && has_query_key(query, &["action"]) && query.contains("lostpassword") {
            "resetting a WordPress password".to_owned()
        } else if post {
            "logging in to WordPress".to_owned()
        } else {
            "opening the WordPress login page".to_owned()
        };
    }
    if lower == "/wp-admin/admin-ajax.php" {
        return "WordPress background request".to_owned();
    }
    if lower == "/wp-cron.php" {
        return "running WordPress scheduled tasks".to_owned();
    }
    if lower == "/xmlrpc.php" {
        return "calling WordPress XML-RPC".to_owned();
    }
    if lower.starts_with("/wp-admin") {
        return "working in the WordPress dashboard".to_owned();
    }
    if lower.starts_with("/wp-json/") {
        return "calling the WordPress API".to_owned();
    }
    if has_query_key(query, &["add-to-cart"]) || lower.contains("/cart") {
        return "shopping: looking at the cart".to_owned();
    }
    if lower.contains("/checkout") {
        return "shopping: checking out".to_owned();
    }
    let login_path = ["/login", "/signin", "/sign-in", "/user/login", "/account/login", "/auth/login", "/admin/login"]
        .iter()
        .any(|p| lower == *p || lower.starts_with(&format!("{p}/")) || lower.starts_with(&format!("{p}.")));
    if login_path {
        return if post { "logging in".to_owned() } else { "opening a login page".to_owned() };
    }
    if has_query_key(query, &["s", "q", "search", "query", "keyword", "keywords"])
        || lower.starts_with("/search")
        || lower.contains("/search/")
    {
        return "searching".to_owned();
    }
    match method.to_ascii_uppercase().as_str() {
        "POST" if lower.starts_with("/api/") || lower.contains("/graphql") => {
            return format!("sending data to the API ({shown})");
        }
        "POST" => return "submitting a form".to_owned(),
        "PUT" | "PATCH" => return format!("updating data ({shown})"),
        "DELETE" => return format!("deleting data ({shown})"),
        "HEAD" => return format!("checking {shown}"),
        "OPTIONS" => return format!("preparing a request to {shown}"),
        _ => {}
    }
    if let Some(ext) = extension(&lower) {
        let what = match ext.as_str() {
            "pdf" => Some("downloading a PDF".to_owned()),
            "zip" | "rar" | "7z" | "gz" | "tgz" | "tar" | "bz2" | "xz" => {
                Some(format!("downloading a file ({})", ext.to_ascii_uppercase()))
            }
            "doc" | "docx" | "odt" | "rtf" => Some("downloading a document".to_owned()),
            "xls" | "xlsx" | "ods" | "csv" => Some("downloading a spreadsheet".to_owned()),
            "ppt" | "pptx" | "odp" => Some("downloading a presentation".to_owned()),
            "apk" | "exe" | "msi" | "dmg" | "deb" => Some("downloading an app".to_owned()),
            "mp4" | "webm" | "mov" | "m3u8" => Some("watching a video".to_owned()),
            "mp3" | "wav" | "ogg" | "m4a" => Some("listening to audio".to_owned()),
            "jpg" | "jpeg" | "png" | "gif" | "webp" | "avif" | "svg" => Some("viewing an image".to_owned()),
            "xml" if lower.contains("sitemap") => Some("reading the sitemap".to_owned()),
            "xml" | "rss" if lower.contains("feed") || ext == "rss" => Some("reading the news feed".to_owned()),
            "txt" if lower == "/robots.txt" => Some("reading robots.txt".to_owned()),
            "css" | "js" | "mjs" | "woff" | "woff2" | "ttf" | "otf" | "map" | "ico" => {
                Some(format!("loading {shown}"))
            }
            _ => None,
        };
        if let Some(w) = what {
            return w;
        }
    }
    if lower.starts_with("/api/") {
        return format!("calling the API ({shown})");
    }
    if lower.ends_with("/feed") || lower.ends_with("/feed/") {
        return "reading the news feed".to_owned();
    }
    if shown == "/" {
        return "reading the home page".to_owned();
    }
    format!("reading {shown}")
}

/// The path as people read it (percent-encoding undone when it decodes to
/// clean UTF-8), at most [`MAX_PATH_CHARS`] characters.
fn readable_path(path: &str) -> String {
    let decoded = crate::services::analytics_export::readable_path(path);
    if decoded.chars().count() <= MAX_PATH_CHARS {
        return decoded.into_owned();
    }
    let mut s: String = decoded.chars().take(MAX_PATH_CHARS).collect();
    s.push('…');
    s
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// One request, as the Live page shows it. The full address stays in this
/// process (`#[serde(skip)]`).
#[derive(Debug, Clone, Serialize)]
pub struct LiveEvent {
    pub id: u64,
    /// When the request was logged (unix ms; the log has whole seconds).
    pub ts: i64,
    pub site: String,
    pub domain_id: Uuid,
    #[serde(skip)]
    pub ip: String,
    pub ip_masked: String,
    /// A short random key per visitor (address + browser) for counting
    /// visitors; it changes every time the tailer starts and is never
    /// stored.
    pub visitor: String,
    pub country: Option<Country>,
    /// Not known with the country database the panel uses.
    pub city: Option<String>,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub rt_ms: Option<f64>,
    pub bytes: i64,
    pub bot: bool,
    pub bot_name: Option<&'static str>,
    pub browser: Option<&'static str>,
    pub os: Option<&'static str>,
    pub device: Option<&'static str>,
    /// A person's page view (counted like the daily analytics).
    pub page: bool,
    pub action: String,
}

/// Server location for the map and whether countries can be shown.
#[derive(Debug, Clone, Serialize)]
pub struct LiveHello {
    pub server: Option<Country>,
    pub window_minutes: u64,
    pub geoip_available: bool,
    pub geoip_attribution: &'static str,
    pub geoip_attribution_url: &'static str,
    /// The requests of the last five minutes (newest last).
    pub events: Vec<Arc<LiveEvent>>,
    /// More happened than is sent (busy server).
    pub truncated: bool,
}

/// Requests per second (every request, static files included).
#[derive(Debug, Clone, Default, Serialize)]
pub struct LiveStats {
    pub rps: f64,
    /// Per site, only sites with requests.
    pub sites: HashMap<String, f64>,
    /// Lines skipped because a log grew faster than it is read.
    pub dropped: u64,
    pub sites_watched: usize,
}

/// What the stream sends.
#[derive(Debug, Clone)]
pub enum LiveMessage {
    Events(Vec<Arc<LiveEvent>>),
    Stats(LiveStats),
}

// ---------------------------------------------------------------------------
// Hub: viewers, ring buffer, tailer lifecycle
// ---------------------------------------------------------------------------

#[derive(Default)]
struct HubState {
    viewers: usize,
    running: bool,
    last_viewer_left: Option<Instant>,
    ring: VecDeque<Arc<LiveEvent>>,
    /// Last event id handed out.
    next_id: u64,
}

struct Hub {
    state: Mutex<HubState>,
    tx: broadcast::Sender<Arc<LiveMessage>>,
}

static HUB: LazyLock<Hub> = LazyLock::new(|| Hub {
    state: Mutex::new(HubState::default()),
    tx: broadcast::channel(256).0,
});

fn lock() -> std::sync::MutexGuard<'static, HubState> {
    // A panic while holding the lock leaves plain data: keep going.
    HUB.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A connected viewer; dropping it (the stream ends) lets the tailer stop.
pub struct Viewer {
    pub rx: broadcast::Receiver<Arc<LiveMessage>>,
}

impl Drop for Viewer {
    fn drop(&mut self) {
        let mut s = lock();
        s.viewers = s.viewers.saturating_sub(1);
        if s.viewers == 0 {
            s.last_viewer_left = Some(Instant::now());
        }
    }
}

/// Join: start the tailer if it is not running.
pub fn subscribe(db: PgPool) -> Viewer {
    let rx = HUB.tx.subscribe();
    let start = {
        let mut s = lock();
        s.viewers += 1;
        s.last_viewer_left = None;
        !std::mem::replace(&mut s.running, true)
    };
    if start {
        tokio::spawn(run_tailer(db));
    }
    Viewer { rx }
}

fn newest_since(window: Duration, max: usize) -> (Vec<Arc<LiveEvent>>, bool) {
    let cutoff = Utc::now().timestamp_millis() - i64::try_from(window.as_millis()).unwrap_or(i64::MAX);
    let s = lock();
    let mut out: Vec<Arc<LiveEvent>> = s.ring.iter().rev().take_while(|e| e.ts >= cutoff).take(max + 1).cloned().collect();
    let truncated = out.len() > max;
    out.truncate(max);
    out.reverse();
    (out, truncated)
}

/// The greeting of a new viewer: server location and the last five minutes.
#[must_use]
pub fn hello(server_ip: Option<&str>) -> LiveHello {
    let (events, truncated) = newest_since(JOIN_WINDOW, MAX_SENT);
    LiveHello {
        server: server_country(server_ip),
        window_minutes: WINDOW.as_secs() / 60,
        geoip_available: geoip::available(),
        geoip_attribution: geoip::ATTRIBUTION,
        geoip_attribution_url: geoip::ATTRIBUTION_URL,
        events,
        truncated,
    }
}

/// Everything still held (the last 15 minutes, newest last), for replay.
#[must_use]
pub fn recent() -> (Vec<Arc<LiveEvent>>, bool) {
    newest_since(WINDOW, MAX_SENT)
}

/// The full address of a held event, for the audited reveal. None once it
/// left the window (or the tailer stopped).
#[must_use]
pub fn reveal(id: u64) -> Option<Arc<LiveEvent>> {
    let s = lock();
    // Ids grow with the ring: binary search.
    let i = s.ring.partition_point(|e| e.id < id);
    s.ring.get(i).filter(|e| e.id == id).cloned()
}

/// Where the server is on the map: the country of its public address
/// (`[dns] server_ipv4`), when the GeoIP database knows it.
fn server_country(server_ip: Option<&str>) -> Option<Country> {
    server_ip.and_then(geoip::country)
}

// ---------------------------------------------------------------------------
// Tailer
// ---------------------------------------------------------------------------

struct Site {
    domain_id: Uuid,
    domain: String,
    path: String,
}

#[derive(Default)]
struct FileState {
    inode: u64,
    offset: u64,
    /// `offset` is at the start of a line (false after seeking into the
    /// middle of the file: the first line read is partial and skipped).
    aligned: bool,
}

struct Tailer {
    files: HashMap<String, FileState>,
    sites: Vec<Site>,
    /// Random per run: visitor keys cannot be matched across runs.
    key: [u8; 32],
    countries: HashMap<String, Option<Country>>,
    /// Requests per second, newest last: (unix second, site → count).
    seconds: VecDeque<(i64, HashMap<String, u32>)>,
    dropped: u64,
    started: bool,
}

impl Tailer {
    fn new() -> Self {
        Self {
            files: HashMap::new(),
            sites: Vec::new(),
            key: rand::random(),
            countries: HashMap::new(),
            seconds: VecDeque::new(),
            dropped: 0,
            started: false,
        }
    }

    fn country(&mut self, ip: &str) -> Option<Country> {
        if self.countries.len() > 20_000 {
            self.countries.clear();
        }
        self.countries.entry(ip.to_owned()).or_insert_with(|| geoip::country(ip)).clone()
    }

    fn visitor_key(&self, ip: &str, ua: &str) -> String {
        let mut h = Sha256::new();
        h.update(self.key);
        h.update(ip.as_bytes());
        h.update([0u8]);
        h.update(ua.as_bytes());
        hex::encode(&h.finalize()[..6])
    }

    fn count_second(&mut self, site: &str, now_sec: i64) {
        if self.seconds.back().is_none_or(|(s, _)| *s != now_sec) {
            self.seconds.push_back((now_sec, HashMap::new()));
            while self.seconds.len() > RPS_SECONDS {
                self.seconds.pop_front();
            }
        }
        if let Some((_, m)) = self.seconds.back_mut() {
            *m.entry(site.to_owned()).or_insert(0) += 1;
        }
    }

    fn stats(&self, now_sec: i64) -> LiveStats {
        let mut sites: HashMap<String, f64> = HashMap::new();
        let mut total = 0u64;
        for (sec, m) in &self.seconds {
            if now_sec - sec >= RPS_SECONDS as i64 {
                continue;
            }
            for (site, n) in m {
                *sites.entry(site.clone()).or_insert(0.0) += f64::from(*n);
                total += u64::from(*n);
            }
        }
        let span = RPS_SECONDS as f64;
        for v in sites.values_mut() {
            *v = (*v / span * 10.0).round() / 10.0;
        }
        LiveStats {
            rps: (total as f64 / span * 10.0).round() / 10.0,
            sites,
            dropped: self.dropped,
            sites_watched: self.sites.len(),
        }
    }

    /// Turn a parsed line into an event; None for a static file answered
    /// OK (counted in requests/s only) — downloads and media stay.
    fn event(&mut self, site: &Site, e: &LogLine) -> Option<LiveEvent> {
        const DOWNLOADS: &[&str] = &["pdf", "zip", "gz", "mp4", "webm", "mp3", "wav"];
        let user_agent = Some(e.user_agent.trim()).filter(|u| !u.is_empty() && *u != "-");
        let bot = ac::is_bot(&e.user_agent);
        let raw_path = ac::path_only(&e.url);
        let download = extension(raw_path).is_some_and(|x| DOWNLOADS.contains(&x.as_str()));
        if e.status < 400 && ac::is_static_asset(raw_path) && !download {
            return None;
        }
        let path = readable_path(raw_path);
        let query = e.url.split_once('?').map_or("", |(_, q)| q.split('#').next().unwrap_or(""));
        let name = if bot { bot_name(user_agent) } else { None };
        let ua = if bot { None } else { user_agent.map(ac::parse_ua) };
        Some(LiveEvent {
            // Set by `push_events` (ids follow the ring's order).
            id: 0,
            ts: e.datetime.and_utc().timestamp_millis(),
            site: site.domain.clone(),
            domain_id: site.domain_id,
            ip: e.ip.clone(),
            ip_masked: mask_ip(&e.ip),
            visitor: self.visitor_key(&e.ip, user_agent.unwrap_or("")),
            country: self.country(&e.ip),
            city: None,
            method: e.method.clone(),
            status: e.status,
            rt_ms: e.rt_ms.map(|v| (v * 10.0).round() / 10.0),
            bytes: e.bytes,
            bot,
            bot_name: name,
            browser: ua.as_ref().map(|u| u.browser),
            os: ua.as_ref().map(|u| u.os),
            // Lower case, like Pro's events ("mobile", "tablet", "desktop").
            device: ua.as_ref().map(|u| match u.device {
                "Mobile" => "mobile",
                "Tablet" => "tablet",
                _ => "desktop",
            }),
            page: !bot && ac::is_pageview(&e.method, &e.url, e.status),
            action: describe(&e.method, &path, query, e.status, if bot { Who::Bot(name) } else { Who::Person }),
            path,
        })
    }

    /// Read what was appended to every log since the last poll.
    fn poll(&mut self, now_sec: i64) -> Vec<LiveEvent> {
        let mut out = Vec::new();
        let backfill = !self.started;
        let cutoff_ms = (now_sec - i64::try_from(WINDOW.as_secs()).unwrap_or(900)) * 1000;
        let sites = std::mem::take(&mut self.sites);
        for site in &sites {
            let Ok(meta) = std::fs::metadata(&site.path) else {
                self.files.remove(&site.path);
                continue;
            };
            let size = meta.len();
            let state = self.files.entry(site.path.clone()).or_default();
            let new_file = state.inode != meta.ino();
            if new_file {
                let first_sight = state.inode == 0;
                state.inode = meta.ino();
                // A new log at start: its tail for the replay. A log seen
                // first later: from its end. A rotated log: from its start.
                state.offset = if first_sight {
                    if backfill { size.saturating_sub(BACKFILL_BYTES) } else { size }
                } else {
                    0
                };
                state.aligned = state.offset == 0 || (first_sight && !backfill);
            } else if size < state.offset {
                state.offset = 0; // truncated in place
                state.aligned = true;
            }
            if size <= state.offset {
                continue;
            }
            if size - state.offset > MAX_READ {
                self.dropped += size - state.offset - MAX_READ;
                state.offset = size - MAX_READ;
                state.aligned = false;
            }
            let start = state.offset;
            let Ok(buf) = read_range(&site.path, start, size - start) else {
                continue;
            };
            // Only whole lines; a half-written last line waits for the
            // next poll.
            let Some(end) = buf.iter().rposition(|&b| b == b'\n') else {
                if buf.len() as u64 >= MAX_READ {
                    state.offset = size;
                    state.aligned = false;
                }
                continue;
            };
            let mut chunk = &buf[..=end];
            if !state.aligned {
                let nl = chunk.iter().position(|&b| b == b'\n').unwrap_or(end);
                chunk = &chunk[nl + 1..];
            }
            state.offset = start + end as u64 + 1;
            state.aligned = true;
            for line in String::from_utf8_lossy(chunk).lines() {
                let Some(entry) = ac::parse_line(line) else { continue };
                let ts = entry.datetime.and_utc().timestamp_millis();
                if backfill && ts < cutoff_ms {
                    continue;
                }
                if !backfill {
                    self.count_second(&site.domain, now_sec);
                }
                if let Some(ev) = self.event(site, &entry) {
                    out.push(ev);
                }
            }
        }
        self.sites = sites;
        self.started = true;
        out
    }
}

fn read_range(path: &str, start: u64, len: u64) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open(path)?;
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    f.take(len).read_to_end(&mut buf)?;
    Ok(buf)
}

fn safe_name(s: &str) -> bool {
    !s.is_empty() && !s.contains('/') && !s.contains('\0') && !s.contains("..")
}

/// The sites whose logs are tailed: active domains, nginx per-site logs
/// (the paths `tasks::log_aggregator` reads).
async fn load_sites(db: &PgPool) -> Result<Vec<Site>, sqlx::Error> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT d.id, d.domain FROM domains d WHERE d.status IS NULL OR d.status = 'active' LIMIT 5000",
    )
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|(_, domain)| safe_name(domain))
        .map(|(domain_id, domain)| Site {
            path: crate::services::webserver::site_access_log(&domain),
            domain_id,
            domain,
        })
        .collect())
}

/// Add a poll's events to the ring: oldest first, numbered in ring order
/// (ids keep growing across tailer runs, so a viewer never mixes them up).
fn push_events(mut events: Vec<LiveEvent>) -> Vec<Arc<LiveEvent>> {
    events.sort_by_key(|e| e.ts);
    let cutoff = Utc::now().timestamp_millis() - i64::try_from(WINDOW.as_millis()).unwrap_or(i64::MAX);
    let mut s = lock();
    let events: Vec<Arc<LiveEvent>> = events
        .into_iter()
        .map(|mut e| {
            s.next_id += 1;
            e.id = s.next_id;
            Arc::new(e)
        })
        .collect();
    s.ring.extend(events.iter().cloned());
    while s.ring.len() > MAX_EVENTS || s.ring.front().is_some_and(|e| e.ts < cutoff) {
        s.ring.pop_front();
    }
    events
}

/// Whether the tailer should stop (nobody watched for [`IDLE_STOP`]); a
/// stopping tailer clears the ring so nothing is held while nobody looks.
fn should_stop() -> bool {
    let mut s = lock();
    let idle = s.viewers == 0 && s.last_viewer_left.is_none_or(|t| t.elapsed() >= IDLE_STOP);
    if idle {
        s.running = false;
        s.ring.clear();
        s.ring.shrink_to_fit();
    }
    idle
}

async fn run_tailer(db: PgPool) {
    tracing::info!("analytics live: tailing access logs (a viewer joined)");
    let mut tailer = Tailer::new();
    let mut sites_loaded: Option<Instant> = None;
    let mut ticker = tokio::time::interval(POLL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut tick = 0u64;
    loop {
        ticker.tick().await;
        if should_stop() {
            break;
        }
        if sites_loaded.is_none_or(|t| t.elapsed() >= SITES_REFRESH) {
            match load_sites(&db).await {
                Ok(sites) => tailer.sites = sites,
                Err(e) => tracing::warn!(error = %e, "analytics live: could not list sites"),
            }
            sites_loaded = Some(Instant::now());
        }
        let now_sec = Utc::now().timestamp();
        let result = tokio::task::spawn_blocking(move || {
            let events = tailer.poll(now_sec);
            (tailer, events)
        })
        .await;
        let events;
        (tailer, events) = match result {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "analytics live: tailer task failed");
                break;
            }
        };
        if !events.is_empty() {
            let events = push_events(events);
            let _ = HUB.tx.send(Arc::new(LiveMessage::Events(events)));
        }
        tick += 1;
        if tick % 2 == 0 {
            let _ = HUB.tx.send(Arc::new(LiveMessage::Stats(tailer.stats(now_sec))));
        }
    }
    // `should_stop` cleared `running` under the lock, so a viewer joining
    // from now on starts a new tailer. After a failure, do the same here.
    {
        let mut s = lock();
        s.running = false;
        s.ring.clear();
    }
    tracing::info!("analytics live: stopped");
}

/// Address revealed in the audit log: the masked form only (the audit log
/// is not a place to collect visitors' addresses).
#[must_use]
pub fn reveal_audit_details(e: &LiveEvent) -> serde_json::Value {
    serde_json::json!({
        "site": e.site,
        "path": e.path,
        "ip_masked": e.ip_masked,
        "request_time": chrono::DateTime::from_timestamp_millis(e.ts).map(|t| t.to_rfc3339()),
    })
}

/// Reveal check: Err(NotFound) once the request left the window.
pub fn reveal_or_gone(id: u64) -> Result<Arc<LiveEvent>, AppError> {
    reveal(id).ok_or_else(|| {
        AppError::BadRequest("That request is older than 15 minutes: its address is no longer held.".to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_masked() {
        assert_eq!(mask_ip("203.0.12.4"), "203.0.x.x");
        assert_eq!(mask_ip(" 8.8.8.8 "), "8.8.x.x");
        assert_eq!(mask_ip("2001:db8:2:111c::1"), "2001:db8:x:x:x:x:x:x");
        assert_eq!(mask_ip("::ffff:10.1.2.3"), "10.1.x.x");
        assert_eq!(mask_ip("not-an-ip"), "hidden");
        assert!(!mask_ip("203.0.113.77").contains("113"));
    }

    #[test]
    fn bots_are_named() {
        let g = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        assert_eq!(bot_name(Some(g)), Some("Googlebot"));
        assert_eq!(bot_name(Some("curl/8.5.0")), Some("curl"));
        assert_eq!(bot_name(Some("WPScan v3.8.25 (https://wpscan.com/wordpress-security-scanner)")), Some("WPScan"));
        assert_eq!(bot_name(Some("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)")), Some("GPTBot"));
        assert_eq!(bot_name(Some("SomethingElse/1.0")), None);
        assert_eq!(bot_name(None), None);
    }

    #[test]
    fn actions_read_like_sentences() {
        let d = |m: &str, p: &str, q: &str, s: u16| describe(m, p, q, s, Who::Person);
        assert_eq!(d("GET", "/ຂ່າວສານ/", "", 200), "reading /ຂ່າວສານ/");
        assert_eq!(d("GET", "/", "", 200), "reading the home page");
        assert_eq!(d("POST", "/wp-login.php", "", 302), "logging in to WordPress");
        assert_eq!(d("GET", "/wp-login.php", "", 200), "opening the WordPress login page");
        assert_eq!(d("POST", "/wp-login.php", "action=lostpassword", 302), "resetting a WordPress password");
        assert_eq!(d("GET", "/wp-admin/edit.php", "", 200), "working in the WordPress dashboard");
        assert_eq!(d("POST", "/wp-admin/admin-ajax.php", "", 200), "WordPress background request");
        assert_eq!(d("GET", "/", "s=ນ້ຳ", 200), "searching");
        assert_eq!(d("GET", "/search", "", 200), "searching");
        assert_eq!(d("GET", "/", "s=", 200), "reading the home page");
        assert_eq!(d("GET", "/files/report-2026.pdf", "", 200), "downloading a PDF");
        assert_eq!(d("GET", "/f/backup.ZIP", "", 200), "downloading a file (ZIP)");
        assert_eq!(d("POST", "/contact", "", 200), "submitting a form");
        assert_eq!(d("POST", "/api/v1/orders", "", 201), "sending data to the API (/api/v1/orders)");
        assert_eq!(d("GET", "/api/v1/items", "", 200), "calling the API (/api/v1/items)");
        assert_eq!(d("POST", "/login", "", 302), "logging in");
        assert_eq!(d("GET", "/login", "", 200), "opening a login page");
        assert_eq!(d("GET", "/checkout/", "", 200), "shopping: checking out");
        assert_eq!(d("GET", "/shop/", "add-to-cart=12", 302), "shopping: looking at the cart");
        assert_eq!(d("GET", "/nope", "", 404), "page not found: /nope");
        assert_eq!(d("POST", "/contact", "", 500), "server error on /contact");
        assert_eq!(d("GET", "/admin", "", 403), "blocked from /admin");
        assert_eq!(d("HEAD", "/", "", 200), "checking /");
        assert_eq!(d("GET", "/feed/", "", 200), "reading the news feed");
        assert_eq!(d("GET", "/sitemap_index.xml", "", 200), "reading the sitemap");
        assert_eq!(d("DELETE", "/api/x/1", "", 204), "deleting data (/api/x/1)");
    }

    #[test]
    fn bot_actions_name_the_bot() {
        let b = |name: &str| describe("GET", "/x", "", 200, Who::Bot(Some(name)));
        assert_eq!(describe("GET", "/x", "", 200, Who::Bot(None)), "crawling /x");
        assert_eq!(describe("POST", "/wp-login.php", "", 200, Who::Bot(Some("curl"))), "trying to log in to WordPress (curl)");
        assert_eq!(b("Googlebot"), "bot crawling (Googlebot)");
        assert_eq!(b("WPScan"), "scanning for weaknesses (WPScan)");
        assert_eq!(b("UptimeRobot"), "checking that the site is up (UptimeRobot)");
        assert_eq!(b("curl"), "fetching /x with a script (curl)");
        assert_eq!(b("Facebook link preview"), "making a link preview (Facebook link preview)");
    }

    fn sample(ts: i64, ip: &str) -> LiveEvent {
        LiveEvent {
            id: 0,
            ts,
            site: "example.la".into(),
            domain_id: Uuid::nil(),
            ip: ip.into(),
            ip_masked: mask_ip(ip),
            visitor: "v".into(),
            country: None,
            city: None,
            method: "GET".into(),
            path: "/".into(),
            status: 200,
            rt_ms: None,
            bytes: 0,
            bot: false,
            bot_name: None,
            browser: None,
            os: None,
            device: None,
            page: true,
            action: "reading the home page".into(),
        }
    }

    #[test]
    fn ring_ids_follow_order_and_reveal_finds_them() {
        let now = Utc::now().timestamp_millis();
        // Two logs polled in one batch: out of time order.
        let pushed = push_events(vec![sample(now - 1000, "203.0.113.2"), sample(now - 5000, "203.0.113.1")]);
        assert!(pushed[0].ts < pushed[1].ts);
        assert!(pushed[0].id < pushed[1].id);
        let later = push_events(vec![sample(now, "203.0.113.3")]);
        assert!(later[0].id > pushed[1].id);
        for e in pushed.iter().chain(&later) {
            assert_eq!(reveal(e.id).map(|r| r.ip.clone()), Some(e.ip.clone()));
        }
        assert!(reveal(u64::MAX).is_none());
        // The stream form never carries the address.
        let json = serde_json::to_string(&*later[0]).unwrap();
        assert!(!json.contains("203.0.113.3"));
        assert!(json.contains("203.0.x.x"));
    }

    fn line(ip: &str, req: &str, status: u16, ua: &str) -> String {
        let now = Utc::now().format("%d/%b/%Y:%H:%M:%S +0000");
        format!(r#"{ip} - - [{now}] "{req}" {status} 100 "-" "{ua}" rt=0.012345"#)
    }

    const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36";

    #[test]
    fn tailer_follows_growth_and_rotation() {
        let dir = std::env::temp_dir().join(format!("amira-live-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("example.la.access.log");
        let p = path.to_string_lossy().into_owned();
        // Already in the log when the tailer starts: replayed (backfill).
        std::fs::write(&path, format!("{}\n", line("203.0.1.2", "GET /old HTTP/1.1", 200, UA))).unwrap();
        let mut t = Tailer::new();
        t.sites = vec![Site { domain_id: Uuid::nil(), domain: "example.la".into(), path: p.clone() }];
        let now = Utc::now().timestamp();
        let ev = t.poll(now);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].path, "/old");
        assert_eq!(ev[0].ip_masked, "203.0.x.x");
        assert_eq!(ev[0].rt_ms, Some(12.3));

        // Growth: a page, a CSS file (not an event), half a line.
        let mut more = format!(
            "{}\n{}\n",
            line("203.0.1.2", "GET /%e0%ba%82%e0%bb%88%e0%ba%b2%e0%ba%a7/ HTTP/1.1", 200, UA),
            line("203.0.1.2", "GET /s.css HTTP/1.1", 200, UA)
        );
        more.push_str("203.0.1.2 - - [half");
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        std::io::Write::write_all(&mut f, more.as_bytes()).unwrap();
        let ev = t.poll(now);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].path, "/ຂ່າວ/");
        assert_eq!(ev[0].action, "reading /ຂ່າວ/");
        assert!(ev[0].page);
        assert_eq!(ev[0].browser, Some("Chrome"));
        assert_eq!(t.stats(now).rps, 0.2);

        // Rotation: a new file at the same path is read from its start.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, format!("{}\n", line("8.8.8.8", "GET / HTTP/1.1", 200, "Googlebot/2.1"))).unwrap();
        let ev = t.poll(now);
        assert_eq!(ev.len(), 1);
        assert!(ev[0].bot);
        assert_eq!(ev[0].action, "bot crawling (Googlebot)");
        assert!(ev[0].visitor.len() == 12);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
