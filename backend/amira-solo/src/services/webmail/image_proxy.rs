//! Image proxy: remote images in mail are loaded by the server, so the
//! sender never sees the reader's address or browser.
//!
//! The sanitizer rewrites every remote image to
//! `/api/v1/webmail/image-proxy?u=<base64url(url)>&e=<expiry>&m=<mailbox id>&s=<sig>`
//! where `s` = HMAC-SHA256(proxy key, u ‖ e ‖ m). The message iframe is
//! sandboxed (opaque origin, so the SameSite=Strict cookie is not sent):
//! the endpoint is authenticated by the signature alone. Links are bound to
//! the mailbox (not the session) and expire after [`LINK_TTL_SECS`].
//!
//! Fetching is SSRF-hardened: http/https on ports 80/443 only; every
//! address (DNS answers, IP-literal hosts, each redirect) must be public
//! and not one of this server's own; reqwest connects to the address the
//! guard checked (custom resolver, so DNS rebinding cannot swap it); at most
//! [`MAX_REDIRECTS`] redirects, [`FETCH_TIMEOUT`] in all, [`MAX_IMAGE_BYTES`];
//! no cookies, credentials or Referer; the body must be a raster image by
//! its declared type *and* its magic bytes (SVG is refused).
//!
//! Results are cached on disk by sha256(url) for [`CACHE_TTL`] (failures
//! for [`FAIL_TTL`]), so a tracking pixel sees one fetch per URL per day,
//! not one per reader or open. The cache is capped at [`CACHE_MAX_BYTES`],
//! oldest entries removed first.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use base64::Engine;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use url::Url;

use super::{SlidingWindow, LOG_TARGET};

/// API path of the proxy.
pub const PROXY_PATH: &str = "/api/v1/webmail/image-proxy";
/// Lifetime of a signed link.
pub const LINK_TTL_SECS: i64 = 24 * 3600;
/// Longest remote URL proxied.
pub const MAX_URL_LEN: usize = 2048;
/// Largest image fetched.
pub const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;
/// Redirects followed (each re-checked).
pub const MAX_REDIRECTS: usize = 3;
/// Whole fetch, redirects and body included.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a fetched image is served from the cache.
pub const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
/// How long a failed fetch is remembered.
pub const FAIL_TTL: Duration = Duration::from_secs(3600);
/// Disk cache size cap.
pub const CACHE_MAX_BYTES: u64 = 500 * 1024 * 1024;
/// Upstream fetches per mailbox per minute.
pub const FETCHES_PER_MIN: usize = 300;
/// User-Agent of upstream requests.
pub const USER_AGENT: &str = "Mozilla/5.0 (compatible; AmiraImageProxy)";

type HmacSha256 = Hmac<Sha256>;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn mac(key: &[u8; 32], parts: &[&[u8]]) -> HmacSha256 {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        m.update(&(p.len() as u64).to_be_bytes());
        m.update(p);
    }
    m
}

/// Proxy key from the webmail master password (stable across restarts, so
/// links in pages already shown keep working).
#[must_use]
pub fn derive_key(secret: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"amira-webmail-image-proxy\0");
    h.update(secret.as_bytes());
    h.finalize().into()
}

/// Opaque per-mailbox id carried in links (rate limiting, binding).
#[must_use]
pub fn mailbox_id(key: &[u8; 32], mailbox: &str) -> String {
    let tag = mac(key, &[b"mailbox", mailbox.as_bytes()]).finalize().into_bytes();
    hex::encode(&tag[..12])
}

fn signature(key: &[u8; 32], u: &str, e: i64, m: &str) -> Vec<u8> {
    mac(key, &[b"link", u.as_bytes(), e.to_string().as_bytes(), m.as_bytes()]).finalize().into_bytes().to_vec()
}

/// Signs proxy links for one mailbox.
#[derive(Clone)]
pub struct Links {
    key: [u8; 32],
    mailbox_id: String,
    expires: i64,
}

impl std::fmt::Debug for Links {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Links").field("mailbox_id", &self.mailbox_id).field("expires", &self.expires).finish_non_exhaustive()
    }
}

impl Links {
    /// Links for `mailbox` valid until `now + LINK_TTL_SECS`.
    #[must_use]
    pub fn new(key: &[u8; 32], mailbox: &str, now: i64) -> Self {
        Self { key: *key, mailbox_id: mailbox_id(key, mailbox), expires: now + LINK_TTL_SECS }
    }

    /// Proxy URL for a remote `http(s)` image; `None` when it cannot be
    /// proxied (not http/https, too long, unparseable).
    #[must_use]
    pub fn url(&self, remote: &str) -> Option<String> {
        let parsed = Url::parse(remote.trim()).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.as_str().len() > MAX_URL_LEN || parsed.host().is_none() {
            return None;
        }
        let u = b64(parsed.as_str().as_bytes());
        let s = b64(&signature(&self.key, &u, self.expires, &self.mailbox_id));
        Some(format!("{PROXY_PATH}?u={u}&e={}&m={}&s={s}", self.expires, self.mailbox_id))
    }
}

/// Check a proxy link; returns the remote URL. `now` is unix seconds.
#[must_use]
pub fn verify(key: &[u8; 32], u: &str, e: &str, m: &str, s: &str, now: i64) -> Option<Url> {
    let e: i64 = e.parse().ok()?;
    if e < now || e > now + LINK_TTL_SECS + 300 || m.len() != 24 || u.len() > MAX_URL_LEN * 2 {
        return None;
    }
    let given = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).ok()?;
    let mut check = HmacSha256::new_from_slice(key).ok()?;
    for p in [&b"link"[..], u.as_bytes(), e.to_string().as_bytes(), m.as_bytes()] {
        check.update(&(p.len() as u64).to_be_bytes());
        check.update(p);
    }
    check.verify_slice(&given).ok()?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(u).ok()?;
    let url = Url::parse(std::str::from_utf8(&raw).ok()?).ok()?;
    matches!(url.scheme(), "http" | "https").then_some(url)
}

// ── SSRF guard ─────────────────────────────────────────────────────────

/// Whether an IPv4 address is public (globally routable unicast).
#[must_use]
pub fn public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || o[0] == 0                                   // 0.0.0.0/8
        || ip.is_loopback()                            // 127/8
        || ip.is_private()                             // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()                          // 169.254/16
        || (o[0] == 100 && (o[1] & 0xc0) == 64)        // 100.64/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)     // 192.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)     // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)  // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)   // TEST-NET-3
        || (o[0] == 198 && (o[1] & 0xfe) == 18)        // 198.18/15 benchmarking
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)   // 6to4 relay anycast
        || ip.is_multicast()                           // 224/4
        || o[0] >= 240) // 240/4 reserved + broadcast
}

/// Whether an IPv6 address is public. Addresses embedding IPv4 (mapped,
/// compatible, NAT64, 6to4) are judged by the embedded address or refused.
#[must_use]
pub fn public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_v4(v4);
    }
    if ip.is_unspecified() || ip.is_loopback() {
        return false;
    }
    // ::/96 (IPv4-compatible, deprecated), 64:ff9b::/96 (NAT64), 64:ff9b:1::/48.
    if s[..6] == [0, 0, 0, 0, 0, 0] || (s[0] == 0x64 && s[1] == 0xff9b) {
        return false;
    }
    if s[0] == 0x2002 {
        // 6to4: the IPv4 address is in bits 16..48.
        let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
        return public_v4(v4);
    }
    !((s[0] & 0xfe00) == 0xfc00                       // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80                  // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0                  // fec0::/10 site-local
        || (s[0] & 0xff00) == 0xff00                  // ff00::/8 multicast
        || (s[0] == 0x2001 && s[1] == 0x0db8)         // documentation
        || (s[0] == 0x2001 && s[1] == 0)              // Teredo
        || (s[0] == 0x0100 && s[1..4] == [0, 0, 0])) // 100::/64 discard
}

/// What the guard lets through.
#[derive(Debug, Default, Clone)]
pub struct Policy {
    /// Addresses of this server (refused).
    pub own: HashSet<IpAddr>,
    /// Tests only: allow loopback targets and any port.
    pub allow_loopback_for_tests: bool,
}

impl Policy {
    /// Production policy: this server's interface addresses are refused.
    #[must_use]
    pub fn production() -> Self {
        Self { own: interface_ips(), allow_loopback_for_tests: false }
    }

    /// Whether the proxy may connect to `ip`.
    #[must_use]
    pub fn ip_allowed(&self, ip: IpAddr) -> bool {
        if self.allow_loopback_for_tests && ip.is_loopback() {
            return true;
        }
        let public = match ip {
            IpAddr::V4(v4) => public_v4(v4),
            IpAddr::V6(v6) => public_v6(v6),
        };
        public && !self.own.contains(&ip)
    }

    /// Scheme, port and (for IP-literal hosts) address of a URL. Host names
    /// are checked when the resolver answers.
    pub fn check_url(&self, url: &Url) -> Result<(), String> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!("scheme {} refused", url.scheme()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("credentials in URL refused".to_owned());
        }
        let port = url.port_or_known_default().unwrap_or(0);
        if !self.allow_loopback_for_tests && port != 80 && port != 443 {
            return Err(format!("port {port} refused"));
        }
        // The URL parser normalises 2130706433, 0177.0.0.1, 0x7f.1 to IPv4.
        let ip = match url.host() {
            Some(url::Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
            Some(url::Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
            Some(url::Host::Domain(d)) => {
                if d.is_empty() {
                    return Err("empty host".to_owned());
                }
                None
            }
            None => return Err("no host".to_owned()),
        };
        if let Some(ip) = ip {
            if !self.ip_allowed(ip) {
                return Err(format!("address {ip} refused"));
            }
        }
        Ok(())
    }
}

/// Addresses on this machine's interfaces.
fn interface_ips() -> HashSet<IpAddr> {
    let mut out = HashSet::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `ifap` with a linked list that stays valid
    // until freeifaddrs. Each sockaddr is read as sockaddr_in / sockaddr_in6
    // only after checking its family, and the list is freed exactly once.
    unsafe {
        if libc::getifaddrs(&raw mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let addr = (*cur).ifa_addr;
            if !addr.is_null() {
                match i32::from((*addr).sa_family) {
                    libc::AF_INET => {
                        let sin = &*addr.cast::<libc::sockaddr_in>();
                        out.insert(IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))));
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*addr.cast::<libc::sockaddr_in6>();
                        out.insert(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

/// DNS resolver that only returns addresses the policy allows; reqwest
/// connects to exactly these.
struct GuardResolver(Arc<Policy>);

impl reqwest::dns::Resolve for GuardResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let policy = Arc::clone(&self.0);
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.filter(|a| policy.ip_allowed(a.ip())).collect();
            if addrs.is_empty() {
                return Err(format!("{host}: no permitted address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// HTTP client bound to `policy`.
pub fn build_client(policy: Arc<Policy>) -> reqwest::Result<reqwest::Client> {
    let redirect_policy = Arc::clone(&policy);
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(reqwest::header::ACCEPT, reqwest::header::HeaderValue::from_static("image/avif,image/webp,image/png,image/jpeg,image/gif,image/*;q=0.8"));
    reqwest::Client::builder()
        .dns_resolver(Arc::new(GuardResolver(policy)))
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() > MAX_REDIRECTS {
                return attempt.error("too many redirects");
            }
            match redirect_policy.check_url(attempt.url()) {
                Ok(()) => attempt.follow(),
                Err(e) => attempt.error(e),
            }
        }))
        .no_proxy()
        .referer(false)
        .user_agent(USER_AGENT)
        .default_headers(headers)
        .connect_timeout(Duration::from_secs(5))
        .timeout(FETCH_TIMEOUT)
        .build()
}

// ── Fetch ──────────────────────────────────────────────────────────────

/// A fetched image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

/// Why a fetch gave nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error("refused: {0}")]
    Refused(String),
    #[error("upstream: {0}")]
    Upstream(String),
    #[error("larger than {MAX_IMAGE_BYTES} bytes")]
    TooLarge,
    #[error("not a supported image")]
    NotImage,
}

/// Declared content types accepted from upstream.
fn declared_ok(ct: &str) -> bool {
    matches!(
        ct,
        "image/png" | "image/jpeg" | "image/jpg" | "image/pjpeg" | "image/gif" | "image/webp" | "image/avif" | "image/bmp"
            | "image/x-ms-bmp" | "image/x-icon" | "image/vnd.microsoft.icon"
    )
}

/// Content type by magic bytes; `None` for anything else (SVG included).
#[must_use]
pub fn sniff(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if b.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some("image/webp")
    } else if b.len() >= 12 && &b[4..8] == b"ftyp" && matches!(&b[8..12], b"avif" | b"avis") {
        Some("image/avif")
    } else if b.len() >= 14 && b.starts_with(b"BM") {
        Some("image/bmp")
    } else if b.starts_with(&[0, 0, 1, 0]) && b.len() >= 6 {
        Some("image/x-icon")
    } else {
        None
    }
}

/// Fetch `url` under `policy` with `client` (built for the same policy).
pub async fn fetch(client: &reqwest::Client, policy: &Policy, url: &Url) -> Result<Image, FetchError> {
    policy.check_url(url).map_err(FetchError::Refused)?;
    let work = async {
        let mut resp = client.get(url.clone()).send().await.map_err(|e| FetchError::Upstream(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(FetchError::Upstream(format!("status {}", resp.status())));
        }
        let declared = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !declared_ok(&declared) {
            return Err(FetchError::NotImage);
        }
        if resp.content_length().is_some_and(|n| n > MAX_IMAGE_BYTES as u64) {
            return Err(FetchError::TooLarge);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| FetchError::Upstream(e.to_string()))? {
            if bytes.len() + chunk.len() > MAX_IMAGE_BYTES {
                return Err(FetchError::TooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        let content_type = sniff(&bytes).ok_or(FetchError::NotImage)?;
        Ok(Image { content_type, bytes })
    };
    tokio::time::timeout(FETCH_TIMEOUT, work).await.map_err(|_| FetchError::Upstream("timeout".to_owned()))?
}

// ── Cache + runtime ────────────────────────────────────────────────────

/// What the endpoint answers.
#[derive(Debug)]
pub enum Outcome {
    Image(Image),
    NotFound,
    RateLimited(u64),
}

/// Shared proxy runtime (one per process).
pub struct Proxy {
    pub key: [u8; 32],
    cache_dir: PathBuf,
    fetches: SlidingWindow,
    locks: DashMap<String, Arc<tokio::sync::Mutex<()>>>,
    policy: OnceLock<Arc<Policy>>,
    client: OnceLock<reqwest::Client>,
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy").field("cache_dir", &self.cache_dir).finish_non_exhaustive()
    }
}

fn cache_key(url: &Url) -> String {
    hex::encode(Sha256::digest(url.as_str().as_bytes()))
}

fn age(meta: &std::fs::Metadata) -> Duration {
    meta.modified().ok().and_then(|m| SystemTime::now().duration_since(m).ok()).unwrap_or(Duration::MAX)
}

impl Proxy {
    #[must_use]
    pub fn new(secret: &str, cache_dir: &str) -> Self {
        Self {
            key: derive_key(secret),
            cache_dir: PathBuf::from(cache_dir),
            fetches: SlidingWindow::new(Duration::from_secs(60)),
            locks: DashMap::new(),
            policy: OnceLock::new(),
            client: OnceLock::new(),
        }
    }

    /// Links for `mailbox`, valid for a day from now.
    #[must_use]
    pub fn links(&self, mailbox: &str) -> Links {
        Links::new(&self.key, mailbox, chrono::Utc::now().timestamp())
    }

    /// Use `policy` instead of the production one (tests).
    pub fn set_policy(&self, policy: Policy) {
        let _ = self.policy.set(Arc::new(policy));
    }

    fn policy(&self) -> &Arc<Policy> {
        self.policy.get_or_init(|| Arc::new(Policy::production()))
    }

    fn client(&self) -> Option<&reqwest::Client> {
        if let Some(c) = self.client.get() {
            return Some(c);
        }
        match build_client(Arc::clone(self.policy())) {
            Ok(c) => Some(self.client.get_or_init(|| c)),
            Err(e) => {
                tracing::error!(target: LOG_TARGET, error = %e, "image proxy client could not be built");
                None
            }
        }
    }

    async fn cached(&self, key: &str) -> Option<Outcome> {
        let img = self.cache_dir.join(format!("{key}.img"));
        if let Ok(meta) = tokio::fs::metadata(&img).await {
            if age(&meta) < CACHE_TTL {
                if let Ok(raw) = tokio::fs::read(&img).await {
                    if let Some(content_type) = sniff(&raw) {
                        return Some(Outcome::Image(Image { content_type, bytes: raw }));
                    }
                }
            }
        }
        let fail = self.cache_dir.join(format!("{key}.fail"));
        if let Ok(meta) = tokio::fs::metadata(&fail).await {
            if age(&meta) < FAIL_TTL {
                return Some(Outcome::NotFound);
            }
        }
        None
    }

    async fn store(&self, key: &str, result: &Result<Image, FetchError>) {
        use std::os::unix::fs::PermissionsExt;
        if tokio::fs::create_dir_all(&self.cache_dir).await.is_err() {
            return;
        }
        // Private to the panel: hosting users could otherwise tell from a
        // known tracking URL's cache file (and its time) that someone on
        // the server opened that newsletter. Set every time so existing
        // 0755 caches are fixed too.
        let _ = tokio::fs::set_permissions(&self.cache_dir, std::fs::Permissions::from_mode(0o700)).await;
        let (name, data): (String, &[u8]) = match result {
            Ok(img) => (format!("{key}.img"), &img.bytes),
            Err(_) => (format!("{key}.fail"), &[]),
        };
        let tmp = self.cache_dir.join(format!("{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
        if tokio::fs::write(&tmp, data).await.is_ok() {
            if tokio::fs::rename(&tmp, self.cache_dir.join(&name)).await.is_err() {
                let _ = tokio::fs::remove_file(&tmp).await;
            }
            // A success replaces an older failure and vice versa.
            let other = if result.is_ok() { format!("{key}.fail") } else { format!("{key}.img") };
            let _ = tokio::fs::remove_file(self.cache_dir.join(other)).await;
        }
    }

    /// Serve `url` for mailbox `mailbox_id`: from the cache, or one fetch
    /// at a time per URL.
    pub async fn get(&self, mailbox_id: &str, url: &Url) -> Outcome {
        let key = cache_key(url);
        if let Some(hit) = self.cached(&key).await {
            return hit;
        }
        let lock = self.locks.entry(key.clone()).or_default().clone();
        let _guard = lock.lock().await;
        let out = async {
            if let Some(hit) = self.cached(&key).await {
                return hit;
            }
            if let Err(retry) = self.fetches.take(mailbox_id, FETCHES_PER_MIN) {
                return Outcome::RateLimited(retry);
            }
            let Some(client) = self.client() else { return Outcome::NotFound };
            let result = fetch(client, self.policy(), url).await;
            if let Err(e) = &result {
                tracing::debug!(target: LOG_TARGET, error = %e, "image proxy fetch failed");
            }
            self.store(&key, &result).await;
            match result {
                Ok(img) => Outcome::Image(img),
                Err(_) => Outcome::NotFound,
            }
        }
        .await;
        drop(_guard);
        self.locks.remove_if(&key, |_, l| Arc::strong_count(l) <= 2);
        out
    }

    /// Drop expired entries and keep the cache under [`CACHE_MAX_BYTES`]
    /// (oldest first). Also forgets old rate-limit entries.
    pub async fn maintain(&self) {
        self.fetches.prune();
        prune_dir(&self.cache_dir, CACHE_MAX_BYTES).await;
    }
}

/// Cache pruning (also used by tests with a small cap).
pub async fn prune_dir(dir: &Path, max_bytes: u64) {
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else { return };
    let mut keep: Vec<(PathBuf, SystemTime, u64)> = Vec::new();
    while let Ok(Some(entry)) = rd.next_entry().await {
        let path = entry.path();
        let Ok(meta) = entry.metadata().await else { continue };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let ttl = if name.ends_with(".img") {
            CACHE_TTL
        } else if name.ends_with(".fail") {
            FAIL_TTL
        } else {
            // Leftover temp files.
            FAIL_TTL
        };
        if age(&meta) >= ttl {
            let _ = tokio::fs::remove_file(&path).await;
            continue;
        }
        keep.push((path, meta.modified().unwrap_or(SystemTime::UNIX_EPOCH), meta.len()));
    }
    let mut total: u64 = keep.iter().map(|(_, _, n)| *n).sum();
    if total <= max_bytes {
        return;
    }
    keep.sort_by_key(|(_, t, _)| *t);
    for (path, _, n) in keep {
        if total <= max_bytes {
            break;
        }
        if tokio::fs::remove_file(&path).await.is_ok() {
            total = total.saturating_sub(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG_1X1: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn private_and_special_addresses_are_refused() {
        let p = Policy::default();
        for bad in [
            "0.0.0.0", "0.1.2.3", "127.0.0.1", "127.8.9.10", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1",
            "169.254.169.254", "100.64.0.1", "100.127.255.255", "224.0.0.1", "239.1.1.1", "255.255.255.255", "240.0.0.1",
            "192.0.2.1", "198.51.100.1", "203.0.113.1", "198.18.0.1", "192.0.0.8", "::", "::1", "::ffff:127.0.0.1",
            "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::127.0.0.1", "64:ff9b::7f00:1", "fc00::1", "fd12:3456::1",
            "fe80::1", "febf::1", "fec0::1", "ff02::1", "2001:db8::1", "2001:0:4136:e378::1", "2002:7f00:1::1",
            "2002:c0a8:101::1", "100::1",
        ] {
            assert!(!p.ip_allowed(ip(bad)), "{bad} must be refused");
        }
        for good in ["8.8.8.8", "1.1.1.1", "100.128.0.1", "172.32.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "2002:808:808::1"] {
            assert!(p.ip_allowed(ip(good)), "{good} must be allowed");
        }
        let own = Policy { own: HashSet::from([ip("8.8.4.4")]), allow_loopback_for_tests: false };
        assert!(!own.ip_allowed(ip("8.8.4.4")), "the server's own address");
    }

    #[test]
    fn urls_are_checked_before_any_connection() {
        let p = Policy::default();
        let check = |u: &str| p.check_url(&Url::parse(u).unwrap());
        assert!(check("https://images.example.com/a.png").is_ok());
        assert!(check("http://images.example.com:80/a.png").is_ok());
        for bad in [
            "http://2130706433/x.png",   // decimal 127.0.0.1
            "http://0177.0.0.1/x.png",   // octal
            "http://0x7f.1/x.png",       // hex
            "http://127.1/x.png",
            "http://[::1]/x.png",
            "http://[::ffff:127.0.0.1]/x.png",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.1/",
            "http://0.0.0.0/",
            "http://images.example.com:8080/a.png",
            "https://images.example.com:22/a.png",
            "ftp://images.example.com/a.png",
            "file:///etc/passwd",
            "http://user:pw@images.example.com/a.png",
        ] {
            assert!(check(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn links_sign_and_verify() {
        let key = derive_key("secret");
        let now = 1_800_000_000;
        let links = Links::new(&key, "a@example.com", now);
        let url = links.url("https://img.example.com/p.gif?x=1&y=<2>").unwrap();
        assert!(url.starts_with("/api/v1/webmail/image-proxy?u="));
        let q: std::collections::HashMap<String, String> = Url::parse(&format!("http://h{url}")).unwrap().query_pairs().into_owned().collect();
        let (u, e, m, s) = (&q["u"], &q["e"], &q["m"], &q["s"]);
        let ok = verify(&key, u, e, m, s, now).unwrap();
        assert_eq!(ok.as_str(), "https://img.example.com/p.gif?x=1&y=%3C2%3E");
        // Expired.
        assert!(verify(&key, u, e, m, s, now + LINK_TTL_SECS + 1).is_none());
        // Tampered expiry, url, mailbox id, signature, key.
        assert!(verify(&key, u, &(now + LINK_TTL_SECS + 100).to_string(), m, s, now).is_none());
        let other_u = b64(b"https://evil.example/x.png");
        assert!(verify(&key, &other_u, e, m, s, now).is_none());
        let other_m = mailbox_id(&key, "b@example.com");
        assert!(verify(&key, u, e, &other_m, s, now).is_none());
        assert!(verify(&key, u, e, m, &b64(&[0u8; 32]), now).is_none());
        assert!(verify(&derive_key("other"), u, e, m, s, now).is_none());
        // Far-future expiry, even if signed, is refused.
        let far = Links { key, mailbox_id: m.clone(), expires: now + 10 * LINK_TTL_SECS };
        let far_url = far.url("https://img.example.com/a.png").unwrap();
        let fq: std::collections::HashMap<String, String> = Url::parse(&format!("http://h{far_url}")).unwrap().query_pairs().into_owned().collect();
        assert!(verify(&key, &fq["u"], &fq["e"], &fq["m"], &fq["s"], now).is_none());
        // Not proxied at all.
        assert!(links.url("javascript:alert(1)").is_none());
        assert!(links.url("data:image/png;base64,AAAA").is_none());
        assert!(links.url(&format!("https://img.example.com/{}", "a".repeat(3000))).is_none());
        assert_ne!(mailbox_id(&key, "a@example.com"), mailbox_id(&key, "b@example.com"));
    }

    #[test]
    fn sniffing() {
        assert_eq!(sniff(PNG_1X1), Some("image/png"));
        assert_eq!(sniff(&[0xff, 0xd8, 0xff, 0xe0, 0, 0x10]), Some("image/jpeg"));
        assert_eq!(sniff(b"GIF89a\x01\x00\x01\x00"), Some("image/gif"));
        assert_eq!(sniff(b"RIFF\x24\x00\x00\x00WEBPVP8 "), Some("image/webp"));
        assert_eq!(sniff(b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00"), Some("image/avif"));
        assert_eq!(sniff(b"BM\x36\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00"), Some("image/bmp"));
        assert_eq!(sniff(&[0, 0, 1, 0, 1, 0]), Some("image/x-icon"));
        assert_eq!(sniff(b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"), None);
        assert_eq!(sniff(b"<html><body>hi</body></html>"), None);
        assert_eq!(sniff(b""), None);
    }

    async fn serve_test(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://127.0.0.1:{}", addr.port())
    }

    fn png_response(ct: &'static str, body: Vec<u8>) -> axum::response::Response {
        axum::response::Response::builder().header("content-type", ct).body(axum::body::Body::from(body)).unwrap()
    }

    #[tokio::test]
    async fn fetch_checks_type_size_and_redirects() {
        use axum::routing::get;
        let app = axum::Router::new()
            .route("/ok.png", get(|| async { png_response("image/png", PNG_1X1.to_vec()) }))
            .route("/wrong-type", get(|| async { png_response("text/html", PNG_1X1.to_vec()) }))
            .route("/html-as-png", get(|| async { png_response("image/png", b"<html>no</html>".to_vec()) }))
            .route("/svg", get(|| async { png_response("image/svg+xml", b"<svg></svg>".to_vec()) }))
            .route("/huge", get(|| async {
                let mut b = PNG_1X1.to_vec();
                b.resize(MAX_IMAGE_BYTES + 10, 0);
                png_response("image/png", b)
            }))
            .route("/to-private", get(|| async { axum::response::Redirect::temporary("http://169.254.169.254/latest/meta-data") }))
            .route("/to-decimal", get(|| async { axum::response::Redirect::temporary("http://167772161/x.png") }))
            .route("/to-ok", get(|| async { axum::response::Redirect::temporary("/ok.png") }))
            .route("/loop", get(|| async { axum::response::Redirect::temporary("/loop") }));
        let base = serve_test(app).await;
        let policy = Arc::new(Policy { own: HashSet::new(), allow_loopback_for_tests: true });
        let client = build_client(Arc::clone(&policy)).unwrap();
        let go = |p: &str| {
            let url = Url::parse(&format!("{base}{p}")).unwrap();
            let (client, policy) = (client.clone(), Arc::clone(&policy));
            async move { fetch(&client, &policy, &url).await }
        };
        let img = go("/ok.png").await.unwrap();
        assert_eq!(img.content_type, "image/png");
        assert_eq!(img.bytes, PNG_1X1);
        assert_eq!(go("/to-ok").await.unwrap().bytes, PNG_1X1, "redirect to a permitted URL is followed");
        assert_eq!(go("/wrong-type").await, Err(FetchError::NotImage));
        assert_eq!(go("/html-as-png").await, Err(FetchError::NotImage));
        assert_eq!(go("/svg").await, Err(FetchError::NotImage));
        assert_eq!(go("/huge").await, Err(FetchError::TooLarge));
        assert!(matches!(go("/to-private").await, Err(FetchError::Upstream(_))), "redirect to a private address refused");
        assert!(matches!(go("/to-decimal").await, Err(FetchError::Upstream(_))), "redirect to 10.0.0.1 written as a decimal");
        assert!(matches!(go("/loop").await, Err(FetchError::Upstream(_))), "redirect loop stops");

        // The production policy refuses the same loopback server outright.
        let prod = Arc::new(Policy::default());
        let prod_client = build_client(Arc::clone(&prod)).unwrap();
        let url = Url::parse(&format!("{base}/ok.png")).unwrap();
        assert!(matches!(fetch(&prod_client, &prod, &url).await, Err(FetchError::Refused(_))));
    }

    #[tokio::test]
    async fn resolver_refuses_names_pointing_inside() {
        // `localhost` resolves to loopback: the guard resolver returns nothing.
        let prod = Arc::new(Policy::default());
        let client = build_client(Arc::clone(&prod)).unwrap();
        let url = Url::parse("http://localhost/x.png").unwrap();
        assert!(matches!(fetch(&client, &prod, &url).await, Err(FetchError::Upstream(_))));
    }

    #[tokio::test]
    async fn proxy_caches_and_prunes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        let app = axum::Router::new().route(
            "/pixel.png",
            axum::routing::get(move || {
                let h = Arc::clone(&h);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    png_response("image/png", PNG_1X1.to_vec())
                }
            }),
        );
        let base = serve_test(app).await;
        let dir = std::env::temp_dir().join(format!("wm-img-cache-{}", uuid::Uuid::new_v4().simple()));
        let proxy = Proxy::new("k", dir.to_str().unwrap());
        proxy.set_policy(Policy { own: HashSet::new(), allow_loopback_for_tests: true });
        let url = Url::parse(&format!("{base}/pixel.png")).unwrap();
        for _ in 0..3 {
            assert!(matches!(proxy.get("m1", &url).await, Outcome::Image(_)));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1, "one upstream fetch, then the cache");
        let missing = Url::parse(&format!("{base}/nope.png")).unwrap();
        assert!(matches!(proxy.get("m1", &missing).await, Outcome::NotFound));
        assert!(matches!(proxy.get("m1", &missing).await, Outcome::NotFound));
        prune_dir(&dir, 0).await;
        let imgs = std::fs::read_dir(&dir).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".img")).count();
        assert_eq!(imgs, 0, "size cap 0 removes every cached image");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
