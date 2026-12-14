//! Real visitor IP addresses behind Cloudflare (proxied DNS and Tunnel).
//!
//! # Who talks to whom
//!
//! ```text
//! visitor ─▶ Cloudflare edge ─▶ nginx (80/443/3080) ─▶ amira-solo (127.0.0.1:3090)
//! visitor ─▶ Cloudflare edge ─▶ cloudflared ─▶ nginx (127.0.0.1:443) ─▶ amira-solo
//! visitor ─────────────────────────────▶ nginx ─▶ amira-solo
//! ```
//!
//! amira-solo listens on loopback (`[server] host = "127.0.0.1"`, written by
//! installer/solo/lib/setup.sh), so its TCP peer is the web server (Nginx or
//! MiraServe). Every Nginx location that proxies to the panel
//! (installer/solo/lib/nginx.sh, installer/solo/lib/db_client.sh,
//! installer/solo/lib/webmail.sh, services::terminal) sets
//! `X-Forwarded-For $proxy_add_x_forwarded_for` — the client's own list with
//! Nginx's view APPENDED as the last hop — and MiraServe's proxy appends its
//! peer the same way. Both pass the client's own `CF-Connecting-IP` through
//! untouched, so that header may not be believed without knowing who sent
//! it. `X-Real-IP` is never read: one rule for both web servers, whatever
//! each does with a client's own.
//!
//! nginx's view of the client is the TCP peer, unless the peer is a trusted
//! proxy (`set_real_ip_from` + `real_ip_header CF-Connecting-IP` in
//! /etc/nginx/conf.d/amira-real-ip.conf, written by
//! installer/cloudflare-helper.sh `real-ip`): then it is the peer's
//! `CF-Connecting-IP`.
//!
//! # The rule ([`decide`])
//!
//! The *effective peer* is, when the TCP peer is loopback (the web server),
//! the last `X-Forwarded-For` hop (one valid address), else the TCP peer; for any other TCP peer
//! it is the TCP peer itself. `CF-Connecting-IP` replaces it only when the
//! effective peer is a Cloudflare address, or loopback while a tunnel is set
//! up (cloudflared connects from 127.0.0.1) — and only when the header is one
//! valid IP address. So the panel is right whether or not nginx has been
//! configured: a configured nginx already resolved the visitor (who is not a
//! Cloudflare address), an unconfigured one reports Cloudflare's address and
//! the panel resolves it the same way.
//!
//! While a tunnel is set up, a loopback peer is treated as cloudflared
//! (it connects from 127.0.0.1); outside tunnel mode loopback is never
//! believed.
//!
//! Cloudflare's ranges come from <https://www.cloudflare.com/ips-v4> and
//! `ips-v6`, refreshed daily by `tasks::cloudflare_task` into
//! `panel_settings` (`cloudflare_ip_ranges`); [`BUILTIN_V4`]/[`BUILTIN_V6`]
//! are used until the first fetch and whenever the stored list is unusable.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

/// `panel_settings` key: `"false"` turns Cloudflare header trust off.
pub const SETTING_ENABLED: &str = "cloudflare_real_ip";
/// `panel_settings` key: JSON [`StoredRanges`].
pub const SETTING_RANGES: &str = "cloudflare_ip_ranges";

/// Cloudflare's IPv4 ranges as published on 2026-10-10.
pub const BUILTIN_V4: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
];

/// Cloudflare's IPv6 ranges as published on 2026-10-10.
pub const BUILTIN_V6: &[&str] = &[
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

const URL_V4: &str = "https://www.cloudflare.com/ips-v4";
const URL_V6: &str = "https://www.cloudflare.com/ips-v6";

// ---------------------------------------------------------------------------
// CIDR
// ---------------------------------------------------------------------------

/// An IP network (`address/prefix`), host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses `a.b.c.d/n` or `x::/n` (a bare address is a /32 or /128).
    /// Refuses host bits set beyond the prefix — a list with those is not
    /// Cloudflare's and should not be trusted silently.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let net: IpAddr = addr.parse().ok()?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.len() <= 3 => {
                p.parse::<u8>().ok()?
            }
            Some(_) => return None,
            None => max,
        };
        if prefix > max {
            return None;
        }
        let c = Self { net, prefix };
        (c.masked(net) == net).then_some(c)
    }

    fn masked(&self, ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                IpAddr::V4(Ipv4Addr::from(bits & mask))
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                IpAddr::V6(Ipv6Addr::from(bits & mask))
            }
        }
    }

    /// Whether `ip` (IPv4-mapped IPv6 counts as IPv4) is inside.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        ip.is_ipv4() == self.net.is_ipv4() && self.masked(ip) == self.net
    }

    #[must_use]
    pub const fn is_ipv4(&self) -> bool {
        self.net.is_ipv4()
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

/// `::ffff:a.b.c.d` → `a.b.c.d`.
#[must_use]
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// One IP address from a header value: trimmed, `[v6]` brackets allowed,
/// nothing else (no port, no list, no obfuscation).
#[must_use]
pub fn parse_ip(value: &str) -> Option<IpAddr> {
    let v = value.trim();
    // Brackets only around an IPv6 address (`[2001:db8::1]`).
    let v = v
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .filter(|r| r.contains(':'))
        .unwrap_or(v);
    if v.is_empty() || v.len() > 45 {
        return None;
    }
    v.parse::<IpAddr>().ok().map(canonical)
}

// ---------------------------------------------------------------------------
// Trust state
// ---------------------------------------------------------------------------

/// Where the trusted ranges came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RangeSource {
    Cloudflare,
    Builtin,
}

/// What the panel believes about proxies, for [`decide`].
#[derive(Debug, Clone)]
pub struct Trust {
    /// Believe `CF-Connecting-IP` from Cloudflare's ranges (proxied DNS).
    /// The tunnel's loopback trust does not depend on it: without that, every
    /// tunnel visitor would look like 127.0.0.1 (one rate-limit bucket, and
    /// the admin allowlist's loopback exemption).
    pub enabled: bool,
    /// Cloudflare's ranges.
    pub ranges: Vec<Cidr>,
    /// A tunnel is set up: cloudflared connects from loopback.
    pub tunnel: bool,
    pub source: RangeSource,
    pub fetched_at: Option<DateTime<Utc>>,
}

impl Default for Trust {
    fn default() -> Self {
        Self {
            enabled: true,
            ranges: builtin_ranges(),
            tunnel: false,
            source: RangeSource::Builtin,
            fetched_at: None,
        }
    }
}

impl Trust {
    /// Whether `ip` is one of Cloudflare's addresses.
    #[must_use]
    pub fn is_cloudflare(&self, ip: IpAddr) -> bool {
        self.ranges.iter().any(|c| c.contains(ip))
    }

    /// `(IPv4 networks, IPv6 networks)`.
    #[must_use]
    pub fn count(&self) -> (usize, usize) {
        let v4 = self.ranges.iter().filter(|c| c.is_ipv4()).count();
        (v4, self.ranges.len() - v4)
    }
}

/// The built-in ranges, parsed.
#[must_use]
pub fn builtin_ranges() -> Vec<Cidr> {
    BUILTIN_V4
        .iter()
        .chain(BUILTIN_V6)
        .filter_map(|s| Cidr::parse(s))
        .collect()
}

static TRUST: LazyLock<RwLock<Arc<Trust>>> =
    LazyLock::new(|| RwLock::new(Arc::new(Trust::default())));

/// The trust state in use (cheap clone of an `Arc`).
#[must_use]
pub fn current() -> Arc<Trust> {
    TRUST
        .read()
        .map_or_else(|p| p.into_inner().clone(), |g| g.clone())
}

fn install(t: Trust) {
    match TRUST.write() {
        Ok(mut g) => *g = Arc::new(t),
        Err(p) => *p.into_inner() = Arc::new(t),
    }
}

// ---------------------------------------------------------------------------
// The decision
// ---------------------------------------------------------------------------

/// The client address, given the effective peer and its `CF-Connecting-IP`.
#[must_use]
pub fn decide(peer: IpAddr, cf_connecting_ip: Option<&str>, trust: &Trust) -> IpAddr {
    let peer = canonical(peer);
    let from_proxy =
        (trust.enabled && trust.is_cloudflare(peer)) || (peer.is_loopback() && trust.tunnel);
    if from_proxy {
        if let Some(ip) = cf_connecting_ip.and_then(parse_ip) {
            return ip;
        }
    }
    peer
}

/// The last `X-Forwarded-For` hop (the one the web server appended), when it
/// is one valid address. Several `X-Forwarded-For` lines count as one list
/// (its last element is the last line's). Only that element is decoded:
/// what a client put before it (any byte a header may carry) never makes it
/// unreadable. An element longer than any address is none.
#[must_use]
pub fn last_forwarded_hop(headers: &HeaderMap) -> Option<IpAddr> {
    let last_header = headers.get_all("x-forwarded-for").iter().last()?;
    let hop = last_header.as_bytes().rsplit(|&b| b == b',').next()?;
    if hop.len() > MAX_HOP_BYTES {
        return None;
    }
    parse_ip(std::str::from_utf8(hop).ok()?)
}

/// Longer than any address with surrounding white space: not one.
const MAX_HOP_BYTES: usize = 64;

/// What the panel's own web server says the peer was: the LAST
/// `X-Forwarded-For` hop — the one it appended after its trusted proxies,
/// on Nginx (`$proxy_add_x_forwarded_for`, every panel location) and on
/// MiraServe alike. `X-Real-IP` is never read: whether a web server
/// replaces a client's own is its business, and one rule must hold for
/// both (as in Amira Pro).
#[must_use]
pub fn proxy_view(headers: &HeaderMap) -> Option<IpAddr> {
    last_forwarded_hop(headers)
}

/// One `CF-Connecting-IP` header; several (or a non-ASCII value) count as none.
fn cf_header(headers: &HeaderMap) -> Option<&str> {
    let mut all = headers.get_all("cf-connecting-ip").iter();
    let first = all.next()?;
    if all.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

/// The client address of a request that reached amira-solo from `tcp_peer`.
/// From loopback: the hop the web server appended; with no `X-Forwarded-For`
/// at all (a command on the server, a check of the installer) the loopback
/// peer itself. A loopback request whose `X-Forwarded-For` holds no valid
/// last hop has NO known address (`None`): it never counts as loopback (the
/// admin allowlist refuses it) and never supplies `CF-Connecting-IP`.
#[must_use]
pub fn client_addr(headers: &HeaderMap, tcp_peer: Option<IpAddr>, trust: &Trust) -> Option<IpAddr> {
    let tcp_peer = tcp_peer.map(canonical);
    let effective = match tcp_peer {
        Some(p) if p.is_loopback() => match proxy_view(headers) {
            Some(v) => v,
            None if headers.contains_key("x-forwarded-for") => return None,
            None => p,
        },
        Some(p) => p,
        None => proxy_view(headers)?,
    };
    Some(decide(effective, cf_header(headers), trust))
}

/// [`client_addr`] with the current trust state, as text (`"unknown"` when
/// there is no peer at all).
#[must_use]
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    client_addr(headers, peer.map(|p| p.ip()), &current())
        .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string())
}

/// For handlers without the peer address: amira-solo listens on loopback
/// only (`[server] host = "127.0.0.1"`, as the installer writes it), so the
/// peer is nginx.
#[must_use]
pub fn client_ip_behind_proxy(headers: &HeaderMap) -> Option<String> {
    client_addr(headers, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), &current()).map(|ip| ip.to_string())
}

// ---------------------------------------------------------------------------
// Ranges: storage, fetch, refresh
// ---------------------------------------------------------------------------

/// What `panel_settings.cloudflare_ip_ranges` holds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredRanges {
    pub v4: Vec<String>,
    pub v6: Vec<String>,
    pub fetched_at: DateTime<Utc>,
}

/// Parse a published list (one CIDR per line). `None` when a line is not a
/// CIDR of the expected family, or the list is implausibly short/long.
#[must_use]
pub fn parse_published(text: &str, v4: bool) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let c = Cidr::parse(line)?;
        if c.is_ipv4() != v4 || c.prefix < 8 {
            return None;
        }
        out.push(c.to_string());
    }
    (1..=200).contains(&out.len()).then_some(out)
}

/// Download both lists from cloudflare.com.
pub async fn fetch_published(http: &reqwest::Client) -> Result<StoredRanges, String> {
    async fn get(http: &reqwest::Client, url: &str) -> Result<String, String> {
        let resp = http
            .get(url)
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .map_err(|e| format!("{url}: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("{url}: HTTP {}", resp.status()));
        }
        resp.text().await.map_err(|e| format!("{url}: {e}"))
    }
    let v4 = parse_published(&get(http, URL_V4).await?, true)
        .ok_or("the IPv4 list is not a list of IPv4 networks")?;
    let v6 = parse_published(&get(http, URL_V6).await?, false)
        .ok_or("the IPv6 list is not a list of IPv6 networks")?;
    Ok(StoredRanges {
        v4,
        v6,
        fetched_at: Utc::now(),
    })
}

async fn setting(db: &PgPool, key: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = $1")
        .bind(key)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
}

/// Upsert a `panel_settings` row (category `cloudflare`).
pub async fn put_setting(db: &PgPool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'cloudflare', NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(key)
    .bind(value)
    .execute(db)
    .await
    .map(|_| ())
}

/// The stored ranges, when present and usable.
pub async fn stored_ranges(db: &PgPool) -> Option<StoredRanges> {
    let raw = setting(db, SETTING_RANGES).await?;
    let s: StoredRanges = serde_json::from_str(&raw).ok()?;
    let ok =
        s.v4.iter()
            .all(|c| Cidr::parse(c).is_some_and(|c| c.is_ipv4()))
            && s.v6
                .iter()
                .all(|c| Cidr::parse(c).is_some_and(|c| !c.is_ipv4()))
            && !s.v4.is_empty()
            && !s.v6.is_empty();
    ok.then_some(s)
}

/// Whether Cloudflare header trust is on (default: on).
pub async fn enabled(db: &PgPool) -> bool {
    setting(db, SETTING_ENABLED).await.as_deref() != Some("false")
}

/// Whether a tunnel is set up on this server. `false` while the Zero Trust
/// migration has not been applied yet (Solo does not migrate at boot).
pub async fn tunnel_configured(db: &PgPool) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM cf_tunnels)")
        .fetch_one(db)
        .await
        .unwrap_or(false)
}

/// Build the trust state from the database.
pub async fn load(db: &PgPool) -> Trust {
    let stored = stored_ranges(db).await;
    let (ranges, source, fetched_at) = match stored {
        Some(s) => (
            s.v4.iter()
                .chain(&s.v6)
                .filter_map(|c| Cidr::parse(c))
                .collect(),
            RangeSource::Cloudflare,
            Some(s.fetched_at),
        ),
        None => (builtin_ranges(), RangeSource::Builtin, None),
    };
    Trust {
        enabled: enabled(db).await,
        ranges,
        tunnel: tunnel_configured(db).await,
        source,
        fetched_at,
    }
}

/// Re-read the trust state now (after a settings change in this process).
pub async fn reload(db: &PgPool) -> Arc<Trust> {
    install(load(db).await);
    current()
}

/// Keep the trust state in step with the database every minute (a settings
/// change made with psql, or a restore, is picked up without a restart).
pub fn spawn_refresh(db: PgPool) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            install(load(&db).await);
        }
    });
}

/// The networks the web server should trust, as CIDR strings: Cloudflare's
/// ranges (unless switched off), plus loopback while a tunnel is set up.
#[must_use]
pub fn web_server_trusted(trust: &Trust) -> Vec<String> {
    let mut out: Vec<String> = if trust.enabled {
        trust.ranges.iter().map(ToString::to_string).collect()
    } else {
        Vec::new()
    };
    if trust.tunnel {
        out.push("127.0.0.1/32".to_owned());
        out.push("::1/128".to_owned());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn trust(tunnel: bool) -> Trust {
        Trust {
            tunnel,
            ..Trust::default()
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    const CF4: &str = "173.245.48.10";
    const CF6: &str = "2606:4700::6810:84e5";
    const VISITOR: &str = "203.0.113.50";
    const ATTACKER: &str = "198.51.100.66";

    fn lo() -> Option<IpAddr> {
        Some(ip("127.0.0.1"))
    }

    #[test]
    fn cidr_parse_and_contains() {
        let c = Cidr::parse("173.245.48.0/20").unwrap();
        assert!(c.contains(ip("173.245.63.255")));
        assert!(!c.contains(ip("173.245.64.0")));
        assert!(
            c.contains(ip("::ffff:173.245.48.1")),
            "IPv4-mapped IPv6 is the IPv4 address"
        );
        let c6 = Cidr::parse("2a06:98c0::/29").unwrap();
        assert!(c6.contains(ip("2a06:98c0:3600::103")));
        assert!(!c6.contains(ip("2a06:98d0::1")));
        assert!(!c6.contains(ip("173.245.48.1")));
        assert_eq!(Cidr::parse("10.0.0.1").unwrap().to_string(), "10.0.0.1/32");
        for bad in [
            "173.245.48.1/20",
            "1.2.3.4/33",
            "::/129",
            "1.2.3.4/",
            "1.2.3.4/x",
            "/8",
            "garbage",
            "1.2.3.4/+8",
            "1.2.3.4/0008",
        ] {
            assert!(Cidr::parse(bad).is_none(), "{bad} must not parse");
        }
        assert_eq!(builtin_ranges().len(), BUILTIN_V4.len() + BUILTIN_V6.len());
    }

    // ── The decision table (effective peer + CF-Connecting-IP) ──

    #[test]
    fn cloudflare_peer_with_header_uses_header() {
        assert_eq!(decide(ip(CF4), Some(VISITOR), &trust(false)), ip(VISITOR));
        assert_eq!(
            decide(ip(CF6), Some("2001:db8::7"), &trust(false)),
            ip("2001:db8::7")
        );
        assert_eq!(
            decide(ip("::ffff:173.245.48.10"), Some(VISITOR), &trust(false)),
            ip(VISITOR)
        );
    }

    #[test]
    fn non_cloudflare_peer_with_header_uses_peer() {
        assert_eq!(
            decide(ip(ATTACKER), Some(VISITOR), &trust(false)),
            ip(ATTACKER)
        );
        assert_eq!(
            decide(ip(ATTACKER), Some(VISITOR), &trust(true)),
            ip(ATTACKER)
        );
    }

    #[test]
    fn loopback_header_believed_only_with_a_tunnel() {
        assert_eq!(
            decide(ip("127.0.0.1"), Some(VISITOR), &trust(true)),
            ip(VISITOR)
        );
        assert_eq!(decide(ip("::1"), Some(VISITOR), &trust(true)), ip(VISITOR));
        assert_eq!(
            decide(ip("127.0.0.1"), Some(VISITOR), &trust(false)),
            ip("127.0.0.1")
        );
        assert_eq!(decide(ip("::1"), Some(VISITOR), &trust(false)), ip("::1"));
    }

    #[test]
    fn malformed_header_falls_back_to_peer() {
        for bad in [
            "garbage",
            "",
            " ",
            "203.0.113.50, 198.51.100.1",
            "203.0.113.50:443",
            "unknown",
            "1.2.3.4.5",
            "203.0.113.050x",
        ] {
            assert_eq!(
                decide(ip(CF4), Some(bad), &trust(false)),
                ip(CF4),
                "{bad:?}"
            );
        }
        assert_eq!(
            decide(ip(CF4), Some("[2001:db8::1]"), &trust(false)),
            ip("2001:db8::1")
        );
        assert_eq!(
            decide(ip(CF4), Some(" 203.0.113.50 "), &trust(false)),
            ip(VISITOR)
        );
        assert_eq!(decide(ip(CF4), None, &trust(false)), ip(CF4));
    }

    #[test]
    fn cloudflare_trust_off_keeps_the_tunnel_working() {
        let t = Trust {
            enabled: false,
            tunnel: true,
            ..Trust::default()
        };
        assert_eq!(decide(ip(CF4), Some(VISITOR), &t), ip(CF4));
        assert_eq!(decide(ip("127.0.0.1"), Some(VISITOR), &t), ip(VISITOR));
        let t = Trust {
            enabled: false,
            tunnel: false,
            ..Trust::default()
        };
        assert_eq!(decide(ip("127.0.0.1"), Some(VISITOR), &t), ip("127.0.0.1"));
    }

    // ── Whole requests as amira-solo sees them behind nginx ──

    #[test]
    fn forged_headers_from_a_direct_visitor_are_ignored() {
        // A direct visitor forged everything. nginx overwrote X-Real-IP with
        // $remote_addr, appended its peer to X-Forwarded-For and passed the
        // forged CF-Connecting-IP through.
        let h = headers(&[
            ("x-real-ip", ATTACKER),
            ("cf-connecting-ip", "8.8.4.4"),
            ("x-forwarded-for", &format!("6.6.6.6, {ATTACKER}")),
        ]);
        assert_eq!(client_addr(&h, lo(), &trust(false)), Some(ip(ATTACKER)));
        assert_eq!(client_addr(&h, lo(), &trust(true)), Some(ip(ATTACKER)));
    }

    #[test]
    fn a_forged_forwarded_for_counts_only_by_the_hop_the_server_appended() {
        // The client's own X-Forwarded-For claims a Cloudflare address; the
        // web server appended the client's real address after it.
        let h = headers(&[
            ("x-forwarded-for", &format!("{CF4}, {ATTACKER}")),
            ("cf-connecting-ip", VISITOR),
        ]);
        assert_eq!(client_addr(&h, lo(), &trust(false)), Some(ip(ATTACKER)));
        assert_eq!(client_addr(&h, lo(), &trust(true)), Some(ip(ATTACKER)));
    }

    #[test]
    fn a_client_x_real_ip_is_never_read() {
        // Whatever a web server does with a client's own X-Real-IP (Nginx
        // replaces it; another might pass it through): the panel reads only
        // the hop the server appended. With and without Cloudflare trust and
        // a tunnel, a forged X-Real-IP (also loopback or a Cloudflare
        // address, with a forged CF-Connecting-IP) changes nothing.
        for forged in [ATTACKER, "127.0.0.1", CF4] {
            for t in [trust(false), trust(true)] {
                let h = headers(&[("x-real-ip", forged), ("cf-connecting-ip", "198.51.100.66"), ("x-forwarded-for", VISITOR)]);
                assert_eq!(client_addr(&h, lo(), &t), Some(ip(VISITOR)), "{forged}");
            }
            // No hop appended (a request straight to the panel's loopback
            // port): the peer — and while a tunnel is set up that peer is
            // taken for cloudflared, whose header counts (as before; a
            // process on the server itself can always pose as cloudflared).
            let h = headers(&[("x-real-ip", forged), ("cf-connecting-ip", "198.51.100.66")]);
            assert_eq!(client_addr(&h, lo(), &trust(false)), Some(ip("127.0.0.1")), "{forged}");
            assert_eq!(client_addr(&h, lo(), &trust(true)), Some(ip("198.51.100.66")), "{forged}");
        }
    }

    #[test]
    fn miraserve_and_the_tunnel() {
        // cloudflared (127.0.0.1) → MiraServe, which appends its peer: the
        // visitor is Cloudflare's header — only while a tunnel is set up.
        let h = headers(&[("cf-connecting-ip", VISITOR), ("x-forwarded-for", "127.0.0.1")]);
        assert_eq!(client_addr(&h, lo(), &trust(true)), Some(ip(VISITOR)));
        assert_eq!(client_addr(&h, lo(), &trust(false)), Some(ip("127.0.0.1")));
        // A visitor straight from the internet with forged headers: the hop
        // MiraServe appended is its own address.
        let h = headers(&[("cf-connecting-ip", VISITOR), ("x-real-ip", "127.0.0.1"), ("x-forwarded-for", &format!("127.0.0.1, {ATTACKER}"))]);
        assert_eq!(client_addr(&h, lo(), &trust(true)), Some(ip(ATTACKER)));
    }

    #[test]
    fn unconfigured_nginx_behind_cloudflare_resolves_the_visitor() {
        let h = headers(&[
            ("x-real-ip", CF4),
            ("cf-connecting-ip", VISITOR),
            ("x-forwarded-for", &format!("{VISITOR}, {CF4}")),
        ]);
        assert_eq!(client_addr(&h, lo(), &trust(false)), Some(ip(VISITOR)));
    }

    #[test]
    fn configured_nginx_already_resolved_the_visitor() {
        // set_real_ip_from <Cloudflare>: $remote_addr is the visitor.
        let h = headers(&[
            ("x-real-ip", VISITOR),
            ("cf-connecting-ip", VISITOR),
            ("x-forwarded-for", &format!("{VISITOR}, {VISITOR}")),
        ]);
        assert_eq!(client_addr(&h, lo(), &trust(false)), Some(ip(VISITOR)));
    }

    #[test]
    fn tunnel_through_unconfigured_nginx() {
        // cloudflared → nginx on 127.0.0.1 (nginx not trusting loopback) → amira-solo.
        let h = headers(&[
            ("x-real-ip", "127.0.0.1"),
            ("cf-connecting-ip", VISITOR),
            ("x-forwarded-for", &format!("{VISITOR}, 127.0.0.1")),
        ]);
        assert_eq!(client_addr(&h, lo(), &trust(true)), Some(ip(VISITOR)));
        assert_eq!(
            client_addr(&h, lo(), &trust(false)),
            Some(ip("127.0.0.1")),
            "no tunnel: loopback is never believed"
        );
    }

    #[test]
    fn tunnel_through_configured_nginx() {
        // set_real_ip_from 127.0.0.1/32: nginx already resolved the visitor.
        let h = headers(&[
            ("x-real-ip", VISITOR),
            ("cf-connecting-ip", VISITOR),
            ("x-forwarded-for", VISITOR),
        ]);
        assert_eq!(client_addr(&h, lo(), &trust(true)), Some(ip(VISITOR)));
    }

    #[test]
    fn any_x_real_ip_is_ignored_for_the_last_forwarded_hop() {
        for bad in [
            "garbage",
            "203.0.113.50, 198.51.100.1",
            "",
            "203.0.113.50:80",
        ] {
            let h = headers(&[
                ("x-real-ip", bad),
                ("x-forwarded-for", &format!("6.6.6.6, {ATTACKER}")),
            ]);
            assert_eq!(
                client_addr(&h, lo(), &trust(false)),
                Some(ip(ATTACKER)),
                "{bad:?}"
            );
        }
        let h = headers(&[
            ("x-real-ip", VISITOR),
            ("x-real-ip", ATTACKER),
            ("x-forwarded-for", CF4),
        ]);
        assert_eq!(
            client_addr(&h, lo(), &trust(false)),
            Some(ip(CF4)),
            "X-Real-IP is not read"
        );
    }

    #[test]
    fn a_forwarded_header_without_a_valid_last_hop_has_no_address() {
        // Never loopback (the admin allowlist lets loopback in), never the
        // client's CF-Connecting-IP — also with a tunnel.
        let h = headers(&[
            ("x-real-ip", "nope"),
            ("x-forwarded-for", "6.6.6.6,garbage"),
            ("cf-connecting-ip", VISITOR),
        ]);
        assert_eq!(client_addr(&h, lo(), &trust(false)), None);
        assert_eq!(client_addr(&h, lo(), &trust(true)), None);
        assert_eq!(client_ip(&h, Some("127.0.0.1:5000".parse().unwrap())), "unknown");
        let h = headers(&[
            ("x-forwarded-for", "6.6.6.6"),
            ("x-forwarded-for", &format!("1.1.1.1, {ATTACKER}")),
        ]);
        assert_eq!(
            client_addr(&h, Some(ip("::1")), &trust(false)),
            Some(ip(ATTACKER)),
            "last header, last hop"
        );
    }

    /// Raw header bytes as a web server forwards them (any byte a header
    /// value may hold: obs-text too).
    fn raw(pairs: &[(&str, &[u8])]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), axum::http::HeaderValue::from_bytes(v).unwrap());
        }
        h
    }

    /// Every way a client can try to make the list unreadable or lie, on
    /// both web servers' shapes: Nginx forwards the client's list with its
    /// own hop appended (one line); MiraServe replaces the list for an
    /// untrusted peer and, for a trusted one, appends its peer to the
    /// client's (non-ASCII parts become `unknown`).
    #[test]
    fn the_last_hop_is_read_from_the_bytes_and_fails_closed() {
        let a = ATTACKER.as_bytes();
        let with_hop = |client: &[u8]| -> Vec<u8> { [client, b", ", a].concat() };
        // Read: whatever the client put before the hop the server appended.
        let long_list = vec![b'7'; 10_000];
        let clients: [&[u8]; 8] = [b"\x80", b"\xc3\xa9", b"\xff\xfe, 1.2.3.4", b"unknown", b"", b"[2001:db8::1]:443", b"fe80::1%eth0", &long_list];
        for client in clients {
            let h = raw(&[("x-forwarded-for", &with_hop(client))]);
            assert_eq!(client_addr(&h, lo(), &trust(true)), Some(ip(ATTACKER)), "{:?}", String::from_utf8_lossy(&client[..client.len().min(20)]));
        }
        // Read: white space around it, IPv6 plain or in brackets, MiraServe's
        // untrusted (replaced) and trusted (appended, `unknown`) shapes.
        let readable: [(&[u8], &str); 5] = [(b" 203.0.113.50 \t", "203.0.113.50"), (b"2001:db8::1", "2001:db8::1"), (b"x, [2001:db8::1]", "2001:db8::1"), (b"203.0.113.50", "203.0.113.50"), (b"unknown, 203.0.113.50", "203.0.113.50")];
        for (v, want) in readable {
            assert_eq!(client_addr(&raw(&[("x-forwarded-for", v)]), lo(), &trust(false)), Some(ip(want)), "{:?}", String::from_utf8_lossy(v));
        }
        // No address (fail closed): the last element is not one.
        let long_last: Vec<u8> = [&b"1.2.3.4, "[..], &[b'1'; 70][..]].concat();
        let fail_closed: [&[u8]; 9] = [b"203.0.113.50, ", b"203.0.113.50,", b"1.2.3.4, \x80", b"1.2.3.4, unknown", b"1.2.3.4, [2001:db8::1]:443", b"1.2.3.4, fe80::1%eth0", b"1.2.3.4, 203.0.113.50:80", b" ", &long_last];
        for v in fail_closed {
            let h = raw(&[("x-forwarded-for", v), ("cf-connecting-ip", VISITOR.as_bytes())]);
            assert_eq!(client_addr(&h, lo(), &trust(true)), None, "{:?}", String::from_utf8_lossy(v));
        }
        // Several lines (names in any case are one header): the last line's
        // last element; a bad last line is no address.
        let h = raw(&[("X-Forwarded-For", b"1.1.1.1"), ("x-forwarded-for", b"\x80, 203.0.113.50")]);
        assert_eq!(client_addr(&h, lo(), &trust(false)), Some(ip("203.0.113.50")));
        let h = raw(&[("x-forwarded-for", b"203.0.113.50"), ("X-FORWARDED-FOR", b"garbage")]);
        assert_eq!(client_addr(&h, lo(), &trust(false)), None);
        // A value cannot carry a NUL, a line break (obs-fold) or DEL: the
        // HTTP layer refuses them before the panel sees the request.
        let refused: [&[u8]; 4] = [b"1.2.3.4\0", b"1.2.3.4\r\n 5.6.7.8", b"1.2.3.4\n", b"\x7f"];
        for bad in refused {
            assert!(axum::http::HeaderValue::from_bytes(bad).is_err(), "{bad:?}");
        }
        // No forwarded header at all (a command on the server): loopback.
        assert_eq!(client_addr(&HeaderMap::new(), lo(), &trust(true)), Some(ip("127.0.0.1")));
        // A direct peer never reads the headers.
        let h = raw(&[("x-forwarded-for", b"\x80")]);
        assert_eq!(client_addr(&h, Some(ip(VISITOR)), &trust(true)), Some(ip(VISITOR)));
    }

    #[test]
    fn brackets_only_around_an_ipv6_address() {
        assert_eq!(parse_ip("[2001:db8::1]"), Some(ip("2001:db8::1")));
        assert_eq!(parse_ip("[203.0.113.50]"), None);
        assert_eq!(parse_ip("[]"), None);
    }

    #[test]
    fn duplicate_cf_headers_count_as_none() {
        let h = headers(&[
            ("cf-connecting-ip", VISITOR),
            ("cf-connecting-ip", ATTACKER),
            ("x-forwarded-for", CF4),
        ]);
        assert_eq!(client_addr(&h, lo(), &trust(false)), Some(ip(CF4)));
    }

    #[test]
    fn non_loopback_tcp_peer_ignores_proxy_headers() {
        let h = headers(&[
            ("x-real-ip", VISITOR),
            ("x-forwarded-for", VISITOR),
            ("cf-connecting-ip", VISITOR),
        ]);
        assert_eq!(
            client_addr(&h, Some(ip(ATTACKER)), &trust(true)),
            Some(ip(ATTACKER))
        );
        assert_eq!(
            client_addr(&h, Some(ip(CF4)), &trust(false)),
            Some(ip(VISITOR))
        );
    }

    #[test]
    fn no_peer_and_no_headers_is_unknown() {
        assert_eq!(client_addr(&HeaderMap::new(), None, &trust(false)), None);
        assert_eq!(
            client_addr(&HeaderMap::new(), lo(), &trust(false)),
            Some(ip("127.0.0.1"))
        );
        assert_eq!(client_ip(&HeaderMap::new(), None), "unknown");
    }

    #[test]
    fn published_lists_are_validated() {
        let v4 = parse_published("173.245.48.0/20\n103.21.244.0/22\n\n", true).unwrap();
        assert_eq!(v4, vec!["173.245.48.0/20", "103.21.244.0/22"]);
        assert!(parse_published("173.245.48.0/20\n<html>", true).is_none());
        assert!(
            parse_published("2400:cb00::/32", true).is_none(),
            "wrong family"
        );
        assert!(
            parse_published("0.0.0.0/0", true).is_none(),
            "the whole internet is not Cloudflare"
        );
        assert!(parse_published("", true).is_none());
        assert_eq!(
            parse_published("2400:cb00::/32\n2a06:98c0::/29", false)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn web_server_list_adds_loopback_only_with_a_tunnel() {
        assert!(!web_server_trusted(&trust(false))
            .iter()
            .any(|c| c.starts_with("127.")));
        let with = web_server_trusted(&trust(true));
        assert!(with.contains(&"127.0.0.1/32".to_owned()) && with.contains(&"::1/128".to_owned()));
        assert_eq!(
            web_server_trusted(&Trust {
                enabled: false,
                ..trust(true)
            }),
            vec!["127.0.0.1/32", "::1/128"]
        );
        assert!(web_server_trusted(&Trust {
            enabled: false,
            ..trust(false)
        })
        .is_empty());
    }
}
