//! Outbound-address guard for connections the panel makes on a user's
//! behalf (load balancer backends, notification webhooks, IP blocklist
//! feeds, customer S3 endpoints, the update check).
//!
//! The panel runs as `amira` on the server itself, so a URL that resolves to
//! `127.0.0.1`, a private network or a cloud metadata address reaches
//! services no customer may talk to (the panel API, PostgreSQL, Redis,
//! PowerDNS, `169.254.169.254`). Everything here resolves first and checks
//! every resulting address; the HTTP client re-checks on every connection
//! (so a DNS answer that changes between the check and the request does not
//! help) and on every redirect.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

/// Text in an error that means "resolved, but to an internal address".
pub const BLOCKED_ADDRESS_MARKER: &str = "resolves to a private, loopback or internal address";

const DNS_TIMEOUT_SECS: u64 = 10;
const MAX_REDIRECTS: usize = 5;

/// True for every address the panel must never connect to on a user's behalf.
#[must_use]
pub fn is_blocked_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(*v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ipv4(v4);
            }
            let s = v6.segments();
            // Only global unicast (2000::/3) is public.
            if s[0] & 0xe000 != 0x2000 {
                return true;
            }
            // Documentation and Teredo.
            if s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0) {
                return true;
            }
            // 6to4 carries an IPv4 address.
            if s[0] == 0x2002 {
                let embedded = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
                return is_blocked_ipv4(embedded);
            }
            false
        }
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (b & 0xc0) == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || (a == 198 && (b & 0xfe) == 18)
}

/// Resolve `host` and fail unless every address is public.
pub async fn resolve_public(host: &str) -> Result<Vec<SocketAddr>, String> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_ip(&ip) {
            return Err(format!("{host} {BLOCKED_ADDRESS_MARKER}"));
        }
        return Ok(vec![SocketAddr::new(ip, 0)]);
    }
    let lookup = tokio::net::lookup_host((host, 0));
    let addrs: Vec<SocketAddr> = match tokio::time::timeout(Duration::from_secs(DNS_TIMEOUT_SECS), lookup).await {
        Err(_) => return Err(format!("DNS lookup for {host} timed out")),
        Ok(Err(e)) => return Err(format!("could not resolve {host}: {e}")),
        Ok(Ok(it)) => it.collect(),
    };
    if addrs.is_empty() {
        return Err(format!("could not resolve {host}: no addresses"));
    }
    if let Some(bad) = addrs.iter().find(|a| is_blocked_ip(&a.ip())) {
        return Err(format!("{host} {BLOCKED_ADDRESS_MARKER} ({})", bad.ip()));
    }
    Ok(addrs)
}

/// Check a URL before it is stored or fetched: `http`/`https`, a host, and
/// every address the host resolves to is public.
pub async fn check_public_url(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("invalid URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("only http:// and https:// URLs are allowed".to_owned());
    }
    let host = parsed.host_str().ok_or_else(|| "the URL has no host".to_owned())?;
    resolve_public(host).await.map(|_| ())
}

/// The literal-IP half of [`check_public_url`] (no DNS), for redirects.
fn literal_host_allowed(url: &reqwest::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => !is_blocked_ip(&IpAddr::V4(v4)),
        Some(url::Host::Ipv6(v6)) => !is_blocked_ip(&IpAddr::V6(v6)),
        Some(url::Host::Domain(_)) => true,
        None => false,
    }
}

struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = resolve_public(&host).await?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// An HTTP client that connects only to public addresses: host names go
/// through [`resolve_public`] on every connection, literal IPs and redirect
/// targets are checked too, at most 5 redirects, no proxy from the
/// environment.
pub fn public_only_client(timeout: Duration) -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error(format!("too many redirects (more than {MAX_REDIRECTS})"));
        }
        let url = attempt.url().clone();
        if !matches!(url.scheme(), "http" | "https") || !literal_host_allowed(&url) {
            return attempt.error(format!("redirect to {url} refused: not a public address"));
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .redirect(policy)
        .no_proxy()
        .dns_resolver(std::sync::Arc::new(PublicOnlyResolver))
        .user_agent(concat!("Amira-Solo/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("HTTP client: {e}"))
}

/// [`public_only_client`] for a health probe of a hosting account's load
/// balancer backend: a host name connects only to public addresses on every
/// connection (a name that rebinds to loopback or the private network after
/// its check is refused at connect time, not probed), no redirect is
/// followed. Literal IPs are the caller's to check (an account's own
/// `127.0.0.1` app port is a valid backend).
pub fn public_only_probe_client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(std::sync::Arc::new(PublicOnlyResolver))
        .user_agent(concat!("Amira-Solo/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("HTTP client: {e}"))
}

/// A client for a URL the administrator configured (webhook channel, IP
/// blocklist feed). The admin may name an internal address on purpose (a
/// local n8n, a feed on the LAN): such a URL is fetched as given, without
/// following redirects. A public URL gets [`public_only_client`], so neither
/// a redirect nor a DNS change can send the panel somewhere internal (as Pro
/// `notifications::admin_url_client`).
///
/// An internal destination counts only when the admin typed it as a literal
/// IP address (`http://10.0.0.5:5678/`, `http://127.0.0.1:5678/`): it is
/// fetched as given, without redirects, never through a proxy. A host NAME
/// always gets [`public_only_client`], whatever it resolves to now: a feed
/// or webhook domain whose DNS later points at loopback, the LAN or the
/// cloud metadata service is refused at connect time. Link-local addresses
/// (cloud metadata) are refused even as literals.
pub async fn admin_url_client(url: &str, timeout: Duration) -> Result<reqwest::Client, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| format!("'{url}' is not a valid URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("'{url}' is not an http(s) URL"));
    }
    let host = parsed.host_str().ok_or_else(|| format!("'{url}' has no host"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_owned();
    let Ok(ip) = host.parse::<IpAddr>() else {
        return public_only_client(timeout);
    };
    if is_link_local_or_metadata(&ip) {
        return Err(format!("{host}: link-local and cloud metadata addresses are never fetched"));
    }
    if !is_blocked_ip(&ip) {
        return public_only_client(timeout);
    }
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .map_err(|e| format!("HTTP client: {e}"))
}

/// 169.254.0.0/16, fe80::/10 and the metadata service's IPv6 address.
fn is_link_local_or_metadata(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            let mapped = v6.to_ipv4_mapped().is_some_and(|v4| v4.is_link_local());
            mapped
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || *v6 == "fd00:ec2::254".parse::<std::net::Ipv6Addr>().unwrap_or(std::net::Ipv6Addr::UNSPECIFIED)
        }
    }
}


/// A literal-IP request bypasses the resolver: check it before sending.
pub fn check_literal_url(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("invalid URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("only http:// and https:// URLs are allowed".to_owned());
    }
    if literal_host_allowed(&parsed) {
        Ok(())
    } else {
        Err(format!("{} {BLOCKED_ADDRESS_MARKER}", parsed.host_str().unwrap_or("")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_addresses_are_blocked() {
        for ip in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00:ec2::254", "::ffff:127.0.0.1"] {
            assert!(is_blocked_ip(&ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(!is_blocked_ip(&ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn unresolvable_admin_urls_are_refused() {
        // A name never gets an unrestricted client (it may resolve anywhere later).
        let c = admin_url_client("https://does-not-exist.invalid/hook", Duration::from_secs(2)).await.unwrap();
        assert!(c.get("https://does-not-exist.invalid/hook").send().await.is_err());
        assert!(admin_url_client("ftp://example.com/", Duration::from_secs(2)).await.is_err());
        // An internal literal stays allowed (the admin's own n8n).
        assert!(admin_url_client("http://127.0.0.1:5678/webhook", Duration::from_secs(2)).await.is_ok());
        assert!(admin_url_client("http://10.0.0.5/feed", Duration::from_secs(2)).await.is_ok());
        // Cloud metadata never, even typed literally.
        assert!(admin_url_client("http://169.254.169.254/latest/meta-data", Duration::from_secs(2)).await.is_err());
        assert!(admin_url_client("http://[fd00:ec2::254]/", Duration::from_secs(2)).await.is_err());
        assert!(admin_url_client("http://[fe80::1]/", Duration::from_secs(2)).await.is_err());
    }

    /// A NAME that resolves only to internal addresses gets the
    /// public-only client, so the request is refused at connect time.
    #[tokio::test]
    async fn names_resolving_internally_are_refused_at_connect() {
        let client = admin_url_client("http://localhost:9/x", Duration::from_secs(3)).await.unwrap();
        let err = client.get("http://localhost:9/x").send().await.unwrap_err();
        assert!(format!("{err:?}").contains(BLOCKED_ADDRESS_MARKER), "{err:?}");
    }

    #[tokio::test]
    async fn literal_internal_urls_are_refused() {
        assert!(check_public_url("http://127.0.0.1:3080/api").await.is_err());
        assert!(check_public_url("http://[::1]/").await.is_err());
        assert!(check_public_url("http://169.254.169.254/latest/meta-data").await.is_err());
        assert!(check_public_url("file:///etc/passwd").await.is_err());
        assert!(check_literal_url("http://10.1.2.3/").is_err());
        assert!(check_literal_url("https://example.com/").is_ok());
        assert!(check_public_url("https://1.1.1.1/").await.is_ok());
    }
}
