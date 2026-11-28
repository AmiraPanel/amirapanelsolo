//! Checks that a name points at this server before an ACME order is placed.
//!
//! Let's Encrypt allows only five failed validations per hostname per hour,
//! and a name with no DNS record (or one pointing at another machine) fails
//! every time with an unhelpful "order is not ready" error. Found 2026-10-11:
//! the setup wizard ordered a certificate for a hostname that had no A record
//! and showed the raw ACME error.
//!
//! A name counts as pointing here when it resolves to this server's address,
//! to its public address when it sits behind NAT (home, office), or to
//! Cloudflare's proxy (orange cloud), which forwards HTTP-01 to the origin.

use std::net::IpAddr;

use tokio::process::Command;

use crate::config::DnsConfig;
use crate::services::public_ip::is_private_ipv4;

/// Where a name points, as seen from public resolvers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameCheck {
    /// Resolves to this server, its public NAT address, or Cloudflare's proxy.
    Here,
    /// Resolves, but only to other addresses.
    Elsewhere(Vec<String>),
    /// No A or AAAA record.
    Missing,
    /// This server's addresses are unknown; the caller should just try.
    Unknown,
}

impl NameCheck {
    /// Whether an HTTP-01 validation for this name can succeed (or this
    /// server cannot tell, in which case it is worth trying).
    pub fn can_validate(&self) -> bool {
        matches!(self, Self::Here | Self::Unknown)
    }
}

/// This server's addresses, as far as it can tell.
#[derive(Debug, Clone, Default)]
pub struct ServerAddrs {
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    /// The public IPv4 the internet sees, when `ipv4` is private.
    pub public_ipv4: Option<String>,
}

impl ServerAddrs {
    /// Read from the `[dns]` config, looking up the public address when the
    /// configured one is private.
    pub async fn discover(dns: Option<&DnsConfig>) -> Self {
        let ipv4 = dns
            .map(|d| d.server_ipv4.trim().to_owned())
            .filter(|ip| !ip.is_empty());
        let ipv6 = dns.and_then(|d| d.server_ipv6.clone());
        let public_ipv4 = match ipv4.as_deref() {
            Some(ip) if !is_private_ipv4(ip) => None,
            // The address DNS records use (the admin's override, or the one
            // detected in the background), else ask now.
            _ => match dns.map(crate::services::public_ip::record_ipv4) {
                Some(ip) if !is_private_ipv4(&ip) => Some(ip),
                _ => egress_ipv4().await,
            },
        };
        Self { ipv4, ipv6, public_ipv4 }
    }

    /// The address a DNS record for this server should point at.
    pub fn record_target(&self) -> Option<&str> {
        self.public_ipv4.as_deref().or(self.ipv4.as_deref())
    }

    fn behind_nat(&self) -> bool {
        self.public_ipv4.is_some()
    }

    fn matches(&self, ip: &str) -> bool {
        [&self.ipv4, &self.ipv6, &self.public_ipv4]
            .into_iter()
            .flatten()
            .any(|own| own.eq_ignore_ascii_case(ip))
    }
}

/// Look `name` up on public resolvers and compare with `addrs`.
pub async fn check(name: &str, addrs: &ServerAddrs) -> NameCheck {
    if addrs.ipv4.is_none() && addrs.ipv6.is_none() && addrs.public_ipv4.is_none() {
        return NameCheck::Unknown;
    }
    let mut found = Vec::new();
    for rtype in ["A", "AAAA"] {
        for ip in lookup(name, rtype).await {
            if !found.contains(&ip) {
                found.push(ip);
            }
        }
    }
    classify(found, addrs)
}

fn classify(found: Vec<String>, addrs: &ServerAddrs) -> NameCheck {
    if found.is_empty() {
        return NameCheck::Missing;
    }
    let cloudflare = super::real_ip::builtin_ranges();
    let here = found.iter().any(|ip| {
        addrs.matches(ip)
            || ip
                .parse::<IpAddr>()
                .is_ok_and(|ip| cloudflare.iter().any(|range| range.contains(ip)))
    });
    if here { NameCheck::Here } else { NameCheck::Elsewhere(found) }
}

/// A sentence for the operator explaining why no certificate was requested.
pub fn explain(name: &str, check: &NameCheck, addrs: &ServerAddrs) -> String {
    let target = addrs.record_target().unwrap_or("this server's public IP");
    let nat = if addrs.behind_nat() {
        " This server is behind NAT, so the router must also forward port 80 to it \
         — or publish it through Cloudflare Tunnel (Administration → Cloudflare → Tunnel), \
         which needs no open ports; the certificate can then be requested through the tunnel."
    } else {
        ""
    };
    match check {
        NameCheck::Missing => format!(
            "{name} has no DNS record yet. Add an A record for {name} pointing at {target}, \
             wait for it to resolve, then request the certificate again.{nat}"
        ),
        NameCheck::Elsewhere(ips) => format!(
            "{name} points at {}, not this server. Change its A record to {target}, \
             wait for it to resolve, then request the certificate again.{nat}",
            ips.join(", ")
        ),
        NameCheck::Here | NameCheck::Unknown => String::new(),
    }
}

/// IP addresses `name` resolves to (following CNAMEs), from the first public
/// resolver that answers.
async fn lookup(name: &str, rtype: &str) -> Vec<String> {
    for resolver in ["@1.1.1.1", "@8.8.8.8"] {
        let Ok(out) = Command::new("dig")
            .args(["+short", "+time=3", "+tries=1", rtype, name, resolver])
            .output()
            .await
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        return String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| line.parse::<IpAddr>().is_ok())
            .map(str::to_owned)
            .collect();
    }
    Vec::new()
}

/// The IPv4 address this server's traffic leaves from.
async fn egress_ipv4() -> Option<String> {
    let out = Command::new("dig")
        .args(["+short", "+time=3", "+tries=1", "A", "myip.opendns.com", "@resolver1.opendns.com"])
        .output()
        .await
        .ok()?;
    let ip = String::from_utf8_lossy(&out.stdout).lines().next()?.trim().to_owned();
    ip.parse::<std::net::Ipv4Addr>().ok().map(|_| ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nat() -> ServerAddrs {
        ServerAddrs {
            ipv4: Some("192.168.1.55".into()),
            ipv6: None,
            public_ipv4: Some("203.0.113.27".into()),
        }
    }

    #[test]
    fn no_record_is_missing() {
        assert_eq!(classify(vec![], &nat()), NameCheck::Missing);
    }

    #[test]
    fn public_nat_address_counts_as_here() {
        assert_eq!(classify(vec!["203.0.113.27".into()], &nat()), NameCheck::Here);
    }

    #[test]
    fn cloudflare_proxy_counts_as_here() {
        assert_eq!(classify(vec!["104.21.3.4".into()], &nat()), NameCheck::Here);
    }

    #[test]
    fn another_server_is_elsewhere() {
        assert_eq!(
            classify(vec!["198.51.100.7".into()], &nat()),
            NameCheck::Elsewhere(vec!["198.51.100.7".into()])
        );
    }

    #[test]
    fn explanation_names_the_record_and_nat() {
        let text = explain("solo.example.net", &NameCheck::Missing, &nat());
        assert!(text.contains("A record for solo.example.net pointing at 203.0.113.27"));
        assert!(text.contains("forward port 80"));
    }

}
