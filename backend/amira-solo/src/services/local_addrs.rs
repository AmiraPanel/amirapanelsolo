//! The addresses on this machine's own network interfaces.
//!
//! Two users:
//! - the MiraServe variant's panel site answers on every stable global IPv6
//!   address of the machine, also one the installer did not see
//!   (`https://[v6]/` must answer like the IPv4 literal);
//! - `services::public_ip`: a public IPv4 address that is ON an interface
//!   (a routed address, a WireGuard hub address) is this server's address
//!   for certain — the address its outbound traffic leaves from need not be.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Interfaces that are not the server's own face to the world.
fn is_internal_interface(name: &str) -> bool {
    name == "lo" || name.starts_with("docker") || name.starts_with("veth") || name.starts_with("br-") || name.starts_with("virbr") || name.starts_with("cni") || name.starts_with("flannel")
}

/// `/proc/net/if_inet6`: one line per address —
/// `<32 hex digits> <ifindex> <prefix len> <scope> <flags> <name>`.
/// Kept: global scope, not temporary (privacy addresses change), not
/// tentative, not on a container bridge — and not deprecated, unless the
/// machine has no other global address: a deprecated address still
/// receives, and when it is the only one it is the one in DNS.
#[must_use]
pub fn parse_if_inet6(text: &str) -> Vec<Ipv6Addr> {
    const TEMPORARY: u32 = 0x01;
    const DEPRECATED: u32 = 0x20;
    const TENTATIVE: u32 = 0x40;
    let mut out = Vec::new();
    let mut deprecated = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [addr, _index, _prefix, scope, flags, name] = f[..] else { continue };
        if addr.len() != 32 || scope != "00" || is_internal_interface(name) {
            continue;
        }
        let (Ok(bits), Ok(flags)) = (u128::from_str_radix(addr, 16), u32::from_str_radix(flags, 16)) else { continue };
        if flags & (TEMPORARY | TENTATIVE) != 0 {
            continue;
        }
        let ip = Ipv6Addr::from(bits);
        if ip.is_loopback() || ip.is_unspecified() || (ip.segments()[0] & 0xffc0) == 0xfe80 {
            continue;
        }
        let list = if flags & DEPRECATED != 0 { &mut deprecated } else { &mut out };
        if !list.contains(&ip) {
            list.push(ip);
        }
    }
    if out.is_empty() { deprecated } else { out }
}

/// The machine's stable global IPv6 addresses as site names (`[2001:db8::7]`).
#[must_use]
pub fn ipv6_site_names() -> Vec<String> {
    std::fs::read_to_string("/proc/net/if_inet6").map(|t| parse_if_inet6(&t).iter().map(|ip| format!("[{ip}]")).collect()).unwrap_or_default()
}

/// `ip -4 -o addr show scope global`: `2: eth0    inet 203.0.113.7/24 brd …`.
#[must_use]
pub fn parse_ip4_oneline(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut f = line.split_whitespace();
        let (Some(_index), Some(name)) = (f.next(), f.next()) else { continue };
        if is_internal_interface(name.trim_end_matches(':')) {
            continue;
        }
        let Some(addr) = f.skip_while(|w| *w != "inet").nth(1) else { continue };
        if let Ok(ip) = addr.split('/').next().unwrap_or("").parse::<Ipv4Addr>() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// A public IPv4 address that is on one of this machine's interfaces.
pub async fn public_ipv4_on_an_interface() -> Option<String> {
    let out = tokio::process::Command::new("ip").args(["-4", "-o", "addr", "show", "scope", "global"]).output().await.ok()?;
    parse_ip4_oneline(&String::from_utf8_lossy(&out.stdout)).into_iter().map(|ip| ip.to_string()).find(|ip| !crate::services::public_ip::is_private_ipv4(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_global_ipv6_addresses_only() {
        let text = "\
00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000a0027fffe4e66a1 02 40 20 80     eth0
20010db8000000000000000000000007 02 40 00 80     eth0
20010db800000000aaaabbbbccccdddd 02 40 00 01     eth0
20010db8000000000000000000000008 02 40 00 20     eth0
20010db8000000000000000000000009 02 40 00 c0     eth0
fd00000000000000000000000000abcd 03 40 00 80      wg0
20010db8000000000000000000000042 04 40 00 80  docker0
20010db8000000000000000000000007 02 40 00 80     eth0
not a line
";
        let got: Vec<String> = parse_if_inet6(text).iter().map(ToString::to_string).collect();
        assert_eq!(got, ["2001:db8::7", "fd00::abcd"], "no loopback, link-local, temporary, deprecated, tentative or bridge address");
    }

    /// The only global address is flagged deprecated (a provider's router
    /// advertisement with preferred lifetime 0): it is the address in DNS,
    /// and the panel must answer on it. A temporary one still never counts.
    #[test]
    fn a_deprecated_address_counts_when_it_is_the_only_global_one() {
        let only = "\
00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000a0027fffe4e66a1 02 40 20 80     eth0
20010db8000200000000000000000001 02 40 00 20     eth0
20010db800020000aaaabbbbccccdddd 02 40 00 21     eth0
";
        let got: Vec<String> = parse_if_inet6(only).iter().map(ToString::to_string).collect();
        assert_eq!(got, ["2001:db8:2::1"]);
        let with_a_good_one = format!("{only}20010db8000200000000000000000002 02 40 00 80     eth0\n");
        let got: Vec<String> = parse_if_inet6(&with_a_good_one).iter().map(ToString::to_string).collect();
        assert_eq!(got, ["2001:db8:2::2"], "a preferred address wins; the deprecated one is left out as before");
    }

    #[test]
    fn ipv4_addresses_of_real_interfaces() {
        let text = "\
2: eth0    inet 192.168.1.69/24 brd 192.168.1.255 scope global eth0\\       valid_lft forever preferred_lft forever
4: wg-hub    inet 203.0.113.119/32 scope global wg-hub\\       valid_lft forever preferred_lft forever
5: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever preferred_lft forever
";
        let got: Vec<String> = parse_ip4_oneline(text).iter().map(ToString::to_string).collect();
        assert_eq!(got, ["192.168.1.69", "203.0.113.119"]);
        // The one that is public is the server's address for certain.
        assert_eq!(got.iter().find(|ip| !crate::services::public_ip::is_private_ipv4(ip)).map(String::as_str), Some("203.0.113.119"));
    }
}
