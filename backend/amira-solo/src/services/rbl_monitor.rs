//! RBL (Real-time Blackhole List) monitoring service.
//!
//! Checks whether the server's IP address is listed on common RBL providers
//! by performing reverse DNS lookups.  Results are persisted in the
//! `rbl_checks` table.  All DNS queries run in parallel via `tokio::join!`.
//!
//! Supports both IPv4 and IPv6 addresses.  IPv6 uses the nibble-reverse
//! format required by DNSBLs.

use chrono::Utc;
use sqlx::PgPool;
use std::net::Ipv6Addr;
use std::str::FromStr;
use tokio::process::Command;

use crate::error::AppError;
use crate::models::security::{RblCheck, RblListResult};

/// The public IPs the server sends mail from: `security.server_ips` when
/// set, else the detected public address (a home/NAT server's LAN address is
/// never on a blocklist, so it is not checked).
pub async fn monitored_ips(server_ips: &[String], dns: Option<&crate::config::DnsConfig>) -> Vec<String> {
    use crate::services::public_ip::is_private_ipv4;
    let configured: Vec<String> = server_ips.iter().filter(|ip| !is_private_ipv4(ip)).cloned().collect();
    if !configured.is_empty() {
        return configured;
    }
    let addrs = crate::services::acme_dns_check::ServerAddrs::discover(dns).await;
    let mut ips: Vec<String> = addrs.record_target().filter(|ip| !is_private_ipv4(ip)).map(str::to_owned).into_iter().collect();
    if let Some(v6) = addrs.ipv6.filter(|v| Ipv6Addr::from_str(v).is_ok_and(|a| !a.is_loopback() && (a.segments()[0] & 0xe000) == 0x2000)) {
        ips.push(v6);
    }
    ips
}

/// A DNSBL we check: its zone and whether it lists IPv6 addresses at all.
pub struct Provider {
    pub zone: &'static str,
    pub ipv6: bool,
}

/// RBL providers to check (the same lists as Amira Pro).
///
/// - SORBS (`dnsbl.sorbs.net`) is absent: it shut down in 2024.
/// - `cbl.abuseat.org` is absent: the CBL is part of Spamhaus XBL, which
///   `zen.spamhaus.org` already includes.
/// - Lists that do not cover IPv6 are not asked about IPv6 addresses
///   (Barracuda answers SERVFAIL, the others NXDOMAIN, which would read as
///   "not listed").
pub const RBL_PROVIDERS: &[Provider] = &[
    Provider { zone: "zen.spamhaus.org", ipv6: true },
    Provider { zone: "bl.spamcop.net", ipv6: false },
    Provider { zone: "b.barracudacentral.org", ipv6: false },
    Provider { zone: "bl.mailspike.net", ipv6: false },
    Provider { zone: "dnsbl-1.uceprotect.net", ipv6: false },
    Provider { zone: "psbl.surriel.com", ipv6: false },
    Provider { zone: "all.s5h.net", ipv6: false },
];

/// Where a listed operator asks a provider for removal (RBL Monitor's
/// "Request removal" links, MCP `ip_reputation_check`).
#[must_use]
pub fn delist_url(zone: &str) -> Option<&'static str> {
    Some(match zone {
        "zen.spamhaus.org" => "https://check.spamhaus.org/",
        "bl.spamcop.net" => "https://www.spamcop.net/bl.shtml",
        "b.barracudacentral.org" => "https://www.barracudacentral.org/rbl/removal-request",
        "bl.mailspike.net" => "https://mailspike.org/iplookup.html",
        "dnsbl-1.uceprotect.net" => "https://www.uceprotect.net/en/rblcheck.php",
        "psbl.surriel.com" => "https://psbl.org/remove",
        "all.s5h.net" => "https://www.usenix.org.uk/content/rbl.html",
        _ => return None,
    })
}

/// Whether a blocklist can list `ip` at all: a public unicast address (not
/// private, loopback, link-local, CGNAT, documentation or multicast).
#[must_use]
pub fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || o[0] >= 240)
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(std::net::IpAddr::V4(v4));
            }
            // Global unicast 2000::/3, minus documentation 2001:db8::/32.
            let s = v6.segments();
            (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}

/// Totals of one check: lists that listed the address, lists that answered.
#[must_use]
pub fn summarize(results: &[RblListResult]) -> (usize, usize) {
    let listed = results.iter().filter(|r| r.listed).count();
    let answered = results.iter().filter(|r| !lookup_failed(r)).count();
    (listed, answered)
}

/// The local caching resolver (Unbound on 127.0.0.1, set up by
/// installer/solo/lib/mail_protection.sh). DNSBLs such as Spamhaus refuse
/// queries that arrive through public resolvers like 8.8.8.8 (what
/// resolv.conf points at), so lookups go to the server's own recursive
/// resolver, and to the system resolver only where none runs.
const LOCAL_RESOLVER: &str = "@127.0.0.1";

/// The providers to ask about `ip`: IPv6 addresses only to lists covering IPv6.
fn providers_for(ip: &str) -> impl Iterator<Item = &'static Provider> {
    let v6 = ip.contains(':');
    RBL_PROVIDERS.iter().filter(move |p| !v6 || p.ipv6)
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Validate an IPv4 address for RBL lookup.
///
/// Only digits and dots are permitted.  IPv6 RBL lookups require a different
/// format and are not yet supported.
fn validate_ipv4(ip: &str) -> Result<(), AppError> {
    if ip.is_empty() {
        return Err(AppError::Validation("IP address cannot be empty".into()));
    }

    // Only allow digits and dots for IPv4.
    if !ip.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(AppError::Validation(format!(
            "'{ip}' is not a valid IPv4 address; only digits and dots are allowed"
        )));
    }

    // Must have exactly 4 octets.
    let octets: Vec<&str> = ip.split('.').collect();
    if octets.len() != 4 {
        return Err(AppError::Validation(format!(
            "'{ip}' does not have 4 octets"
        )));
    }

    for octet in &octets {
        let num: u16 = octet
            .parse()
            .map_err(|_| AppError::Validation(format!("invalid octet '{octet}' in IP '{ip}'")))?;
        if num > 255 {
            return Err(AppError::Validation(format!(
                "octet {num} out of range in IP '{ip}'"
            )));
        }
    }

    Ok(())
}

/// Reverse the octets of an IPv4 address for DNSBL lookup.
///
/// Example: `1.2.3.4` becomes `4.3.2.1`.
fn reverse_ip(ip: &str) -> String {
    let mut octets: Vec<&str> = ip.split('.').collect();
    octets.reverse();
    octets.join(".")
}

// Used by Solo Full only (MCP security tools / IP pool / AI assistant).
#[cfg_attr(not(feature = "full"), allow(dead_code))]
/// Reverse an IPv6 address into nibble format for DNSBL lookup.
///
/// Example: `2001:db8::1` becomes `1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2`
fn reverse_ipv6(ip: &str) -> Result<String, AppError> {
    let addr = Ipv6Addr::from_str(ip)
        .map_err(|_| AppError::Validation(format!("'{ip}' is not a valid IPv6 address")))?;

    let segments = addr.segments();
    let mut nibbles = Vec::with_capacity(32);
    for segment in &segments {
        nibbles.push((*segment >> 12) & 0xf);
        nibbles.push((*segment >> 8) & 0xf);
        nibbles.push((*segment >> 4) & 0xf);
        nibbles.push(*segment & 0xf);
    }
    nibbles.reverse();
    Ok(nibbles
        .iter()
        .map(|n| format!("{n:x}"))
        .collect::<Vec<_>>()
        .join("."))
}

// Used by Solo Full only (MCP security tools / IP pool / AI assistant).
#[cfg_attr(not(feature = "full"), allow(dead_code))]
/// Auto-detect IP version and return reversed form for DNSBL lookup.
fn reverse_ip_any(ip: &str) -> Result<String, AppError> {
    if ip.contains(':') {
        reverse_ipv6(ip)
    } else {
        validate_ipv4(ip)?;
        Ok(reverse_ip(ip))
    }
}

// Used by Solo Full only (MCP security tools / IP pool / AI assistant).
#[cfg_attr(not(feature = "full"), allow(dead_code))]
/// Check any IP (v4 or v6) against the RBL providers that cover its family.
pub async fn check_ip_any(ip: &str) -> Result<Vec<RblListResult>, AppError> {
    let reversed = reverse_ip_any(ip)?;

    let mut join_set = tokio::task::JoinSet::new();
    for provider in providers_for(ip) {
        let rev = reversed.clone();
        let prov = provider.zone.to_owned();
        join_set.spawn(async move { check_single_rbl(&rev, &prov).await });
    }

    let mut results = Vec::with_capacity(RBL_PROVIDERS.len());
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(rbl_result) => results.push(rbl_result),
            Err(e) => {
                tracing::warn!(error = %e, "RBL check task panicked");
            }
        }
    }

    results.sort_by(|a, b| a.provider.cmp(&b.provider));
    Ok(results)
}

// ---------------------------------------------------------------------------
// DNS lookup
// ---------------------------------------------------------------------------

/// `dig +noall +comments +answer <query> A`, through `server` when given.
async fn dig(query: &str, server: Option<&str>) -> std::io::Result<String> {
    let mut cmd = Command::new("dig");
    if let Some(s) = server {
        cmd.arg(s);
    }
    let out = cmd
        .args(["+time=5", "+tries=1", "+noall", "+comments", "+answer"])
        .arg(query)
        .arg("A")
        .output()
        .await?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Whether a resolver answered at all (dig printed a header status).
fn has_status(dig_output: &str) -> bool {
    dig_output.contains("status: ")
}

/// Check a single RBL provider for a given IP.
///
/// Constructs the query `{reversed_ip}.{provider}` and performs a DNS A
/// lookup using `dig`.  If the query resolves (typically to 127.0.0.x),
/// the IP is listed.
async fn check_single_rbl(reversed_ip: &str, provider: &str) -> RblListResult {
    let query = format!("{reversed_ip}.{provider}");

    let output = match dig(&query, Some(LOCAL_RESOLVER)).await {
        // No local resolver (an install before 1.13): the system resolver.
        Ok(out) if !has_status(&out) => dig(&query, None).await,
        other => other,
    };
    let (listed, detail) = match output {
        Ok(out) => interpret_dig(&out),
        Err(e) => (false, Some(format!("lookup error: could not run dig: {e}"))),
    };
    if let Some(d) = detail.as_deref().filter(|d| d.starts_with("lookup error")) {
        tracing::warn!(provider, error = d, "RBL lookup failed");
    }
    RblListResult {
        provider: provider.to_owned(),
        listed,
        detail,
    }
}

/// Interpret `dig +noall +comments +answer <query> A` output for a DNSBL
/// query as `(listed, detail)`.
///
/// NXDOMAIN (or an empty NOERROR answer) means not listed; A records in
/// 127.0.0.0/8 mean listed (the detail is the answer). Anything else is a
/// failed lookup, reported as `detail = "lookup error: …"` so alerting never
/// mistakes it for a delisting (see [`lookup_failed`]): a timeout,
/// SERVFAIL/REFUSED, a resolver that rewrites NXDOMAIN, or the 127.255.255.x
/// codes a list answers when it refuses the query — Spamhaus answers those to
/// queries arriving through public resolvers such as 8.8.8.8, and they used
/// to be counted as listings.
fn interpret_dig(stdout: &str) -> (bool, Option<String>) {
    let Some(status) = stdout.lines().find_map(|l| {
        let (_, rest) = l.split_once("status: ")?;
        Some(rest.split(',').next().unwrap_or(rest).trim().to_owned())
    }) else {
        let msg = stdout
            .lines()
            .map(|l| l.trim_start_matches(';').trim())
            .find(|l| !l.is_empty())
            .unwrap_or("no answer from the DNS resolver");
        return (false, Some(format!("lookup error: {msg}")));
    };
    match status.as_str() {
        "NXDOMAIN" => (false, None),
        "NOERROR" => {
            let answers: Vec<&str> = stdout
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with(';'))
                .filter_map(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    (f.len() >= 5 && f[3] == "A").then(|| f[4])
                })
                .collect();
            if answers.is_empty() {
                return (false, None);
            }
            if let Some(code) = answers.iter().find(|a| a.starts_with("127.255.255.")) {
                return (
                    false,
                    Some(format!(
                        "lookup error: the list refused the query ({code}); it does not answer queries sent through public DNS resolvers"
                    )),
                );
            }
            if answers.iter().all(|a| a.starts_with("127.")) {
                (true, Some(answers.join(", ")))
            } else {
                (
                    false,
                    Some(format!(
                        "lookup error: unexpected answer {} (the DNS resolver may be rewriting lookups)",
                        answers.join(", ")
                    )),
                )
            }
        }
        other => (false, Some(format!("lookup error: {other}"))),
    }
}

/// True when the result is a failed lookup rather than a real answer.
#[must_use]
pub fn lookup_failed(result: &RblListResult) -> bool {
    !result.listed
        && result
            .detail
            .as_deref()
            .is_some_and(|d| d.starts_with("lookup error"))
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Check a single IP address against all configured RBL providers.
///
/// All providers are queried in parallel using a [`tokio::task::JoinSet`].
/// Returns a `Vec<RblListResult>` with one entry per provider.
pub async fn check_ip(ip: &str) -> Result<Vec<RblListResult>, AppError> {
    // IPv4 and IPv6; an IPv6 address is asked only of lists that cover it.
    let reversed = reverse_ip_any(ip)?;

    // Spawn all lookups in parallel via JoinSet.
    let mut join_set = tokio::task::JoinSet::new();
    for provider in providers_for(ip) {
        let rev = reversed.clone();
        let prov = provider.zone.to_owned();
        join_set.spawn(async move { check_single_rbl(&rev, &prov).await });
    }

    // Collect results as they complete.
    let mut results = Vec::with_capacity(RBL_PROVIDERS.len());
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(rbl_result) => results.push(rbl_result),
            Err(e) => {
                tracing::warn!(error = %e, "RBL check task panicked");
            }
        }
    }
    results.sort_by(|a, b| a.provider.cmp(&b.provider));

    Ok(results)
}

/// Run a full RBL check for an IP, persist the results, and alert the owner
/// when the IP becomes listed (or listed on more lists) or is cleared.
///
/// The alert is driven by the change since the previous stored check, so a
/// listing that persists across checks is reported once, not every round.
pub async fn run_check(db: &PgPool, ip: &str) -> Result<RblCheck, AppError> {
    let previous = get_latest(db, ip).await?;
    let results = check_ip_any(ip).await?;
    let record = store_check(db, ip, &results).await?;

    let previous_listed = previous
        .as_ref()
        .map(|p| crate::services::rbl_alerts::listed_providers(&p.listings));
    if let Some(change) =
        crate::services::rbl_alerts::change_since(previous_listed.as_ref(), &results)
    {
        crate::services::rbl_alerts::raise_or_log(
            db,
            ip,
            &change,
            "rbl_checker",
            serde_json::json!({ "check_id": record.id, "total_lists": record.total_lists }),
        )
        .await;
    }

    Ok(record)
}

/// Persist one check's results to `rbl_checks`.
async fn store_check(
    db: &PgPool,
    ip: &str,
    results: &[RblListResult],
) -> Result<RblCheck, AppError> {

    let total_lists = results.len() as i32;
    let listed_count = results.iter().filter(|r| r.listed).count() as i32;

    let listings_json =
        serde_json::to_value(results).unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));

    let record = sqlx::query_as::<_, RblCheck>(
        r#"
        INSERT INTO rbl_checks
            (ip_address, total_lists, listed_count, listings, checked_at)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING *
        "#,
    )
    .bind(ip)
    .bind(total_lists)
    .bind(listed_count)
    .bind(&listings_json)
    .bind(Utc::now())
    .fetch_one(db)
    .await?;

    Ok(record)
}

/// Get the latest RBL check for a specific IP address.
pub async fn get_latest(db: &PgPool, ip: &str) -> Result<Option<RblCheck>, AppError> {
    ip.parse::<std::net::IpAddr>().map_err(|_| AppError::Validation(format!("'{ip}' is not an IP address")))?;

    let check = sqlx::query_as::<_, RblCheck>(
        r#"
        SELECT * FROM rbl_checks
        WHERE ip_address = $1
        ORDER BY checked_at DESC
        LIMIT 1
        "#,
    )
    .bind(ip)
    .fetch_optional(db)
    .await?;

    Ok(check)
}

/// List recent RBL checks, most recent first.
pub async fn list_checks(db: &PgPool, limit: i64) -> Result<Vec<RblCheck>, AppError> {
    let limit = limit.clamp(1, 200);

    let checks = sqlx::query_as::<_, RblCheck>(
        r#"
        SELECT * FROM rbl_checks
        ORDER BY checked_at DESC
        LIMIT $1
        "#,
    )
    .bind(limit)
    .fetch_all(db)
    .await?;

    Ok(checks)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const HDR: &str = ";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: ";

    #[test]
    fn dig_answers_are_classified() {
        let listed = format!(
            "{HDR}NOERROR, id: 1\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1\n\n\
             2.0.0.127.zen.spamhaus.org. 60 IN A 127.0.0.2\n\
             2.0.0.127.zen.spamhaus.org. 60 IN A 127.0.0.10\n"
        );
        assert_eq!(interpret_dig(&listed), (true, Some("127.0.0.2, 127.0.0.10".to_owned())));
        assert_eq!(interpret_dig(&format!("{HDR}NXDOMAIN, id: 2\n")), (false, None));
        assert_eq!(interpret_dig(&format!("{HDR}NOERROR, id: 3\n")), (false, None));

        // Spamhaus refusing a query from a public resolver is not a listing.
        let refused = format!("{HDR}NOERROR, id: 4\n\nx.zen.spamhaus.org. 60 IN A 127.255.255.254\n");
        let (l, d) = interpret_dig(&refused);
        assert!(!l);
        assert!(d.unwrap().starts_with("lookup error: the list refused the query (127.255.255.254)"));
        // A resolver that rewrites NXDOMAIN to an ad server.
        let rewritten = format!("{HDR}NOERROR, id: 5\n\nx.bl.spamcop.net. 60 IN A 93.184.216.34\n");
        assert!(interpret_dig(&rewritten).1.unwrap().contains("unexpected answer"));
        assert_eq!(
            interpret_dig(&format!("{HDR}SERVFAIL, id: 6\n")).1.as_deref(),
            Some("lookup error: SERVFAIL")
        );

        // No resolver reachable: a failed lookup, never "clean".
        let (l, d) = interpret_dig(";; communications error to 127.0.0.1#53: timed out\n;; no servers could be reached\n");
        assert!(!l);
        assert_eq!(d.as_deref(), Some("lookup error: communications error to 127.0.0.1#53: timed out"));
        let timed_out = RblListResult {
            provider: "bl.spamcop.net".to_owned(),
            listed: false,
            detail: interpret_dig("").1,
        };
        assert!(lookup_failed(&timed_out));
        let clean = RblListResult { provider: "x".to_owned(), listed: false, detail: None };
        assert!(!lookup_failed(&clean));
    }

    #[test]
    fn resolver_reachability() {
        assert!(has_status(&format!("{HDR}NXDOMAIN, id: 1\n")));
        assert!(!has_status(";; communications error to 127.0.0.1#53: connection refused\n;; no servers could be reached\n"));
    }

    #[test]
    fn provider_list() {
        // SORBS shut down in 2024; the CBL is inside Spamhaus XBL (zen).
        assert!(RBL_PROVIDERS.iter().all(|p| !p.zone.contains("sorbs") && p.zone != "cbl.abuseat.org"));
        assert!(RBL_PROVIDERS.iter().any(|p| p.zone == "zen.spamhaus.org"));
        // IPv6 addresses only go to lists that cover IPv6.
        let v6: Vec<&str> = providers_for("2001:db8::1").map(|p| p.zone).collect();
        assert_eq!(v6, ["zen.spamhaus.org"]);
        assert_eq!(providers_for("1.2.3.4").count(), RBL_PROVIDERS.len());
    }

    #[test]
    fn validate_valid_ipv4() {
        assert!(validate_ipv4("1.2.3.4").is_ok());
        assert!(validate_ipv4("192.168.1.1").is_ok());
        assert!(validate_ipv4("10.0.0.1").is_ok());
        assert!(validate_ipv4("255.255.255.255").is_ok());
    }

    #[test]
    fn validate_invalid_ipv4() {
        assert!(validate_ipv4("").is_err());
        assert!(validate_ipv4("not.an.ip").is_err());
        assert!(validate_ipv4("1.2.3").is_err());
        assert!(validate_ipv4("1.2.3.4.5").is_err());
        assert!(validate_ipv4("256.1.1.1").is_err());
        assert!(validate_ipv4("1.2.3.4; rm -rf /").is_err());
        assert!(validate_ipv4("::1").is_err());
    }

    #[test]
    fn reverse_ipv4() {
        assert_eq!(reverse_ip("1.2.3.4"), "4.3.2.1");
        assert_eq!(reverse_ip("192.168.1.100"), "100.1.168.192");
    }

    #[test]
    fn reverse_ip_single_octet_values() {
        assert_eq!(reverse_ip("10.0.0.1"), "1.0.0.10");
    }

    #[test]
    fn reverse_ipv6_full() {
        let result = reverse_ipv6("2001:0db8:0000:0000:0000:0000:0000:0001").unwrap();
        assert_eq!(
            result,
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2"
        );
    }

    #[test]
    fn reverse_ipv6_compressed() {
        let result = reverse_ipv6("2001:db8::1").unwrap();
        assert_eq!(
            result,
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2"
        );
    }

    #[test]
    fn reverse_ipv6_invalid() {
        assert!(reverse_ipv6("not:an:ipv6").is_err());
    }

    #[test]
    fn reverse_ip_any_v4() {
        assert_eq!(reverse_ip_any("1.2.3.4").unwrap(), "4.3.2.1");
    }

    #[test]
    fn reverse_ip_any_v6() {
        let result = reverse_ip_any("::1").unwrap();
        assert!(result.ends_with("0.0.0.0"));
        assert!(result.starts_with("1.0.0.0"));
    }

    #[test]
    fn every_provider_has_a_removal_page() {
        for p in RBL_PROVIDERS {
            assert!(delist_url(p.zone).is_some_and(|u| u.starts_with("https://")), "{}", p.zone);
        }
        assert_eq!(delist_url("example.org"), None);
    }

    #[test]
    fn only_public_addresses_can_be_looked_up() {
        for public in ["8.8.8.8", "203.0.114.5", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert!(is_public_ip(public.parse().unwrap()), "{public}");
        }
        for private in [
            "10.1.2.3", "192.168.1.1", "172.16.0.1", "127.0.0.1", "100.64.0.1", "169.254.1.1",
            "192.0.2.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "fe80::1", "fd00::1",
            "2001:db8::1", "::ffff:10.0.0.1",
        ] {
            assert!(!is_public_ip(private.parse().unwrap()), "{private}");
        }
    }

    #[test]
    fn summary_does_not_count_failed_lookups_as_checked() {
        let r = |listed: bool, detail: Option<&str>| RblListResult {
            provider: "x".to_owned(),
            listed,
            detail: detail.map(str::to_owned),
        };
        let results = [r(true, Some("127.0.0.2")), r(false, None), r(false, Some("lookup error: timeout"))];
        assert_eq!(summarize(&results), (1, 2));
    }
}
