//! PowerDNS REST API client for zone and record management.

use serde::{Deserialize, Serialize};

use crate::config::DnsConfig;
use crate::error::AppError;

/// A single RRset entry for PowerDNS PATCH requests.
#[derive(Debug, Serialize)]
struct RRSet {
    name: String,
    #[serde(rename = "type")]
    rrtype: String,
    ttl: u32,
    changetype: String,
    records: Vec<Record>,
}

#[derive(Debug, Serialize)]
struct Record {
    content: String,
    disabled: bool,
}

/// Zone creation payload.
#[derive(Debug, Serialize)]
struct CreateZonePayload {
    name: String,
    kind: String,
    nameservers: Vec<String>,
    rrsets: Vec<RRSet>,
}

/// Response from PowerDNS zone creation/query.
#[derive(Debug, Deserialize)]
pub struct ZoneInfo {
    pub name: Option<String>,
    pub kind: Option<String>,
    pub serial: Option<u64>,
    pub dnssec: Option<bool>,
}

/// DNSSEC crypto key info.
#[derive(Debug, Deserialize)]
pub struct CryptoKey {
    pub id: Option<u64>,
    pub keytype: Option<String>,
    pub active: Option<bool>,
    pub published: Option<bool>,
    pub dnskey: Option<String>,
    pub ds: Option<Vec<String>>,
}

/// Patch payload wrapper.
#[derive(Debug, Serialize)]
struct PatchPayload {
    rrsets: Vec<RRSet>,
}

fn base_url(dns_config: &DnsConfig) -> String {
    format!(
        "{}/api/v1/servers/localhost",
        dns_config.powerdns_api_url.trim_end_matches('/')
    )
}

/// Ensure a domain name ends with a dot (FQDN).
fn fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    }
}

/// Create a DNS zone in PowerDNS with default records.
pub async fn create_zone(
    client: &reqwest::Client,
    dns_config: &DnsConfig,
    domain: &str,
) -> Result<bool, AppError> {
    let zone_name = fqdn(domain);
    let url = format!("{}/zones", base_url(dns_config));

    let ns_fqdns: Vec<String> = dns_config.nameservers.iter().map(|ns| fqdn(ns)).collect();

    // Build default rrsets
    let mut rrsets = vec![];

    // A record pointing to server
    rrsets.push(RRSet {
        name: zone_name.clone(),
        rrtype: "A".to_owned(),
        ttl: 3600,
        changetype: "REPLACE".to_owned(),
        records: vec![Record {
            content: crate::services::public_ip::record_ipv4(dns_config),
            disabled: false,
        }],
    });

    // AAAA record if IPv6 configured
    if let Some(ref ipv6) = dns_config.server_ipv6 {
        rrsets.push(RRSet {
            name: zone_name.clone(),
            rrtype: "AAAA".to_owned(),
            ttl: 3600,
            changetype: "REPLACE".to_owned(),
            records: vec![Record {
                content: ipv6.clone(),
                disabled: false,
            }],
        });
    }

    // www CNAME
    rrsets.push(RRSet {
        name: format!("www.{zone_name}"),
        rrtype: "CNAME".to_owned(),
        ttl: 3600,
        changetype: "REPLACE".to_owned(),
        records: vec![Record {
            content: zone_name.clone(),
            disabled: false,
        }],
    });

    let payload = CreateZonePayload {
        name: zone_name,
        kind: "Native".to_owned(),
        nameservers: ns_fqdns,
        rrsets,
    };

    let resp = client
        .post(&url)
        .header("X-API-Key", &dns_config.powerdns_api_key)
        .json(&payload)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("PowerDNS API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        // 409 = the zone already exists: reported to the caller (false),
        // which decides whether it may adopt it.
        if status.as_u16() == 409 {
            tracing::warn!(domain, "DNS zone already exists");
            return Ok(false);
        }
        return Err(AppError::Internal(format!(
            "PowerDNS create zone failed ({status}): {body}"
        )));
    }

    Ok(true)
}

/// Whether PowerDNS already has a zone named exactly `domain`.
pub async fn zone_exists(client: &reqwest::Client, dns_config: &DnsConfig, domain: &str) -> Result<bool, AppError> {
    let url = format!("{}/zones/{}", base_url(dns_config), fqdn(domain));
    let resp = client
        .get(&url)
        .header("X-API-Key", &dns_config.powerdns_api_key)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("PowerDNS API request failed: {e}")))?;
    match resp.status().as_u16() {
        200 => Ok(true),
        404 | 422 => Ok(false),
        s => Err(AppError::Internal(format!("PowerDNS zone lookup failed (HTTP {s})"))),
    }
}

/// Delete a DNS zone from PowerDNS.
pub async fn delete_zone(
    client: &reqwest::Client,
    dns_config: &DnsConfig,
    domain: &str,
) -> Result<(), AppError> {
    let zone_name = fqdn(domain);
    let url = format!("{}/zones/{zone_name}", base_url(dns_config));

    let resp = client
        .delete(&url)
        .header("X-API-Key", &dns_config.powerdns_api_key)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("PowerDNS API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        // 404 = zone doesn't exist, treat as success
        if status.as_u16() == 404 {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "PowerDNS delete zone failed ({status}): {body}"
        )));
    }

    Ok(())
}

/// Get zone info from PowerDNS.
pub async fn get_zone(
    client: &reqwest::Client,
    dns_config: &DnsConfig,
    domain: &str,
) -> Result<ZoneInfo, AppError> {
    let zone_name = fqdn(domain);
    let url = format!("{}/zones/{zone_name}", base_url(dns_config));

    let resp = client
        .get(&url)
        .header("X-API-Key", &dns_config.powerdns_api_key)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("PowerDNS API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "PowerDNS get zone failed ({status}): {body}"
        )));
    }

    resp.json::<ZoneInfo>()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to parse PowerDNS zone response: {e}")))
}


/// One member of an RRset as the panel stores it, before PowerDNS formatting.
#[derive(Debug, Clone)]
pub struct RrsetMember {
    pub content: String,
    pub priority: Option<i32>,
}

impl RrsetMember {
    #[must_use]
    pub fn new(content: impl Into<String>, priority: Option<i32>) -> Self {
        Self {
            content: content.into(),
            priority,
        }
    }
}

/// Resolve a relative record name against its zone.
fn record_fqdn(name: &str, zone_name: &str) -> String {
    if name == "@" || name.is_empty() {
        zone_name.to_owned()
    } else if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.{zone_name}")
    }
}

/// Format one record's content the way PowerDNS expects it for `record_type`.
fn format_content(record_type: &str, content: &str, priority: Option<i32>) -> String {
    match record_type {
        // PowerDNS rejects non-FQDN targets (HTTP 422); the panel's own
        // `mail.<apex>` seed and every user MX were silently dropped.
        "MX" => format!("{} {}", priority.unwrap_or(10), fqdn(content.trim())),
        "SRV" => {
            // "priority weight port target" — make the target an FQDN.
            let mut parts: Vec<String> = content.split_whitespace().map(str::to_owned).collect();
            if let Some(last) = parts.last_mut() {
                *last = fqdn(last);
            }
            parts.join(" ")
        }
        // Ensure TXT records are quoted.
        "TXT" => {
            if content.starts_with('"') {
                content.to_owned()
            } else {
                format!("\"{content}\"")
            }
        }
        "CNAME" | "NS" => fqdn(content),
        _ => content.to_owned(),
    }
}

/// Replace the **whole** RRset at (zone, name, type) with `members`.
///
/// PowerDNS PATCH semantics are per-RRset, never per-record: a `REPLACE`
/// carrying a single record silently drops every other record of the same
/// name+type (a second MX, a second TXT at the apex, …) and a `DELETE` removes
/// the entire set. Callers must therefore always send the panel's complete view
/// of the RRset — see `services::dns::sync_rrset`, which builds it from the
/// `dns_records` rows. An empty `members` means "nothing left at this name" and
/// is sent as a `DELETE`.
pub async fn upsert_rrset(
    client: &reqwest::Client,
    dns_config: &DnsConfig,
    domain: &str,
    name: &str,
    record_type: &str,
    ttl: u32,
    members: &[RrsetMember],
) -> Result<(), AppError> {
    let zone_name = fqdn(domain);
    let record_name = record_fqdn(name, &zone_name);
    let url = format!("{}/zones/{zone_name}", base_url(dns_config));

    // Duplicate contents inside one RRset are rejected by PowerDNS (422).
    let mut seen = std::collections::HashSet::new();
    let mut records = Vec::with_capacity(members.len());
    for member in members {
        let content = format_content(record_type, &member.content, member.priority);
        if seen.insert(content.clone()) {
            records.push(Record {
                content,
                disabled: false,
            });
        }
    }

    let (changetype, ttl) = if records.is_empty() {
        ("DELETE", 0)
    } else {
        ("REPLACE", if ttl == 0 { 3600 } else { ttl })
    };

    let payload = PatchPayload {
        rrsets: vec![RRSet {
            name: record_name,
            rrtype: record_type.to_owned(),
            ttl,
            changetype: changetype.to_owned(),
            records,
        }],
    };

    let resp = client
        .patch(&url)
        .header("X-API-Key", &dns_config.powerdns_api_key)
        .json(&payload)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("PowerDNS API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status.as_u16() == 404 {
            // No local zone of that name (dns::sync_rrset decides whether
            // that matters).
            return Err(AppError::NotFoundMsg(format!("PowerDNS has no zone {domain}")));
        }
        return Err(AppError::Internal(format!(
            "PowerDNS {changetype} rrset failed ({status}): {body}"
        )));
    }

    Ok(())
}

/// Upsert a single-record RRset in a PowerDNS zone.
///
/// Only safe where the panel guarantees the name+type holds exactly one record
/// (zone seeds, DDNS A records). Anything driven by user-editable `dns_records`
/// rows must go through `services::dns::sync_rrset` instead, or the other
/// records of the same RRset are dropped.
pub async fn upsert_records(
    client: &reqwest::Client,
    dns_config: &DnsConfig,
    domain: &str,
    name: &str,
    record_type: &str,
    content: &str,
    ttl: u32,
    priority: Option<i32>,
) -> Result<(), AppError> {
    upsert_rrset(
        client,
        dns_config,
        domain,
        name,
        record_type,
        ttl,
        &[RrsetMember::new(content, priority)],
    )
    .await
}

/// Delete the whole RRset at (zone, name, type) from a PowerDNS zone.
pub async fn delete_records(
    client: &reqwest::Client,
    dns_config: &DnsConfig,
    domain: &str,
    name: &str,
    record_type: &str,
) -> Result<(), AppError> {
    upsert_rrset(client, dns_config, domain, name, record_type, 0, &[]).await
}

/// Enable DNSSEC on a zone.
pub async fn enable_dnssec(
    client: &reqwest::Client,
    dns_config: &DnsConfig,
    domain: &str,
) -> Result<(), AppError> {
    let zone_name = fqdn(domain);
    let url = format!("{}/zones/{zone_name}/cryptokeys", base_url(dns_config));

    let payload = serde_json::json!({
        "keytype": "ksk",
        "active": true,
        "algorithm": "ECDSAP256SHA256",
    });

    let resp = client
        .post(&url)
        .header("X-API-Key", &dns_config.powerdns_api_key)
        .json(&payload)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("PowerDNS API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "PowerDNS enable DNSSEC failed ({status}): {body}"
        )));
    }

    Ok(())
}

/// Get DNSSEC crypto keys for a zone.
pub async fn get_cryptokeys(
    client: &reqwest::Client,
    dns_config: &DnsConfig,
    domain: &str,
) -> Result<Vec<CryptoKey>, AppError> {
    let zone_name = fqdn(domain);
    let url = format!("{}/zones/{zone_name}/cryptokeys", base_url(dns_config));

    let resp = client
        .get(&url)
        .header("X-API-Key", &dns_config.powerdns_api_key)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("PowerDNS API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "PowerDNS get cryptokeys failed ({status}): {body}"
        )));
    }

    resp.json::<Vec<CryptoKey>>()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to parse cryptokeys response: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_names_resolve_against_the_zone() {
        assert_eq!(record_fqdn("@", "example.com."), "example.com.");
        assert_eq!(record_fqdn("", "example.com."), "example.com.");
        assert_eq!(record_fqdn("www", "example.com."), "www.example.com.");
        assert_eq!(
            record_fqdn("www.example.com.", "example.com."),
            "www.example.com."
        );
    }

    #[test]
    fn content_is_formatted_per_record_type() {
        assert_eq!(
            format_content("MX", "mail.example.com", Some(20)),
            "20 mail.example.com."
        );
        assert_eq!(
            format_content("MX", "mail.example.com", None),
            "10 mail.example.com."
        );
        assert_eq!(
            format_content("CNAME", "target.example.com", None),
            "target.example.com."
        );
        assert_eq!(
            format_content("TXT", "v=spf1 -all", None),
            "\"v=spf1 -all\""
        );
        // Already-quoted TXT content is not double-quoted.
        assert_eq!(
            format_content("TXT", "\"v=spf1 -all\"", None),
            "\"v=spf1 -all\""
        );
        assert_eq!(format_content("A", "203.0.113.10", None), "203.0.113.10");
    }
}
