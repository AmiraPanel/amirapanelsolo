//! DDNS checker -- detects server IP changes and auto-updates DNS records.
//!
//! Runs periodically (configurable interval, default 300s). When a public IP
//! change is detected, updates all matching A/AAAA records in the panel DB,
//! PowerDNS, and any Cloudflare-enabled domains.

use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;

/// Row type for DDNS config.
#[derive(Debug, sqlx::FromRow)]
struct DdnsRow {
    id: Uuid,
    enabled: bool,
    check_interval: i32,
    last_known_ipv4: Option<String>,
    provider: String,
}

/// Row type for DNS records that need updating.
#[derive(Debug, sqlx::FromRow)]
struct DnsRecordRow {
    id: Uuid,
    /// NULL for infrastructure records (ns1/panel/mail seeded at setup),
    /// which are the ones that most need updating on an IP change.
    domain_id: Option<Uuid>,
    server_zone: Option<String>,
    name: String,
    record_type: String,
    content: String,
    ttl: Option<i32>,
    cf_record_id: Option<String>,
    cf_proxied: bool,
}

/// Row type for domain name lookup.
#[derive(Debug, sqlx::FromRow)]
struct DomainRow {
    domain: String,
}

/// Main task loop.
pub async fn run(db: PgPool, default_interval: u64, encryption_key: Option<[u8; 32]>) {
    tracing::info!("DDNS checker started");

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(2)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    loop {
        // Read config from DB each cycle (allows runtime changes).
        let config = match sqlx::query_as::<_, DdnsRow>("SELECT * FROM ddns_config LIMIT 1")
            .fetch_optional(&db)
            .await
        {
            Ok(Some(c)) if c.enabled => c,
            Ok(_) => {
                tokio::time::sleep(Duration::from_secs(default_interval)).await;
                continue;
            }
            Err(e) => {
                tracing::warn!(error = %e, "DDNS: failed to read config");
                tokio::time::sleep(Duration::from_secs(default_interval)).await;
                continue;
            }
        };

        let interval = (config.check_interval.clamp(60, 3600) as u64).max(60);
        tokio::time::sleep(Duration::from_secs(interval)).await;

        // Detect current public IP.
        let current_ipv4 = match detect_public_ip(&client, &config.provider).await {
            Ok(ip) => ip,
            Err(e) => {
                tracing::warn!(error = %e, "DDNS IP detection failed");
                // Update last_check_at anyway.
                let _ = sqlx::query(
                    "UPDATE ddns_config SET last_check_at = NOW(), updated_at = NOW() WHERE id = $1",
                )
                .bind(config.id)
                .execute(&db)
                .await;
                continue;
            }
        };

        // Update last_check_at.
        let _ = sqlx::query(
            "UPDATE ddns_config SET last_check_at = NOW(), updated_at = NOW() WHERE id = $1",
        )
        .bind(config.id)
        .execute(&db)
        .await;

        // Compare with last known.
        if config.last_known_ipv4.as_deref() == Some(&current_ipv4) {
            continue;
        }

        tracing::info!(
            old = ?config.last_known_ipv4,
            new = %current_ipv4,
            "DDNS: IP change detected"
        );

        // Handle IP change.
        if let Err(e) = handle_ip_change(
            &db,
            &client,
            &config,
            &current_ipv4,
            encryption_key.as_ref(),
        )
        .await
        {
            tracing::error!(error = %e, "DDNS update failed");
        }
    }
}

/// Detect public IPv4 address using the configured provider.
async fn detect_public_ip(
    client: &reqwest::Client,
    provider: &str,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let url = match provider {
        "ifconfig" => "https://ifconfig.me/ip",
        "icanhazip" => "https://icanhazip.com",
        _ => "https://api.ipify.org", // default: ipify
    };

    let resp = client.get(url).send().await?;
    let body = resp.text().await?;
    let ip = body.trim().to_owned();

    // Basic validation.
    if ip.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(format!("Invalid IPv4 response from {provider}: '{ip}'").into());
    }

    Ok(ip)
}

/// Handle an IP change: update all matching records.
async fn handle_ip_change(
    db: &PgPool,
    client: &reqwest::Client,
    config: &DdnsRow,
    new_ip: &str,
    encryption_key: Option<&[u8; 32]>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let old_ip = config.last_known_ipv4.as_deref().unwrap_or("");

    // First observation: there is nothing to rewrite, so the IP is recorded
    // straight away and becomes the baseline for the next change.
    if old_ip.is_empty() {
        persist_current_ip(db, config.id, new_ip).await?;
        tracing::info!(new_ip, "DDNS: initial IP recorded, no records to update");
        return Ok(());
    }

    let (updated, failed) =
        rewrite_address_records(db, client, None, old_ip, new_ip, encryption_key).await?;
    tracing::info!(updated, failed, old_ip, new_ip, "DDNS: updated records");

    // Only now is the new IP the panel's known state. Persisting it up front
    // would let a failure part-way through this pass lose the change: the
    // next cycle would compare against the new IP and see no change.
    // Rows that still carry the old IP are re-tried on the next tick.
    if failed == 0 {
        persist_current_ip(db, config.id, new_ip).await?;
    } else {
        tracing::warn!(
            failed,
            "DDNS: keeping the previous last_known_ipv4 so the remaining records are retried"
        );
    }

    Ok(())
}

/// Move every record that carries `old_ip` to `new_ip`: A records whose
/// content is `old_ip`, and `ip4:old_ip` inside SPF TXT records. Each row is
/// updated in the panel DB, its whole RRset re-pushed to PowerDNS, and its
/// Cloudflare copy updated when the domain syncs there. Used by DDNS and by
/// `services::public_ip` (servers behind NAT). Returns (updated, failed).
pub(crate) async fn rewrite_address_records(
    db: &PgPool,
    client: &reqwest::Client,
    dns_config: Option<&crate::config::DnsConfig>,
    old_ip: &str,
    new_ip: &str,
    encryption_key: Option<&[u8; 32]>,
) -> Result<(u32, u32), Box<dyn std::error::Error + Send + Sync>> {
    if old_ip.is_empty() || old_ip == new_ip {
        return Ok((0, 0));
    }
    let loaded;
    let dns_config = match dns_config {
        Some(cfg) => Some(cfg),
        None => {
            loaded = load_dns_config();
            loaded.as_ref()
        }
    };

    let a_records = sqlx::query_as::<_, DnsRecordRow>(
        "UPDATE dns_records SET content = $2, updated_at = NOW() \
         WHERE record_type = 'A' AND content = $1 \
         RETURNING id, domain_id, server_zone, name, record_type, content, ttl, cf_record_id, cf_proxied",
    )
    .bind(old_ip)
    .bind(new_ip)
    .fetch_all(db)
    .await?;
    let spf_pattern = format!("ip4:{}( |$)", old_ip.replace('.', "\\."));
    let spf_records = sqlx::query_as::<_, DnsRecordRow>(
        "UPDATE dns_records SET content = regexp_replace(content, $1, $2, 'g'), updated_at = NOW() \
         WHERE record_type = 'TXT' AND content LIKE 'v=spf1%' AND content ~ $1 \
         RETURNING id, domain_id, server_zone, name, record_type, content, ttl, cf_record_id, cf_proxied",
    )
    .bind(&spf_pattern)
    .bind(format!("ip4:{new_ip}\\1"))
    .fetch_all(db)
    .await?;

    let mut updated = 0u32;
    let mut failed = 0u32;
    let mut pushed = std::collections::HashSet::new();
    for record in a_records.iter().chain(&spf_records) {
        let zone = match record.domain_id {
            Some(did) => {
                match sqlx::query_as::<_, DomainRow>("SELECT domain FROM domains WHERE id = $1")
                    .bind(did)
                    .fetch_optional(db)
                    .await
                {
                    Ok(Some(d)) => d.domain,
                    _ => continue,
                }
            }
            // Infrastructure record: its zone is carried on the row itself.
            None => match record.server_zone.clone() {
                Some(z) => z,
                None => continue,
            },
        };

        if let Some(dns_cfg) = dns_config {
            let key = (zone.clone(), record.domain_id, record.name.clone(), record.record_type.clone());
            if pushed.insert(key) {
                let ttl = record.ttl.unwrap_or(3600).unsigned_abs();
                let pushed_ok = match record.domain_id {
                    None => crate::services::dns::sync_rrset(
                        db,
                        client,
                        dns_cfg,
                        &zone,
                        crate::services::dns::RrsetScope::ServerZone(&zone),
                        &record.name,
                        &record.record_type,
                        ttl,
                        None,
                    )
                    .await,
                    Some(did) => {
                        let (pdns_zone, relative) =
                            crate::services::dns::publish_target(client, dns_cfg, &zone, &record.name).await;
                        if pdns_zone == zone {
                            crate::services::dns::sync_rrset(
                                db,
                                client,
                                dns_cfg,
                                &zone,
                                crate::services::dns::RrsetScope::Domain(did),
                                &record.name,
                                &record.record_type,
                                ttl,
                                None,
                            )
                            .await
                        } else if !crate::services::dns::may_write_parent_zone(
                            db,
                            &zone,
                            &pdns_zone,
                            // No caller here: the grant an admin caller gave
                            // when the records were placed decides.
                            crate::services::dns::parent_zone_grant(db, &zone).await,
                        )
                        .await
                        {
                            // The enclosing zone is not this domain's
                            // owner's (or the admin's): never written here.
                            tracing::warn!(domain = %zone, parent_zone = %pdns_zone, "DDNS: parent zone of another owner left untouched");
                            continue;
                        } else {
                            // A domain inside another zone keeps its records
                            // there, one value per name.
                            crate::services::powerdns::upsert_records(
                                client,
                                dns_cfg,
                                &pdns_zone,
                                &relative,
                                &record.record_type,
                                &record.content,
                                ttl,
                                None,
                            )
                            .await
                        }
                    }
                };
                if let Err(e) = pushed_ok {
                    tracing::warn!(error = %e, zone = %zone, name = %record.name, "PowerDNS update failed");
                    failed += 1;
                }
            }
        }

        if let (Some(enc_key), Some(cf_id), Some(did)) =
            (encryption_key, record.cf_record_id.as_deref(), record.domain_id)
        {
            if let Some((token, cf_zone_id)) = cloudflare_token(db, did, enc_key).await {
                // Only the address changes: the proxy status (and TTL) stay
                // as set in Cloudflare. Re-sending the row's `cf_proxied`
                // turned the proxy off whenever the row was stale.
                let payload = ddns_patch(&record.content);
                match crate::services::cloudflare::patch_dns_record(
                    client, &token, &cf_zone_id, cf_id, &payload,
                )
                .await
                {
                    // Keep the ownership ledger's copy current, so a later
                    // domain-delete cleanup still recognises it.
                    Ok(rec) => {
                        if rec.proxied != record.cf_proxied {
                            if let Err(e) = sqlx::query("UPDATE dns_records SET cf_proxied = $1 WHERE id = $2")
                                .bind(rec.proxied)
                                .bind(record.id)
                                .execute(db)
                                .await
                            {
                                tracing::warn!(error = %e, "could not store Cloudflare's proxy status");
                            }
                        }
                        crate::services::cloudflare_zones::record_written(
                            db,
                            did,
                            &zone,
                            &cf_zone_id,
                            &rec,
                            crate::services::cloudflare_zones::Origin::Keep,
                        )
                        .await;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Cloudflare update failed for record");
                        failed += 1;
                        continue;
                    }
                }
            }
        }
        updated += 1;
    }
    Ok((updated, failed))
}

/// The Cloudflare change for a new server address: the content only.
fn ddns_patch(content: &str) -> crate::models::cloudflare::CfPatchRecord {
    crate::models::cloudflare::CfPatchRecord {
        content: Some(content.to_owned()),
        ..Default::default()
    }
}

/// The Cloudflare token and zone id for a domain that syncs to Cloudflare.
/// Same rules as every other Cloudflare call of a domain
/// (`cloudflare_setup::resolve_cf_credentials`): the server token only for
/// the admin's domains and domains the admin linked (`granted_by_admin`).
async fn cloudflare_token(
    db: &PgPool,
    domain_id: Uuid,
    encryption_key: &[u8; 32],
) -> Option<(String, String)> {
    let c = crate::services::cloudflare_setup::resolve_cf_credentials(db, domain_id, encryption_key).await?;
    Some((c.token, c.zone_id))
}

/// Record `ip` as the panel's last known public address.
async fn persist_current_ip(
    db: &PgPool,
    config_id: Uuid,
    ip: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    sqlx::query(
        "UPDATE ddns_config SET last_known_ipv4 = $2, last_change_at = NOW(), updated_at = NOW() WHERE id = $1",
    )
    .bind(config_id)
    .bind(ip)
    .execute(db)
    .await?;
    Ok(())
}

/// Load DNS config from the TOML file (best-effort).
fn load_dns_config() -> Option<crate::config::DnsConfig> {
    let path = if std::path::Path::new("/opt/amira-solo/config/solo.toml").exists() {
        "/opt/amira-solo/config/solo.toml"
    } else {
        "./config/solo.toml"
    };

    let contents = std::fs::read_to_string(path).ok()?;

    #[derive(serde::Deserialize)]
    struct PartialConfig {
        dns: Option<crate::config::DnsConfig>,
    }

    let config: PartialConfig = toml::from_str(&contents).ok()?;
    config.dns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_change_sends_only_the_content() {
        let body = serde_json::to_value(ddns_patch("198.51.100.7")).unwrap();
        assert_eq!(body, serde_json::json!({ "content": "198.51.100.7" }));
    }
}
