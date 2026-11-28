//! The IPv4 address DNS records give for this server.
//!
//! Normally that is `[dns] server_ipv4`. A server behind NAT (home, office)
//! only knows its private address, so records built from it point the world
//! at 192.168.x.x. Found 2026-10-11 on a home Solo VM: a new domain's A
//! record was 192.168.1.55.
//!
//! When `server_ipv4` is private, records use the public address instead:
//! the admin's override (`public_ipv4_override`) if set, otherwise the
//! address this server's traffic leaves from, re-detected every five
//! minutes. When it changes, the A and SPF records still carrying the old
//! address (or the private one) are rewritten in the panel, PowerDNS and
//! Cloudflare.

use std::sync::{LazyLock, RwLock};
use std::time::Duration;

use sqlx::PgPool;

use crate::config::DnsConfig;

/// `panel_settings` key: the public address records currently use.
pub const SETTING_PUBLIC: &str = "public_ipv4";
/// `panel_settings` key: an address the admin set by hand.
pub const SETTING_OVERRIDE: &str = "public_ipv4_override";

static PUBLIC_IPV4: LazyLock<RwLock<Option<String>>> = LazyLock::new(|| RwLock::new(None));

/// The IPv4 address for this server's DNS records.
pub fn record_ipv4(dns: &DnsConfig) -> String {
    if is_private_ipv4(&dns.server_ipv4) {
        if let Some(public) = PUBLIC_IPV4.read().ok().and_then(|g| g.clone()) {
            return public;
        }
    }
    dns.server_ipv4.trim().to_owned()
}

/// Whether `ip` is an address the internet cannot reach (RFC 1918, CGNAT,
/// loopback, link-local).
pub fn is_private_ipv4(ip: &str) -> bool {
    match ip.trim().parse::<std::net::Ipv4Addr>() {
        Ok(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        Err(_) => false,
    }
}

/// What the Settings page shows.
#[derive(Debug, serde::Serialize)]
pub struct Status {
    pub server_ipv4: String,
    pub behind_nat: bool,
    /// The address records use now.
    pub record_ipv4: String,
    pub override_ipv4: Option<String>,
    /// Behind NAT: public sending addresses configured on this server (Email
    /// IP pool) that carry all mail in and out instead of the router's address.
    pub mail_addresses: Vec<String>,
}

pub async fn status(db: &PgPool, dns: &DnsConfig) -> Status {
    Status {
        server_ipv4: dns.server_ipv4.trim().to_owned(),
        behind_nat: is_private_ipv4(&dns.server_ipv4),
        record_ipv4: record_ipv4(dns),
        override_ipv4: setting(db, SETTING_OVERRIDE).await,
        mail_addresses: nat_mail_addresses(db, dns).await,
    }
}


async fn nat_mail_addresses(_db: &PgPool, _dns: &DnsConfig) -> Vec<String> {
    Vec::new()
}

/// Store (or with `None`, clear) the admin's override, then apply it.
pub async fn set_override(
    db: &PgPool,
    dns: &DnsConfig,
    client: &reqwest::Client,
    encryption_key: Option<&[u8; 32]>,
    ip: Option<&str>,
) -> Result<(), crate::error::AppError> {
    match ip.map(str::trim).filter(|ip| !ip.is_empty()) {
        Some(ip) => {
            let valid = ip.parse::<std::net::Ipv4Addr>().is_ok() && !is_private_ipv4(ip);
            if !valid {
                return Err(crate::error::AppError::Validation(format!(
                    "{ip} is not a public IPv4 address"
                )));
            }
            save_setting(db, SETTING_OVERRIDE, ip).await?;
        }
        None => {
            sqlx::query("DELETE FROM panel_settings WHERE key = $1")
                .bind(SETTING_OVERRIDE)
                .execute(db)
                .await?;
        }
    }
    refresh(db, dns, client, encryption_key).await;
    Ok(())
}

/// Load the stored public address, so records built at startup use it
/// before the first detection round has run.
pub async fn load(db: &PgPool, dns: &DnsConfig) {
    if is_private_ipv4(&dns.server_ipv4) {
        if let Some(stored) = setting(db, SETTING_PUBLIC).await {
            set_cache(Some(stored));
        }
    }
}

/// Load the stored public address, then keep it current.
pub async fn run(
    db: PgPool,
    dns: DnsConfig,
    client: reqwest::Client,
    encryption_key: Option<[u8; 32]>,
) {
    if !is_private_ipv4(&dns.server_ipv4) {
        return;
    }
    load(&db, &dns).await;
    loop {
        refresh(&db, &dns, &client, encryption_key.as_ref()).await;
        tokio::time::sleep(Duration::from_secs(300)).await;
    }
}

/// Work out the public address and, when it changed, rewrite the records
/// that still carry an old one.
pub async fn refresh(
    db: &PgPool,
    dns: &DnsConfig,
    client: &reqwest::Client,
    encryption_key: Option<&[u8; 32]>,
) {
    if !is_private_ipv4(&dns.server_ipv4) {
        set_cache(None);
        return;
    }
    // The admin's own value first. Then a public address that is ON one of
    // this machine's interfaces (a routed address, a WireGuard hub address):
    // that one is this server for certain. Only then the address outbound
    // traffic leaves from — on such a machine that can be another address
    // altogether, which no name points to and which forwards nothing here.
    let wanted = match setting(db, SETTING_OVERRIDE).await {
        Some(ip) => Some(ip),
        None => match crate::services::local_addrs::public_ipv4_on_an_interface().await {
            Some(ip) => Some(ip),
            None => detect_public_ipv4(client).await,
        },
    };
    let Some(wanted) = wanted else {
        tracing::debug!("public IPv4 not detected this round; keeping the current one");
        return;
    };
    let stored = setting(db, SETTING_PUBLIC).await;
    set_cache(Some(wanted.clone()));
    if stored.as_deref() == Some(wanted.as_str()) {
        return;
    }

    // Records built before this existed carry the private address; records
    // built since carry the previous public one.
    let mut old: Vec<String> = vec![dns.server_ipv4.trim().to_owned()];
    old.extend(stored.clone());
    let mut failed = 0;
    for from in old.iter().filter(|from| **from != wanted) {
        match crate::tasks::ddns_checker::rewrite_address_records(
            db,
            client,
            Some(dns),
            from,
            &wanted,
            encryption_key,
        )
        .await
        {
            Ok((updated, f)) => {
                failed += f;
                if updated > 0 {
                    tracing::info!(from, to = %wanted, updated, "DNS records moved to the public address");
                }
            }
            Err(e) => {
                failed += 1;
                tracing::warn!(error = %e, from, "rewriting DNS records failed");
            }
        }
    }
    // Rows that failed keep the old address and are retried next round,
    // because the stored address only moves once everything is through.
    if failed == 0 {
        if let Err(e) = save_setting(db, SETTING_PUBLIC, &wanted).await {
            tracing::warn!(error = %e, "could not store the public IPv4");
        }
        tracing::info!(previous = ?stored, public = %wanted, "public IPv4 for DNS records");
    }
}

fn set_cache(ip: Option<String>) {
    if let Ok(mut guard) = PUBLIC_IPV4.write() {
        *guard = ip;
    }
}

async fn setting(db: &PgPool, key: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = $1")
        .bind(key)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

async fn save_setting(db: &PgPool, key: &str, value: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'dns', NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(key)
    .bind(value)
    .execute(db)
    .await?;
    Ok(())
}

/// The IPv4 address this server's traffic leaves from: OpenDNS first, then
/// ipify. Anything that is not a public IPv4 address is ignored.
async fn detect_public_ipv4(client: &reqwest::Client) -> Option<String> {
    let from_dns = tokio::process::Command::new("dig")
        .args(["+short", "+time=3", "+tries=1", "A", "myip.opendns.com", "@resolver1.opendns.com"])
        .output()
        .await
        .ok()
        .and_then(|out| String::from_utf8_lossy(&out.stdout).lines().next().map(|l| l.trim().to_owned()));
    let candidate = match from_dns {
        Some(ip) if !ip.is_empty() => Some(ip),
        _ => match client
            .get("https://api.ipify.org")
            .timeout(Duration::from_secs(10))
            .send()
            .await
        {
            Ok(resp) => resp.text().await.ok().map(|t| t.trim().to_owned()),
            Err(_) => None,
        },
    }?;
    (candidate.parse::<std::net::Ipv4Addr>().is_ok() && !is_private_ipv4(&candidate)).then_some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ranges() {
        assert!(is_private_ipv4("192.168.1.55"));
        assert!(is_private_ipv4("10.0.0.5"));
        assert!(is_private_ipv4("100.100.1.1"));
        assert!(!is_private_ipv4("203.0.113.27"));
        assert!(!is_private_ipv4("not an ip"));
    }
}
