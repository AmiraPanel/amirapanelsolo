//! Cloudflare upkeep (services::cloudflare_tunnel, services::real_ip) — the
//! Solo counterpart of amira-daemon's cloudflare_task:
//!
//! - The trust state the panel uses for client addresses is loaded from the
//!   database at start and every minute (`real_ip::spawn_refresh`).
//! - Cloudflare's published IP ranges are fetched once a day; nginx's
//!   trusted proxy list (/etc/nginx/conf.d/amira-real-ip.conf: Cloudflare's
//!   ranges + loopback while a tunnel is set up) is applied shortly after the
//!   panel starts and kept in step with them, through the root helper and
//!   only when the list changed. Until the first fetch the built-in list is
//!   used; a failed fetch keeps the last good list.
//! - Tunnel routes of sites that were deleted are removed (rule + the CNAME
//!   the panel created).
//! - Origin lockdown (services::cloudflare_protection): the allowed ranges
//!   follow Cloudflare's list, and a lockdown that would refuse every
//!   visitor (a web record no longer proxied, the site unlinked, real-IP
//!   gone) is switched off, audit-logged and reported as an alert.

use std::time::Duration;

use sqlx::PgPool;

use crate::config::PathsConfig;
use crate::services::{cloudflare_protection, cloudflare_tunnel as tunnel, real_ip};

const TICK: Duration = Duration::from_secs(3600);
const RANGES_MAX_AGE_HOURS: i64 = 23;

pub async fn run(db: PgPool, encryption_key: Option<[u8; 32]>, paths: PathsConfig) {
    real_ip::spawn_refresh(db.clone());
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent("AmiraSolo/1.0")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    // Let the panel finish starting before touching nginx.
    tokio::time::sleep(Duration::from_secs(20)).await;
    loop {
        let stale = real_ip::stored_ranges(&db).await.is_none_or(|s| {
            chrono::Utc::now() - s.fetched_at > chrono::Duration::hours(RANGES_MAX_AGE_HOURS)
        });
        if stale {
            match tunnel::refresh_ranges(&db, &http).await {
                Ok(changed) => tracing::info!(changed, "Cloudflare IP ranges refreshed"),
                Err(e) => {
                    tracing::warn!(error = %e, "Cloudflare IP ranges not refreshed (the last list stays in use)");
                    if let Err(e) = tunnel::apply_real_ip(&db).await {
                        tracing::warn!(error = %e, "nginx trusted proxy list not updated");
                    }
                }
            }
        } else if let Err(e) = tunnel::apply_real_ip(&db).await {
            tracing::warn!(error = %e, "nginx trusted proxy list not updated");
        }
        match cloudflare_protection::safety_net(&db, &http, encryption_key.as_ref(), &paths).await {
            0 => {}
            n => tracing::warn!(n, "Cloudflare origin lockdowns switched off (they would have refused visitors)"),
        }
        if let Some(key) = encryption_key.as_ref() {
            match tunnel::cleanup_orphans(&db, &http, key).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(n, "Tunnel routes of deleted sites removed"),
                Err(e) => tracing::debug!(error = %e, "Tunnel route cleanup skipped"),
            }
        }
        tokio::time::sleep(TICK).await;
    }
}

/// Every 30 seconds: tunnel origins follow certificates
/// (`cloudflare_tunnel::sync_site_origins`; a database query when nothing
/// changed).
pub async fn sync_origins(db: PgPool, encryption_key: [u8; 32], server_ips: Vec<String>) {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent("AmiraSolo/1.0")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        if let Err(e) = tunnel::sync_site_origins(&db, &http, &server_ips, &encryption_key).await {
            tracing::debug!(error = %e, "tunnel origin sync skipped");
        }
    }
}
