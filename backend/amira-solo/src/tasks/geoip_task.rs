//! Keeps the GeoIP country database current (`services::geoip`): downloads
//! it when missing or a month old, checked daily. The website analytics use
//! it to count page views by country (the code is kept, never the address).
//! The network (ASN) database next to it (`services::ip_asn`) is kept current
//! the same way: Bot Protection groups and blocks clients by network.

use std::time::Duration;

pub async fn run() {
    tracing::info!("GeoIP updater started (daily check)");
    let http = reqwest::Client::builder()
        .user_agent("AmiraPanel/1.0")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    // Let the panel come up first.
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        let mut wait = match crate::services::geoip::refresh_if_stale(&http).await {
            Ok(_) => Duration::from_secs(86_400),
            Err(e) => {
                tracing::warn!(error = %e, "GeoIP database update failed");
                Duration::from_secs(6 * 3600)
            }
        };
        if let Err(e) = crate::services::ip_asn::refresh_if_stale(&http).await {
            tracing::warn!(error = %e, "ASN database update failed");
            wait = wait.min(Duration::from_secs(6 * 3600));
        }
        // A database that is still missing is retried after 15 minutes, not
        // 6 hours: one cut-off download on a slow line would otherwise leave
        // the analytics without countries for most of the day.
        if !crate::services::geoip::available() || !crate::services::ip_asn::available() {
            wait = wait.min(Duration::from_secs(15 * 60));
        }
        tokio::time::sleep(wait).await;
    }
}
