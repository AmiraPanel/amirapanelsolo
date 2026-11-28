//! RBL (Real-time Blackhole List) checker.
//!
//! Periodically checks the server's public IP addresses against common RBL
//! providers.  A change in an IP's listing state (newly listed, listed on
//! another list, clear again) becomes a security event and an alert through
//! the notification channels — see `services::rbl_alerts`.
//! Uses the service crate's `rbl_monitor::run_check()`.

use std::time::Duration;

use sqlx::PgPool;

/// Main task loop -- runs every `interval_secs` (typically 21600s / 6h).
/// The addresses are worked out on every run: a home server learns its
/// public address in the background after start.
pub async fn run(db: PgPool, interval_secs: u64, server_ips: Vec<String>, dns: Option<crate::config::DnsConfig>) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "RBL checker started");

    loop {
        let ips = crate::services::rbl_monitor::monitored_ips(&server_ips, dns.as_ref()).await;
        if ips.is_empty() {
            tracing::warn!("No public IP address known for RBL checking yet");
        } else {
            match check_all_ips(&db, &ips).await {
                Ok(listed) => {
                    if listed > 0 {
                        tracing::warn!(listed, "Server IP(s) found on RBL(s)");
                    }
                }
                Err(e) => tracing::error!(error = %e, "RBL checker failed"),
            }
        }
        tokio::time::sleep(interval).await;
    }
}

async fn check_all_ips(
    db: &PgPool,
    server_ips: &[String],
) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    let mut total_listed = 0usize;

    for ip in server_ips {
        // `run_check` records the check and, when the IP's listing state
        // changed since the last check, files the security event and
        // notifies the owner (once per change, not every round).
        match crate::services::rbl_monitor::run_check(db, ip).await {
            Ok(check) => {
                if check.listed_count > 0 {
                    total_listed += 1;
                }
            }
            Err(e) => {
                tracing::error!(
                    ip = ip,
                    error = %e,
                    "RBL check failed for IP"
                );
            }
        }
    }

    Ok(total_listed)
}
