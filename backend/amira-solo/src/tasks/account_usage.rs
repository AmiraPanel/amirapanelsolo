//! Refreshes each account's disk and bandwidth usage (dashboard meters,
//! backup disk guard) — see `services::account_usage`.

use std::time::Duration;

use sqlx::PgPool;

/// First pass shortly after start (so an upgraded server shows real numbers
/// soon), then every `interval_secs`.
pub async fn run(db: PgPool, mail_base_dir: String, interval_secs: u64) {
    tracing::info!(interval_secs, "Account usage collector started");
    tokio::time::sleep(Duration::from_secs(120)).await;
    loop {
        match crate::services::account_usage::refresh_all(&db, &mail_base_dir).await {
            Ok(n) => tracing::debug!(accounts = n, "Account usage refreshed"),
            Err(e) => tracing::error!(error = %e, "Account usage refresh failed"),
        }
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
    }
}
