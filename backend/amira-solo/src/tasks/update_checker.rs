//! Periodic update checker daemon task.
//!
//! Checks for new panel versions every 12 hours by calling the shared
//! `update_checker::check_for_updates` service. Only runs if
//! `update_check_enabled` is `'true'` in `panel_settings`.

use std::time::Duration;

use sqlx::PgPool;

/// Check interval: every 12 hours.
const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 3600);

/// Main task loop.
pub async fn run(db: PgPool, http_client: reqwest::Client) {
    tracing::info!("Update checker started (every 12 hours)");

    loop {
        tokio::time::sleep(CHECK_INTERVAL).await;

        // Check if update checking is enabled.
        let enabled: bool = match sqlx::query_as::<_, (String,)>(
            "SELECT value FROM panel_settings WHERE key = 'update_check_enabled'",
        )
        .fetch_optional(&db)
        .await
        {
            Ok(Some((val,))) => val == "true",
            Ok(None) => {
                // Setting missing -- default to enabled.
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to read update_check_enabled setting");
                continue;
            }
        };

        if !enabled {
            tracing::debug!("Update checking is disabled, skipping");
            continue;
        }

        match crate::services::update_checker::check_for_updates(&db, &http_client).await {
            Ok(Some(info)) => {
                tracing::info!(version = %info.version, "New update available");
            }
            Ok(None) => {
                tracing::debug!("No new updates available");
            }
            Err(e) => {
                tracing::warn!(error = %e, "Update check failed");
            }
        }
    }
}
