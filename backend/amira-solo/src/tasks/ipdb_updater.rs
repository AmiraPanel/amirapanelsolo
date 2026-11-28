//! IP blocklist updater.
//!
//! Periodically refreshes stale IP blocklists by downloading their feeds
//! and replacing the entries in the database (`ipdb::refresh_blocklist()`),
//! then loads the result into nginx (`web_guard::apply`). The first round
//! runs at panel start and always applies, so an upgrade or a hand-edited
//! nginx directory gets the guard back.

use std::time::Duration;

use sqlx::PgPool;

use crate::config::PathsConfig;

/// Main task loop -- runs every `interval_secs` (typically 3600s / 1h).
pub async fn run(db: PgPool, interval_secs: u64, paths: PathsConfig) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "IP blocklist updater started");

    // Create a single HTTP client for the lifetime of the task.
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent("AmiraPanel/1.0")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let mut first = true;
    loop {
        let refreshed = match refresh_stale_blocklists(&db, &http_client).await {
            Ok(count) => {
                if count > 0 {
                    tracing::info!(count, "IP blocklists refreshed");
                }
                count
            }
            Err(e) => {
                tracing::error!(error = %e, "IP blocklist updater failed");
                0
            }
        };
        if first || refreshed > 0 {
            crate::services::web_guard::apply_or_log(&db, &paths).await;
        }
        first = false;
        tokio::time::sleep(interval).await;
    }
}

/// Row returned by the stale-blocklists query.
#[derive(Debug, sqlx::FromRow)]
struct StaleBlocklist {
    id: i64,
    name: String,
    #[allow(dead_code)]
    update_frequency_hours: i32,
}

async fn refresh_stale_blocklists(
    db: &PgPool,
    http_client: &reqwest::Client,
) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    // Find blocklists that are active and overdue for an update.
    let stale: Vec<StaleBlocklist> = sqlx::query_as(
        r#"
        SELECT id, name, update_frequency_hours
        FROM ip_blocklists
        WHERE is_active = TRUE
          AND (last_updated IS NULL
               OR last_updated < NOW() - (update_frequency_hours || ' hours')::INTERVAL)
        "#,
    )
    .fetch_all(db)
    .await?;

    if stale.is_empty() {
        return Ok(0);
    }

    let mut refreshed = 0usize;

    for bl in &stale {
        match crate::services::ipdb::refresh_blocklist(db, http_client, bl.id).await {
            Ok(outcome) => {
                tracing::info!(
                    blocklist_id = bl.id,
                    name = bl.name,
                    entries = outcome.entries,
                    skipped = outcome.skipped,
                    "Blocklist refreshed"
                );
                refreshed += 1;
            }
            Err(e) => {
                tracing::error!(
                    blocklist_id = bl.id,
                    name = bl.name,
                    error = %e,
                    "Failed to refresh blocklist"
                );
            }
        }
    }

    Ok(refreshed)
}
