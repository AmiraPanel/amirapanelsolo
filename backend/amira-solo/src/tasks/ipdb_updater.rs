//! IP blocklist updater.
//!
//! Periodically refreshes stale IP blocklists (`web_guard::refresh_feed`:
//! download, check, replace the entries, apply). The first round
//! runs at panel start and always applies, so an upgrade or a hand-edited
//! nginx directory gets the guard back.

use std::time::Duration;

use sqlx::PgPool;

use crate::config::PathsConfig;

/// Main task loop -- runs every `interval_secs` (typically 3600s / 1h).
pub async fn run(db: PgPool, interval_secs: u64, paths: PathsConfig) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "IP blocklist updater started");

    let mut first = true;
    // The first apply was refused by a running web server switch: again
    // in a minute until it is done.
    let mut retry = false;
    loop {
        let refreshed = match refresh_stale_blocklists(&db, &paths).await {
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
        if first || refreshed > 0 || retry {
            retry = !crate::services::web_guard::apply_at_start(&db, &paths).await;
        }
        first = false;
        tokio::time::sleep(if retry { std::time::Duration::from_secs(60).min(interval) } else { interval }).await;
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

async fn refresh_stale_blocklists(db: &PgPool, paths: &PathsConfig) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    // Find blocklists that are active and overdue for an update.
    let stale: Vec<StaleBlocklist> = sqlx::query_as(
        r#"
        SELECT id, name, update_frequency_hours
        FROM ip_blocklists
        WHERE is_active = TRUE
          AND (last_updated IS NULL
               OR last_updated < NOW() - (update_frequency_hours || ' hours')::INTERVAL)
          -- A refresh refused for its size waits its interval too.
          AND NOT EXISTS (
              SELECT 1 FROM panel_settings s
              WHERE s.key = 'ip_blocklist_refused:' || ip_blocklists.id
                AND s.value::timestamptz > NOW() - (update_frequency_hours || ' hours')::INTERVAL)
        "#,
    )
    .fetch_all(db)
    .await?;

    let mut refreshed = 0usize;
    for bl in &stale {
        // Checked before anything is stored (web_guard::refresh_feed): a
        // feed that grew past what MiraServe takes keeps its previous
        // entries, with an alert.
        match crate::services::web_guard::refresh_feed(db, paths, bl.id).await {
            Ok(outcome) => {
                tracing::info!(blocklist_id = bl.id, name = bl.name, entries = outcome.entries, skipped = outcome.skipped, pending = ?outcome.pending, "Blocklist refreshed");
                refreshed += 1;
            }
            Err(crate::services::web_guard::FeedError::Refused(msg)) => {
                tracing::warn!(blocklist_id = bl.id, "{msg}");
                crate::services::web_guard::note_feed_refused(db, bl.id).await;
                crate::services::web_guard::feed_alert(db, bl.id, &msg).await;
            }
            Err(crate::services::web_guard::FeedError::Deferred(msg)) => {
                tracing::info!(blocklist_id = bl.id, "{msg}");
            }
            Err(crate::services::web_guard::FeedError::Failed(e)) => {
                tracing::error!(blocklist_id = bl.id, name = bl.name, error = %e, "Failed to refresh blocklist");
            }
        }
    }
    Ok(refreshed)
}
