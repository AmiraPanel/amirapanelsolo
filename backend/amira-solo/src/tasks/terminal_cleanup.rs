//! Terminal session cleanup daemon task.
//!
//! Periodically removes expired terminal (ttyd) and code-server sessions,
//! kills their processes, cleans up orphaned bwrap sandbox processes, and
//! tears down the associated Nginx reverse proxy configs.

use std::time::Duration;

use sqlx::PgPool;

/// Run the terminal cleanup loop.
///
/// Every `interval_secs` seconds:
/// 1. Kills the associated ttyd/code-server/bwrap processes
/// 2. Marks sessions as `terminated` in the database
/// 3. Tears down their Nginx proxy configs
pub async fn run(db: PgPool, interval_secs: u64) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "Terminal cleanup task started");
    // Every session created before this start belongs to the previous run
    // of the panel: the ones whose terminal is gone end now.
    let started = chrono::Utc::now();
    let mut created_before = started;

    loop {
        // (The proxies are removed inside, before the rows are committed.)
        if let Err(e) = crate::services::terminal::end_dead_sessions(&db, created_before).await {
            tracing::error!(error = %e, "Ending terminal sessions whose process is gone failed");
        }
        tokio::time::sleep(interval).await;
        // Later rounds: a session gets two minutes to come up.
        created_before = chrono::Utc::now() - chrono::Duration::minutes(2);

        match crate::services::terminal::cleanup_expired_sessions(&db).await {
            Ok(expired_ports) => {
                if !expired_ports.is_empty() {
                    if let Err(error) =
                        crate::services::terminal::teardown_session_proxies(&expired_ports).await
                    {
                        tracing::error!(?expired_ports, %error, "Failed to remove expired terminal proxies");
                    }
                    let count = expired_ports.len();
                    tracing::info!(count, "Cleaned up expired terminal sessions");
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "Terminal session cleanup failed");
            }
        }
    }
}
