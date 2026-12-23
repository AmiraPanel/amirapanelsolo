//! Panel self-backup daemon task.
//!
//! Checks every 60 seconds and triggers a panel backup once daily at 03:00 UTC.
//! Skips the run if an archive for today already exists.

use std::time::Duration;

use chrono::{Timelike, Utc};
use sqlx::PgPool;

/// Run the panel self-backup loop. Executes daily at 03:xx UTC.
///
/// The check uses `hour == 3` (not `hour == 3 && minute == 0`) to avoid
/// missing the window with a 60-second polling interval. The
/// `backup_exists_for_today()` guard prevents duplicate runs within the
/// same UTC day.
pub async fn run(db: PgPool, database_url: String, encryption_key: Option<[u8; 32]>) {
    let interval = Duration::from_secs(60);
    tracing::info!("Panel backup task started (daily at 03:00 UTC)");

    loop {
        tokio::time::sleep(interval).await;

        let now = Utc::now();
        if now.hour() == 3 {
            if !crate::services::panel_backup::backup_exists_for_today().await {
                match crate::services::panel_backup::execute_panel_backup(
                    &db,
                    &database_url,
                    encryption_key.as_ref(),
                )
                .await
                {
                    Ok(path) => tracing::info!(path, "Panel self-backup completed"),
                    Err(e) => tracing::error!(error = %e, "Panel self-backup failed"),
                }
            }
        }
    }
}
