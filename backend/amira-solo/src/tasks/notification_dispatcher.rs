//! Notification queue dispatcher.
//!
//! Processes the `notification_queue` table every 15 seconds, dispatching
//! pending notifications through email, webhook, or Telegram channels.
//! Uses the service crate's `notifications::process_queue()`.

use std::time::Duration;

use sqlx::PgPool;

/// Main task loop -- runs every `interval_secs` (typically 15s).
pub async fn run(db: PgPool, interval_secs: u64, enc_key: Option<[u8; 32]>) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "Notification dispatcher started");

    // Create a single HTTP client for webhooks and Telegram.
    let http_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("AmiraPanel/1.0")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    loop {
        match dispatch(&db, &http_client, enc_key.as_ref()).await {
            Ok(count) => {
                if count > 0 {
                    tracing::debug!(count, "Notifications dispatched");
                }
            }
            Err(e) => tracing::error!(error = %e, "Notification dispatcher failed"),
        }
        tokio::time::sleep(interval).await;
    }
}

async fn dispatch(
    db: &PgPool,
    http_client: &reqwest::Client,
    enc_key: Option<&[u8; 32]>,
) -> Result<i32, Box<dyn std::error::Error + Send + Sync>> {
    let sent = crate::services::notifications::process_queue(db, http_client, enc_key).await?;
    Ok(sent)
}
