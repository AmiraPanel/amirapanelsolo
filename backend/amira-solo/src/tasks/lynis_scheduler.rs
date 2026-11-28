//! Lynis audit scheduler.
//!
//! Checks daily whether a Lynis audit is due (last audit > 7 days ago).
//! If so, runs `crate::services::lynis::run_audit()` and alerts the owner
//! (security event + notification channels) if the hardening score drops
//! compared to the previous audit.

use std::time::Duration;

use sqlx::PgPool;

/// Main task loop -- checks every `interval_secs` (typically 86400s / 24h).
pub async fn run(db: PgPool, interval_secs: u64, lynis_path: String, lynis_timeout_secs: u64) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(
        interval_secs,
        "Lynis scheduler started (weekly audit, daily check)"
    );

    loop {
        match check_and_run(&db, &lynis_path, lynis_timeout_secs).await {
            Ok(ran) => {
                if ran {
                    tracing::info!("Lynis weekly audit completed");
                }
            }
            Err(e) => tracing::error!(error = %e, "Lynis scheduler failed"),
        }
        tokio::time::sleep(interval).await;
    }
}

async fn check_and_run(
    db: &PgPool,
    lynis_path: &str,
    timeout_secs: u64,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    // Check if the last completed audit was more than 7 days ago.
    let last_audit: Option<(chrono::DateTime<chrono::Utc>, Option<i32>)> = sqlx::query_as(
        r#"
        SELECT completed_at, hardening_index
        FROM lynis_audits
        WHERE status = 'completed'
        ORDER BY completed_at DESC
        LIMIT 1
        "#,
    )
    .fetch_optional(db)
    .await?;

    let seven_days_ago = chrono::Utc::now() - chrono::Duration::days(7);

    let (should_run, previous_score) = match last_audit {
        Some((completed_at, score)) => (completed_at < seven_days_ago, score),
        None => (true, None), // Never run before.
    };

    if !should_run {
        return Ok(false);
    }

    tracing::info!("Running weekly Lynis audit");

    let audit = crate::services::lynis::run_audit(db, lynis_path, timeout_secs, None).await?;

    // If the score dropped compared to the previous audit, alert the owner
    // (security event + notification channels).
    if let (Some(prev), Some(current)) = (previous_score, audit.hardening_index) {
        if current < prev {
            crate::services::security_alerts::raise_or_log(
                db,
                &crate::services::security_alerts::lynis_drop_alert(audit.id, prev, current),
            )
            .await;
            tracing::warn!(
                previous = prev,
                current,
                "Lynis hardening index dropped, owner alerted"
            );
        }
    }

    Ok(true)
}
