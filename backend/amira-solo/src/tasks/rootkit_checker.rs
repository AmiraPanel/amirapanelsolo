//! Rootkit scan scheduler.
//!
//! Checks daily whether a rootkit scan is due (last scan > 7 days ago).
//! Alternates between rkhunter and chkrootkit on each run. New findings go to
//! the owner's notification channels (`security_alerts::after_rootkit_scan`).

use std::time::Duration;

use sqlx::PgPool;

/// Main task loop -- checks every `interval_secs` (typically 86400s / 24h).
pub async fn run(
    db: PgPool,
    interval_secs: u64,
    rkhunter_path: String,
    chkrootkit_path: String,
    rootkit_timeout_secs: u64,
) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(
        interval_secs,
        "Rootkit checker started (weekly scan, daily check)"
    );

    loop {
        match check_and_run(&db, &rkhunter_path, &chkrootkit_path, rootkit_timeout_secs).await {
            Ok(ran) => {
                if ran {
                    tracing::info!("Weekly rootkit scan completed");
                }
            }
            Err(e) => tracing::error!(error = %e, "Rootkit checker failed"),
        }
        tokio::time::sleep(interval).await;
    }
}

async fn check_and_run(
    db: &PgPool,
    rkhunter_path: &str,
    chkrootkit_path: &str,
    timeout_secs: u64,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    // Check if the last completed scan was more than 7 days ago.
    let last_scan: Option<(chrono::DateTime<chrono::Utc>, String)> = sqlx::query_as(
        r#"
        SELECT completed_at, scanner
        FROM rootkit_scans
        WHERE status = 'completed'
        ORDER BY completed_at DESC
        LIMIT 1
        "#,
    )
    .fetch_optional(db)
    .await?;

    let seven_days_ago = chrono::Utc::now() - chrono::Duration::days(7);

    let (should_run, last_scanner) = match last_scan {
        Some((completed_at, scanner)) => (completed_at < seven_days_ago, Some(scanner)),
        None => (true, None),
    };

    if !should_run {
        return Ok(false);
    }

    // Alternate scanners: if last was rkhunter, use chkrootkit, and vice versa.
    // Default to rkhunter if no previous scan exists.
    let use_rkhunter = match last_scanner.as_deref() {
        Some("rkhunter") => false,
        Some("chkrootkit") => true,
        _ => true,
    };

    if use_rkhunter {
        tracing::info!("Running weekly rootkit scan with rkhunter");
        let scan =
            crate::services::rootkit_scanner::run_rkhunter(db, rkhunter_path, timeout_secs, None)
                .await?;

        // Alerts on what is new: rootkit_scanner::execute_rkhunter (every scan).
        let _ = scan;
    } else {
        tracing::info!("Running weekly rootkit scan with chkrootkit");
        let scan = crate::services::rootkit_scanner::run_chkrootkit(
            db,
            chkrootkit_path,
            timeout_secs,
            None,
        )
        .await?;

        // Alerts on what is new: rootkit_scanner::execute_chkrootkit (every scan).
        let _ = scan;
    }

    Ok(true)
}
