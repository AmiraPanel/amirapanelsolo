//! Scheduled ClamAV scan runner.
//!
//! Checks the `scan_schedules` table every 60 seconds for schedules whose
//! `next_run` has passed.  For each due schedule, invokes the service
//! crate's `security_scanner::start_scan()` and advances the schedule.

use std::time::Duration;

use sqlx::PgPool;

use crate::models::security::EnhancedScanRequest;

/// Row returned by the due-schedules query.
#[derive(Debug, sqlx::FromRow)]
struct DueSchedule {
    id: i64,
    account_id: Option<uuid::Uuid>,
    scan_path: String,
    frequency: String,
    quarantine_on_detect: bool,
}

/// Main task loop -- runs forever, checking every `interval_secs` seconds.
pub async fn run(db: PgPool, interval_secs: u64, clamscan_path: String, quarantine_dir: String) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "Security scanner task started");

    loop {
        match process_due_schedules(&db, &clamscan_path, &quarantine_dir).await {
            Ok(count) => {
                if count > 0 {
                    tracing::info!(count, "Security scanner task processed due schedules");
                }
            }
            Err(e) => tracing::error!(error = %e, "Security scanner task failed"),
        }
        tokio::time::sleep(interval).await;
    }
}

async fn process_due_schedules(
    db: &PgPool,
    clamscan_path: &str,
    quarantine_dir: &str,
) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    let due: Vec<DueSchedule> = sqlx::query_as(
        r#"
        SELECT id, account_id, scan_path, frequency, quarantine_on_detect
        FROM scan_schedules
        WHERE is_active = TRUE
          AND next_run <= NOW()
        "#,
    )
    .fetch_all(db)
    .await?;

    if due.is_empty() {
        return Ok(0);
    }

    let count = due.len();

    for sched in &due {
        let req = EnhancedScanRequest {
            path: sched.scan_path.clone(),
            quarantine: sched.quarantine_on_detect,
            scan_type: "scheduled".to_owned(),
        };

        match crate::services::security_scanner::start_scan(
            db,
            clamscan_path,
            &req,
            quarantine_dir,
            sched.account_id,
        )
        .await
        {
            Ok(scan) => {
                tracing::info!(
                    schedule_id = sched.id,
                    scan_id = scan.id,
                    infected = scan.infected_files,
                    "Scheduled scan completed"
                );
                // New infections go to the owner's notification channels.
                let infected = crate::services::security_scanner::parse_infected_files(
                    scan.output.as_deref().unwrap_or(""),
                );
                crate::services::security_alerts::after_malware_scan(db, sched.id, &scan, &infected)
                    .await;
            }
            Err(e) => {
                tracing::error!(
                    schedule_id = sched.id,
                    error = %e,
                    "Scheduled scan failed"
                );
            }
        }

        // Update last_run and compute next_run.
        let next_run = compute_next_run(&sched.frequency);
        sqlx::query(
            r#"
            UPDATE scan_schedules
            SET last_run = NOW(), next_run = $2
            WHERE id = $1
            "#,
        )
        .bind(sched.id)
        .bind(next_run)
        .execute(db)
        .await?;
    }

    Ok(count)
}

/// Compute the next run time from a frequency keyword.
fn compute_next_run(frequency: &str) -> chrono::DateTime<chrono::Utc> {
    let now = chrono::Utc::now();
    match frequency {
        "daily" => now + chrono::Duration::days(1),
        "weekly" => now + chrono::Duration::weeks(1),
        "monthly" => now + chrono::Duration::days(30),
        _ => now + chrono::Duration::days(1),
    }
}
