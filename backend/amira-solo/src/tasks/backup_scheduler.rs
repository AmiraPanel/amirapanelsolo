//! Backup scheduler -- executes due backup schedules and enforces retention.
//!
//! Runs every 60 seconds. Queries `backup_schedules` for rows whose
//! `next_run` has passed, creates a `backups` record, performs the archive,
//! updates the schedule's `last_run`/`next_run`, and deletes old backups
//! beyond the retention count.

use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{MysqlConfig, PostgresUserConfig};

/// Validate that a name is safe for use in shell commands / file paths.
fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Main scheduler loop -- runs forever, checking every 60 seconds.
pub async fn run(
    db: PgPool,
    encryption_key: Option<[u8; 32]>,
    mysql_config: Option<MysqlConfig>,
    pg_config: Option<PostgresUserConfig>,
) {
    let interval = Duration::from_secs(60);
    tracing::info!("Backup scheduler started");

    loop {
        tokio::time::sleep(interval).await;

        if let Err(e) = process_schedules(
            &db,
            encryption_key.as_ref(),
            mysql_config.as_ref(),
            pg_config.as_ref(),
        )
        .await
        {
            tracing::error!(error = %e, "Backup scheduler failed");
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
struct DueSchedule {
    id: Uuid,
    account_id: Uuid,
    backup_type: String,
    schedule: String,
    retention_count: i32,
    destination_id: Option<Uuid>,
    incremental_enabled: bool,
    full_frequency: String,
    last_full_at: Option<DateTime<Utc>>,
    time_of_day: Option<String>,
}

/// Remote uploads of scheduled backups running at the same time.
static REMOTE_UPLOAD_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(3);

/// One upload at a time per account (as Pro `ACCOUNT_UPLOADS`), so one
/// account's slow destination cannot take every slot.
static ACCOUNT_UPLOADS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<Uuid, std::sync::Arc<tokio::sync::Semaphore>>>,
> = std::sync::LazyLock::new(Default::default);

/// The account's own upload slot (created on first use, dropped when idle).
fn account_upload_slot(account_id: Uuid) -> std::sync::Arc<tokio::sync::Semaphore> {
    let mut map = ACCOUNT_UPLOADS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    map.retain(|_, s| std::sync::Arc::strong_count(s) > 1);
    map.entry(account_id)
        .or_insert_with(|| std::sync::Arc::new(tokio::sync::Semaphore::new(1)))
        .clone()
}

async fn process_schedules(
    db: &PgPool,
    encryption_key: Option<&[u8; 32]>,
    mysql_config: Option<&MysqlConfig>,
    pg_config: Option<&PostgresUserConfig>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let due_ids: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM backup_schedules \
         WHERE is_active = TRUE \
           AND (next_run IS NULL OR next_run <= NOW()) \
         ORDER BY COALESCE(next_run, created_at) \
         LIMIT 100",
    )
    .fetch_all(db)
    .await?;

    if due_ids.is_empty() {
        return Ok(());
    }

    tracing::info!(count = due_ids.len(), "Processing due backup schedules");

    for (schedule_id,) in due_ids {
        // Claim the schedule and reserve an account backup slot in one short
        // transaction. Account locking is shared with manual backup creation,
        // so the three-job limit remains exact across both paths.
        let mut tx = db.begin().await?;
        let sched: Option<DueSchedule> = sqlx::query_as(
            "SELECT id, account_id, backup_type, schedule, retention_count, \
                    destination_id, incremental_enabled, full_frequency, last_full_at, \
                    time_of_day \
             FROM backup_schedules \
             WHERE id = $1 AND is_active = TRUE \
               AND (next_run IS NULL OR next_run <= NOW()) \
             FOR UPDATE",
        )
        .bind(schedule_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(sched) = sched else {
            tx.rollback().await?;
            continue;
        };

        let next_run = crate::services::backups::calculate_next_run(
            &sched.schedule,
            sched.time_of_day.as_deref(),
        );
        let account: Option<(Option<String>,)> =
            sqlx::query_as("SELECT system_username FROM accounts WHERE id = $1 FOR UPDATE")
                .bind(sched.account_id)
                .fetch_optional(&mut *tx)
                .await?;

        let username = match account {
            Some((Some(username),)) if is_safe_name(&username) => username,
            _ => {
                sqlx::query(
                    "UPDATE backup_schedules SET next_run = $2, updated_at = NOW() WHERE id = $1",
                )
                .bind(sched.id)
                .bind(next_run)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                tracing::warn!(
                    account_id = %sched.account_id,
                    "Scheduled backup skipped because the account has no valid system username"
                );
                continue;
            }
        };

        let (active_count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM backups WHERE account_id = $1 AND status = 'in_progress'",
        )
        .bind(sched.account_id)
        .fetch_one(&mut *tx)
        .await?;
        if active_count >= 3 {
            sqlx::query(
                "UPDATE backup_schedules \
                 SET next_run = NOW() + INTERVAL '5 minutes', updated_at = NOW() \
                 WHERE id = $1",
            )
            .bind(sched.id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            tracing::warn!(
                account_id = %sched.account_id,
                schedule_id = %sched.id,
                "Scheduled backup deferred because the account backup limit is reached"
            );
            continue;
        }

        let domain_rows: Vec<(String,)> =
            sqlx::query_as("SELECT domain FROM domains WHERE account_id = $1")
                .bind(sched.account_id)
                .fetch_all(&mut *tx)
                .await?;
        let domains: Vec<String> = domain_rows.into_iter().map(|(domain,)| domain).collect();

        let do_full = should_do_full(
            sched.incremental_enabled,
            sched.last_full_at,
            &sched.full_frequency,
        );
        let backup_mode = if sched.incremental_enabled && !do_full {
            "incremental"
        } else {
            "full"
        };

        let (parent_backup_id, parent_snapshot) = if backup_mode == "incremental" {
            let parent: Option<(Uuid, Option<String>)> = sqlx::query_as(
                "SELECT id, snapshot_path FROM backups \
                 WHERE account_id = $1 AND backup_type = $2 AND status = 'completed' \
                   AND snapshot_path IS NOT NULL \
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(sched.account_id)
            .bind(&sched.backup_type)
            .fetch_optional(&mut *tx)
            .await?;

            match parent {
                Some((id, snapshot)) => (Some(id), snapshot),
                None => {
                    tracing::warn!(
                        schedule_id = %sched.id,
                        "No parent backup found for incremental; falling back to full"
                    );
                    (None, None)
                }
            }
        } else {
            (None, None)
        };
        let actual_mode = if backup_mode == "incremental" && parent_backup_id.is_none() {
            "full"
        } else {
            backup_mode
        };

        let (bid,): (Uuid,) = sqlx::query_as(
            "INSERT INTO backups (account_id, backup_type, status, started_at, schedule_id, \
                                  destination_id, backup_mode, parent_backup_id) \
             VALUES ($1, $2, 'in_progress', NOW(), $3, $4, $5, $6) \
             RETURNING id",
        )
        .bind(sched.account_id)
        .bind(&sched.backup_type)
        .bind(sched.id)
        .bind(sched.destination_id)
        .bind(actual_mode)
        .bind(parent_backup_id)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query("UPDATE backup_schedules SET next_run = $2, updated_at = NOW() WHERE id = $1")
            .bind(sched.id)
            .bind(next_run)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        // Execute the backup
        let result = crate::services::backups::execute_backup_job(
            bid,
            db,
            &username,
            "",
            &sched.backup_type,
            sched.account_id,
            &domains,
            actual_mode,
            parent_snapshot.as_deref(),
            mysql_config,
            pg_config,
        )
        .await;

        match result {
            Ok((path, size, snapshot_path)) => {
                sqlx::query(
                    "UPDATE backups \
                     SET status = 'completed', file_path = $2, \
                         size_bytes = $3, completed_at = NOW(), snapshot_path = $4 \
                     WHERE id = $1",
                )
                .bind(bid)
                .bind(&path)
                .bind(size)
                .bind(&snapshot_path)
                .execute(db)
                .await?;
                tracing::info!(backup_id = %bid, mode = actual_mode, path, "Scheduled backup completed");

                // Update last_full_at if this was a full backup.
                if actual_mode == "full" {
                    sqlx::query("UPDATE backup_schedules SET last_full_at = NOW() WHERE id = $1")
                        .bind(sched.id)
                        .execute(db)
                        .await?;
                }

                // Trigger remote upload if destination configured.
                if let Some(dest_id) = sched.destination_id {
                    if let Some(key) = encryption_key {
                        // In the background, a few at a time: an upload can
                        // take up to 30 minutes, and inline it held the one
                        // scheduler loop, so a slow destination of one account
                        // delayed every other account's backups.
                        let (db, path, key, account_id) = (db.clone(), path.clone(), *key, sched.account_id);
                        let account_slot = account_upload_slot(account_id);
                        tokio::spawn(async move {
                            // The account's own slot first: its queued
                            // uploads never hold a server-wide slot.
                            let Ok(_mine) = account_slot.acquire().await else { return };
                            let _slot = REMOTE_UPLOAD_SLOTS.acquire().await;
                            crate::services::backups::trigger_remote_upload(
                                &db, bid, account_id, &path, dest_id, &key,
                            )
                            .await;
                        });
                    } else {
                        let _ = sqlx::query("UPDATE backups SET remote_status = 'failed', remote_error = $2 WHERE id = $1")
                            .bind(bid)
                            .bind("Server missing backup encryption key for remote destinations")
                            .execute(db)
                            .await;
                        tracing::warn!(backup_id = %bid, "Skipping remote upload: no encryption key configured");
                    }
                }
            }
            Err(e) => {
                crate::services::backups::cleanup_backup_artifacts(sched.account_id, bid, true)
                    .await;
                sqlx::query(
                    "UPDATE backups SET status = 'failed', error_message = $2 WHERE id = $1",
                )
                .bind(bid)
                .bind(format!("{e}"))
                .execute(db)
                .await?;
                tracing::error!(backup_id = %bid, error = %e, "Scheduled backup failed");
            }
        }

        // Record completion. next_run was advanced atomically when claimed.
        sqlx::query(
            "UPDATE backup_schedules \
             SET last_run = NOW(), updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(sched.id)
        .execute(db)
        .await?;

        // Enforce retention policy
        enforce_retention(
            db,
            sched.account_id,
            &sched.backup_type,
            sched.retention_count,
            sched.id,
        )
        .await?;
    }

    Ok(())
}

/// Determine whether a full backup should be created instead of incremental.
fn should_do_full(
    incremental_enabled: bool,
    last_full_at: Option<DateTime<Utc>>,
    full_frequency: &str,
) -> bool {
    if !incremental_enabled {
        return true;
    }
    let last = match last_full_at {
        Some(t) => t,
        None => return true, // No previous full -- must do one.
    };
    let threshold = match full_frequency {
        "daily" => chrono::Duration::days(1),
        "weekly" => chrono::Duration::weeks(1),
        "biweekly" => chrono::Duration::weeks(2),
        "monthly" => chrono::Duration::days(30),
        _ => chrono::Duration::weeks(1),
    };
    Utc::now() - last >= threshold
}

/// Delete completed backups that exceed the retention count for this schedule.
///
/// For retention, only full backups count. When a full backup is deleted,
/// its dependent incremental backups and snapshot files are cascade-deleted.
async fn enforce_retention(
    db: &PgPool,
    account_id: Uuid,
    backup_type: &str,
    retention_count: i32,
    schedule_id: Uuid,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let old_full_backups: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM backups \
         WHERE account_id = $1 \
           AND backup_type = $2 \
           AND schedule_id = $3 \
           AND status = 'completed' \
           AND backup_mode = 'full' \
         ORDER BY created_at DESC \
         OFFSET $4",
    )
    .bind(account_id)
    .bind(backup_type)
    .bind(schedule_id)
    .bind(i64::from(retention_count.max(1)))
    .fetch_all(db)
    .await?;

    for (full_id,) in old_full_backups {
        crate::services::backups::delete_backup(db, full_id, account_id).await?;
        tracing::debug!(backup_id = %full_id, "Removed old full backup (retention enforcement)");
    }

    Ok(())
}
