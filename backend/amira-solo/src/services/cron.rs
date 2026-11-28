//! Cron job management — create, update, delete cron jobs and sync to system crontab.

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::cron::{CreateCronJobRequest, CronJob, UpdateCronJobRequest};

/// Maximum number of cron jobs a single account may have.
const MAX_CRON_JOBS: i64 = 50;

/// Maximum length of a cron schedule expression.
const MAX_SCHEDULE_LEN: usize = 100;

/// Maximum length of a cron command string.
const MAX_COMMAND_LEN: usize = 2000;

/// Validate a cron expression (5-field standard cron format).
///
/// Accepts expressions like `* * * * *`, `0 5 * * 1`, `*/15 * * * *`, etc.
/// Also accepts common shorthand aliases: `@yearly`, `@monthly`, `@weekly`,
/// `@daily`, `@hourly`, `@reboot`.
fn validate_cron_expression(expr: &str) -> Result<(), AppError> {
    let trimmed = expr.trim();

    if trimmed.is_empty() {
        return Err(AppError::Validation(
            "Cron expression cannot be empty".to_owned(),
        ));
    }

    if trimmed.len() > MAX_SCHEDULE_LEN {
        return Err(AppError::Validation(format!(
            "Cron schedule exceeds maximum length of {MAX_SCHEDULE_LEN} characters"
        )));
    }

    // Only allow characters valid in cron expressions: digits, field separators,
    // '@' for shorthand aliases, and lowercase ASCII letters for shorthand names
    // (e.g., @daily, @hourly).
    if !trimmed.chars().all(|c| {
        c.is_ascii_digit()
            || c.is_ascii_lowercase()
            || matches!(c, '*' | '/' | ',' | '-' | ' ' | '@')
    }) {
        return Err(AppError::Validation(
            "Cron schedule contains invalid characters".to_owned(),
        ));
    }

    // Allow common shorthand aliases.
    let shorthands = [
        "@yearly",
        "@annually",
        "@monthly",
        "@weekly",
        "@daily",
        "@midnight",
        "@hourly",
        "@reboot",
    ];
    if shorthands.contains(&trimmed) {
        return Ok(());
    }

    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(AppError::Validation(
            "Cron expression must have exactly 5 fields (minute hour day month weekday) or be a shorthand like @daily".to_owned(),
        ));
    }

    // Ranges for each field: minute(0-59), hour(0-23), day(1-31), month(1-12), weekday(0-7).
    let ranges: [(u32, u32); 5] = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];

    for (i, field) in fields.iter().enumerate() {
        validate_cron_field(field, ranges[i].0, ranges[i].1).map_err(|msg| {
            let field_names = ["minute", "hour", "day-of-month", "month", "day-of-week"];
            AppError::Validation(format!(
                "Invalid {} field '{}': {}",
                field_names[i], field, msg
            ))
        })?;
    }

    Ok(())
}

/// Validate a single cron field (handles `*`, ranges, steps, lists).
fn validate_cron_field(field: &str, min: u32, max: u32) -> Result<(), String> {
    // Field can be a comma-separated list of entries.
    for part in field.split(',') {
        if part.is_empty() {
            return Err("empty value in list".to_owned());
        }

        // Check for step values (e.g., */5, 1-10/2).
        let (base, step) = if let Some((b, s)) = part.split_once('/') {
            let step_val: u32 = s.parse().map_err(|_| format!("invalid step value '{s}'"))?;
            if step_val == 0 {
                return Err("step value cannot be zero".to_owned());
            }
            (b, Some(step_val))
        } else {
            (part, None)
        };

        if base == "*" {
            // Wildcard is always valid.
            continue;
        }

        // Check for range (e.g., 1-5).
        if let Some((start_s, end_s)) = base.split_once('-') {
            let start: u32 = start_s
                .parse()
                .map_err(|_| format!("invalid range start '{start_s}'"))?;
            let end: u32 = end_s
                .parse()
                .map_err(|_| format!("invalid range end '{end_s}'"))?;

            if start < min || start > max {
                return Err(format!("value {start} out of range {min}-{max}"));
            }
            if end < min || end > max {
                return Err(format!("value {end} out of range {min}-{max}"));
            }
            if start > end {
                return Err(format!("range start {start} > end {end}"));
            }

            let _ = step; // Step on a range is valid if present.
            continue;
        }

        // Single numeric value.
        let val: u32 = base
            .parse()
            .map_err(|_| format!("invalid value '{base}'"))?;
        if val < min || val > max {
            return Err(format!("value {val} out of range {min}-{max}"));
        }

        if step.is_some() {
            return Err("step not allowed on a single value".to_owned());
        }
    }

    Ok(())
}

/// List all cron jobs for a given account.
pub async fn list_cron_jobs(db: &PgPool, account_id: Uuid) -> Result<Vec<CronJob>, AppError> {
    let jobs = sqlx::query_as::<_, CronJob>(
        "SELECT * FROM cron_jobs WHERE account_id = $1 ORDER BY created_at",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(jobs)
}

/// Get a single cron job by ID.
pub async fn get_cron_job(db: &PgPool, id: Uuid) -> Result<CronJob, AppError> {
    sqlx::query_as::<_, CronJob>("SELECT * FROM cron_jobs WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Validate a cron command — reject control characters, which would add
/// crontab entries or corrupt the crontab file.
fn validate_cron_command(cmd: &str) -> Result<(), AppError> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err(AppError::Validation(
            "Cron command cannot be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_COMMAND_LEN {
        return Err(AppError::Validation(format!(
            "Cron command exceeds maximum length of {MAX_COMMAND_LEN} characters"
        )));
    }
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        return Err(AppError::Validation(
            "Cron command must not contain newlines or null bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Create a new cron job for the given account.
///
/// Validates the cron expression and command, inserts into the database, then
/// syncs the system crontab for the account's Linux user.
pub async fn create_cron_job(
    db: &PgPool,
    account_id: Uuid,
    req: CreateCronJobRequest,
) -> Result<CronJob, AppError> {
    validate_cron_expression(&req.schedule)?;
    validate_cron_command(&req.command)?;

    // Enforce per-account cron job limit to prevent resource exhaustion.
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cron_jobs WHERE account_id = $1")
        .bind(account_id)
        .fetch_one(db)
        .await?;

    if count >= MAX_CRON_JOBS {
        return Err(AppError::Validation(format!(
            "maximum number of cron jobs ({MAX_CRON_JOBS}) reached"
        )));
    }

    let job = sqlx::query_as::<_, CronJob>(
        r#"
        INSERT INTO cron_jobs (account_id, schedule, command, source)
        VALUES ($1, $2, $3, $4)
        RETURNING *
        "#,
    )
    .bind(account_id)
    .bind(req.schedule.trim())
    .bind(req.command.trim())
    .bind(req.source.as_deref())
    .fetch_one(db)
    .await?;

    // Sync the crontab for this account's system user. A failure here means the
    // job exists in the panel but will never run, so it must not be reported as
    // a successful create: disable the row and surface the reason.
    if let Err(e) = sync_crontab(db, account_id).await {
        tracing::error!(error = %e, account_id = %account_id, "Failed to sync crontab after create");
        return Err(disable_after_failed_sync(db, job.id, account_id, &e).await);
    }

    Ok(job)
}

/// Disable a cron job whose crontab sync failed and build the error to return.
///
/// Leaving it enabled would show the user a job the system never installed.
async fn disable_after_failed_sync(
    db: &PgPool,
    job_id: Uuid,
    account_id: Uuid,
    cause: &AppError,
) -> AppError {
    if let Err(e) =
        sqlx::query("UPDATE cron_jobs SET is_enabled = FALSE, updated_at = NOW() WHERE id = $1 AND account_id = $2")
            .bind(job_id)
            .bind(account_id)
            .execute(db)
            .await
    {
        tracing::error!(error = %e, job_id = %job_id, "Failed to disable cron job after sync failure");
    }
    AppError::SystemCommand(format!(
        "cron job saved but disabled: the system crontab could not be updated ({cause})"
    ))
}

/// Update an existing cron job.
///
/// Applies partial updates (only fields that are `Some`), validates the new
/// schedule if provided, and syncs the crontab. The `account_id` is included
/// in the WHERE clause to enforce ownership atomically.
pub async fn update_cron_job(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    req: UpdateCronJobRequest,
) -> Result<CronJob, AppError> {
    let existing = get_cron_job(db, id).await?;

    let schedule = req.schedule.as_deref().unwrap_or(&existing.schedule);
    let command = req.command.as_deref().unwrap_or(&existing.command);
    let is_enabled = req.is_enabled.unwrap_or(existing.is_enabled);

    // Validate schedule if it changed.
    if req.schedule.is_some() {
        validate_cron_expression(schedule)?;
    }
    // Validate command if it changed.
    if req.command.is_some() {
        validate_cron_command(command)?;
    }

    let job = sqlx::query_as::<_, CronJob>(
        r#"
        UPDATE cron_jobs SET
            schedule = $2,
            command = $3,
            is_enabled = $4,
            updated_at = NOW()
        WHERE id = $1 AND account_id = $5
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(schedule.trim())
    .bind(command.trim())
    .bind(is_enabled)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // Sync the crontab for this account's system user (see create: a failed
    // sync means the saved schedule is not the one that will run).
    if let Err(e) = sync_crontab(db, account_id).await {
        tracing::error!(error = %e, account_id = %account_id, "Failed to sync crontab after update");
        return Err(disable_after_failed_sync(db, job.id, account_id, &e).await);
    }

    Ok(job)
}

/// Delete a cron job and sync the crontab. The `account_id` is included
/// in the WHERE clause to enforce ownership atomically.
pub async fn delete_cron_job(db: &PgPool, id: Uuid, account_id: Uuid) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM cron_jobs WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    // Sync the crontab for this account's system user. If this fails the job is
    // gone from the panel but still installed in the system crontab, so the
    // deletion must be reported as failed rather than silently succeeding.
    if let Err(e) = sync_crontab(db, account_id).await {
        tracing::error!(error = %e, account_id = %account_id, "Failed to sync crontab after delete");
        return Err(AppError::SystemCommand(format!(
            "cron job removed from the panel but the system crontab could not be updated ({e})"
        )));
    }

    Ok(())
}

/// Delete all cron jobs for an account whose command matches a SQL LIKE pattern,
/// then re-sync the crontab. Used by CMS uninstallers to clean up auto-created crons.
pub async fn delete_cron_jobs_by_command_pattern(
    db: &PgPool,
    account_id: Uuid,
    pattern: &str,
) -> Result<u64, AppError> {
    let result = sqlx::query("DELETE FROM cron_jobs WHERE account_id = $1 AND command LIKE $2")
        .bind(account_id)
        .bind(pattern)
        .execute(db)
        .await?;

    let deleted = result.rows_affected();
    if deleted > 0 {
        if let Err(e) = sync_crontab(db, account_id).await {
            tracing::error!(error = %e, account_id = %account_id, "Failed to sync crontab after pattern delete");
            return Err(AppError::SystemCommand(format!(
                "cron jobs removed from the panel but the system crontab could not be updated ({e})"
            )));
        }
    }

    Ok(deleted)
}

/// Sync all enabled cron jobs for an account to the system user's crontab.
///
/// Retrieves the `system_username` from the accounts table, fetches all enabled
/// cron jobs, and writes them to the user's crontab via `sudo crontab -u {user} -`.
/// Each line is tagged with `# amira-cron:{job_id}` for traceability.
pub(crate) async fn sync_crontab(db: &PgPool, account_id: Uuid) -> Result<(), AppError> {
    // Look up the system username for the account.
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT system_username FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?;

    let username = row
        .and_then(|r| r.0)
        .ok_or_else(|| AppError::Internal("Account has no system username".to_owned()))?;

    // sudoers only permits `crontab -u usr_*`. Fail loudly on any other shape
    // rather than let sudo deny it silently, which would leave cron jobs
    // configured in the panel but never installed on the system.
    if !username.starts_with("usr_")
        || !username[4..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(AppError::Internal(format!(
            "refusing to sync crontab for unexpected system username '{username}'"
        )));
    }

    // Fetch all enabled jobs for this account — none while it is suspended
    // (suspension must stop scheduled code too; unsuspending re-syncs).
    let jobs = sqlx::query_as::<_, CronJob>(
        "SELECT c.* FROM cron_jobs c JOIN accounts a ON a.id = c.account_id \
         WHERE c.account_id = $1 AND c.is_enabled = TRUE AND a.status = 'active' ORDER BY c.created_at",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;

    // Build crontab content.
    let mut crontab = String::new();
    crontab.push_str("# Managed by Amira Panel -- do not edit manually\n");
    for job in &jobs {
        crontab.push_str(&format!(
            "{} {} # amira-cron:{}\n",
            job.schedule, job.command, job.id
        ));
    }

    // Write to the user's crontab via `sudo crontab -u {username} -`.
    let mut child = crate::sudo::Sudo::new()
        .args(["crontab", "-u", &username, "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("Failed to spawn crontab command: {e}")))?;

    // Write crontab content to stdin.
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        stdin.write_all(crontab.as_bytes()).await.map_err(|e| {
            AppError::SystemCommand(format!("Failed to write to crontab stdin: {e}"))
        })?;
        // Drop stdin to close the pipe and signal EOF.
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("Failed to run crontab command: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "crontab command failed: {stderr}"
        )));
    }

    tracing::info!(
        username = %username,
        job_count = jobs.len(),
        "Synced crontab"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_cron_expressions() {
        assert!(validate_cron_expression("* * * * *").is_ok());
        assert!(validate_cron_expression("0 5 * * 1").is_ok());
        assert!(validate_cron_expression("*/15 * * * *").is_ok());
        assert!(validate_cron_expression("0 0 1 1 *").is_ok());
        assert!(validate_cron_expression("30 4 1-7 * 1").is_ok());
        assert!(validate_cron_expression("0 0,12 * * *").is_ok());
        assert!(validate_cron_expression("0 0 * * 0-6").is_ok());
        assert!(validate_cron_expression("@daily").is_ok());
        assert!(validate_cron_expression("@hourly").is_ok());
        assert!(validate_cron_expression("@reboot").is_ok());
        assert!(validate_cron_expression("@monthly").is_ok());
    }

    #[test]
    fn invalid_cron_expressions() {
        assert!(validate_cron_expression("").is_err());
        assert!(validate_cron_expression("* * *").is_err());
        assert!(validate_cron_expression("* * * * * *").is_err());
        assert!(validate_cron_expression("60 * * * *").is_err());
        assert!(validate_cron_expression("* 24 * * *").is_err());
        assert!(validate_cron_expression("* * 32 * *").is_err());
        assert!(validate_cron_expression("* * * 13 *").is_err());
        assert!(validate_cron_expression("* * * * 8").is_err());
        assert!(validate_cron_expression("abc * * * *").is_err());
        assert!(validate_cron_expression("*/0 * * * *").is_err());
    }

    #[test]
    fn schedule_length_limit() {
        let long_schedule = "* ".repeat(60);
        assert!(validate_cron_expression(&long_schedule).is_err());
    }

    #[test]
    fn schedule_invalid_characters() {
        assert!(validate_cron_expression("0 5 * * 1; rm -rf /").is_err());
        assert!(validate_cron_expression("0 5 * * $(whoami)").is_err());
        assert!(validate_cron_expression("0 5 * * `id`").is_err());
    }

    #[test]
    fn command_length_limit() {
        let long_command = "a".repeat(MAX_COMMAND_LEN + 1);
        assert!(validate_cron_command(&long_command).is_err());
    }

    #[test]
    fn command_null_bytes() {
        assert!(validate_cron_command("echo\0hello").is_err());
    }

    #[test]
    fn command_valid() {
        assert!(validate_cron_command("/usr/bin/php /var/www/cron.php").is_ok());
        assert!(validate_cron_command("a".repeat(MAX_COMMAND_LEN).as_str()).is_ok());
    }
}
