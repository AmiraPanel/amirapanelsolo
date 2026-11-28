//! Panel self-backup service.
//!
//! Creates a compressed archive of the panel's critical configuration,
//! database, SSL certificates, and mail credentials. Used by both the
//! daemon (scheduled daily at 03:00) and the CLI (`backup-panel`).

use chrono::Utc;
use sqlx::PgPool;
use uuid::Uuid;

/// Directory where panel backup archives are stored.
const BACKUP_DIR: &str = "/opt/amira-solo/backups/panel";

/// Maximum number of backup archives to retain.
const RETENTION_COUNT: usize = 7;

/// Lock file path to prevent concurrent backup runs.
const LOCK_FILE: &str = "/opt/amira-solo/backups/panel/.backup.lock";

/// System user the panel runs as (owner of the backup tree).
const SERVICE_USER: &str = "amira";

/// Execute a full panel self-backup.
///
/// Creates a tar.gz archive containing:
/// - PostgreSQL dump of the panel database (name read from the live connection)
/// - `/opt/amira-solo/config/solo.toml`
/// - `/opt/amira-solo/config/.credentials`
/// - `/opt/amira-solo/ssl/` directory
/// - `/etc/dovecot/users`
///
/// The archive is stored in [`BACKUP_DIR`] and logged to the `panel_backups`
/// table. Old archives beyond [`RETENTION_COUNT`] are automatically removed.
///
/// Uses a file lock to prevent concurrent backup runs (CLI + daemon overlap).
///
/// Returns the absolute path to the created archive on success.
#[allow(clippy::module_name_repetitions)]
/// Make sure the panel's backup directory exists and the service user can
/// write into it, repairing a root-owned directory once.
///
/// Same root cause as [`open_run_lock`]: a run as root (or a restore) leaves
/// `backups/panel` owned by `root`, and every later scheduled run then fails
/// with a bare "Permission denied" that names no path.
async fn ensure_backup_dir() -> Result<(), String> {
    if tokio::fs::create_dir_all(BACKUP_DIR).await.is_ok() {
        let probe = std::path::Path::new(BACKUP_DIR).join(".amira-write-probe");
        match tokio::fs::write(&probe, b"").await {
            Ok(()) => {
                let _ = tokio::fs::remove_file(&probe).await;
                return Ok(());
            }
            Err(e) if e.kind() != std::io::ErrorKind::PermissionDenied => {
                return Err(format!("backup directory {BACKUP_DIR} is not usable: {e}"))
            }
            Err(_) => {}
        }
    }
    let owner = format!("{SERVICE_USER}:{SERVICE_USER}");
    let ok = crate::sudo::Sudo::new()
        .args(["-n", "chown", "-R", &owner, "--", BACKUP_DIR])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        return Err(format!(
            "backup directory {BACKUP_DIR} is not writable by {SERVICE_USER} \
             (run `chown -R {owner} {BACKUP_DIR}`)"
        ));
    }
    tracing::warn!(dir = BACKUP_DIR, "panel backup directory was not owned by {SERVICE_USER}; ownership repaired");
    Ok(())
}

/// Open (creating if needed) the run lock, repairing its ownership once.
///
/// A lock file left behind by a run as `root` — an early manual
/// `amira-cli`/daemon invocation, or a restore — is `root:root 0644`, and the
/// panel runs as `amira`: every later scheduled run then dies with
/// "failed to open lock file: Permission denied" forever. The dev box silently
/// had no panel backup for seven months because of exactly this. Repair it
/// through the anchored `sudo chown amira:amira -- /opt/amira*/backups/*` rule
/// and retry once; only then give up, with the fix in the message.
fn open_run_lock() -> Result<std::fs::File, String> {
    fn open() -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(LOCK_FILE)
    }
    match open() {
        Ok(f) => Ok(f),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let owner = format!("{SERVICE_USER}:{SERVICE_USER}");
            let repaired = std::process::Command::new("sudo")
                .args(crate::sudo::rewrite_strs(&["-n", "chown", &owner, "--", LOCK_FILE]))
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if repaired {
                tracing::warn!(
                    lock = LOCK_FILE,
                    "panel backup lock file was not owned by {SERVICE_USER}; ownership repaired"
                );
            }
            open().map_err(|e2| {
                format!(
                    "failed to open lock file: {e2} (it is not writable by {SERVICE_USER}; \
                     run `chown {owner} {LOCK_FILE}`)"
                )
            })
        }
        Err(e) => Err(format!("failed to open lock file: {e}")),
    }
}

pub async fn execute_panel_backup(
    db: &PgPool,
    _encryption_key: Option<&[u8; 32]>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    // Ensure the backup output directory exists before acquiring the lock.
    ensure_backup_dir().await?;

    // Acquire an exclusive file lock to prevent concurrent backup runs.
    let lock_file = open_run_lock()?;

    use std::os::unix::io::AsRawFd;
    let fd = lock_file.as_raw_fd();
    let lock_result = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if lock_result != 0 {
        return Err("another panel backup is already in progress".into());
    }

    // The lock is held until `lock_file` is dropped at the end of this function.
    let result = execute_backup_inner(db).await;

    // Explicitly drop the lock file to release the flock.
    drop(lock_file);

    result
}

/// Inner backup logic, called while holding the file lock.
async fn execute_backup_inner(
    db: &PgPool,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    // Dump whatever database this panel is actually connected to (Solo uses
    // `amira_solo`; the old hardcoded `amira` was Pro's name and made every
    // self-backup fail silently).
    let db_name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(db)
        .await?;

    let started_at = Utc::now();
    let timestamp = started_at.format("%Y%m%d_%H%M%S");
    let archive_name = format!("panel_backup_{timestamp}.tar.gz");
    let archive_path = format!("{BACKUP_DIR}/{archive_name}");

    // Insert an in-progress record so we can update it on success or failure.
    let record_id: (Uuid,) = sqlx::query_as(
        "INSERT INTO panel_backups (file_path, status, started_at) \
         VALUES ($1, 'in_progress', $2) \
         RETURNING id",
    )
    .bind(&archive_path)
    .bind(started_at)
    .fetch_one(db)
    .await?;
    let record_id = record_id.0;

    match do_backup(&archive_path, &timestamp.to_string(), &db_name).await {
        Ok(size_bytes) => {
            sqlx::query(
                "UPDATE panel_backups \
                 SET status = 'completed', size_bytes = $2, completed_at = NOW() \
                 WHERE id = $1",
            )
            .bind(record_id)
            .bind(size_bytes)
            .execute(db)
            .await?;

            tracing::info!(
                path = %archive_path,
                size_bytes,
                "Panel self-backup completed"
            );

            // Remove archives beyond the retention limit (files + DB records).
            enforce_retention(BACKUP_DIR, db).await;

            Ok(archive_path)
        }
        Err(e) => {
            let msg = format!("{e}");
            let _ = sqlx::query(
                "UPDATE panel_backups \
                 SET status = 'failed', error_message = $2, completed_at = NOW() \
                 WHERE id = $1",
            )
            .bind(record_id)
            .bind(&msg)
            .execute(db)
            .await;

            Err(e)
        }
    }
}

/// Check whether a panel backup archive already exists for today's date (UTC).
///
/// This is used by the daemon to avoid creating duplicate daily backups.
pub async fn backup_exists_for_today() -> bool {
    let today = Utc::now().format("%Y%m%d").to_string();
    let prefix = format!("panel_backup_{today}");

    let Ok(mut entries) = tokio::fs::read_dir(BACKUP_DIR).await else {
        return false;
    };

    while let Ok(Some(entry)) = entries.next_entry().await {
        if let Some(name) = entry.file_name().to_str() {
            if name.starts_with(&prefix) && name.ends_with(".tar.gz") {
                return true;
            }
        }
    }

    false
}

/// Perform the actual backup work: dump database, copy config files, create
/// the tar.gz archive, and clean up the staging directory.
///
/// Returns the archive size in bytes on success.
async fn do_backup(
    archive_path: &str,
    timestamp: &str,
    db_name: &str,
) -> Result<i64, Box<dyn std::error::Error + Send + Sync>> {
    // Ensure the backup output directory exists.
    tokio::fs::create_dir_all(BACKUP_DIR).await?;

    // Create a temporary staging directory.
    let staging_dir = format!("{BACKUP_DIR}/.staging_{timestamp}");
    tokio::fs::create_dir_all(&staging_dir).await?;

    // Ensure cleanup happens even on early errors.
    let result = stage_files(&staging_dir, archive_path, db_name).await;
    // The staging tree contains root-owned copies (ssl/, dovecot users) made
    // by `sudo cp -a`, so an unprivileged remove_dir_all leaves it behind.
    if tokio::fs::remove_dir_all(&staging_dir).await.is_err()
        || tokio::fs::metadata(&staging_dir).await.is_ok()
    {
        let out = crate::sudo::Sudo::new()
            .args(["rm", "-rf", "--", &staging_dir])
            .output()
            .await;
        match out {
            Ok(o) if o.status.success() => {}
            _ => tracing::warn!(path = %staging_dir, "failed to remove backup staging directory"),
        }
    }
    result
}

/// Stage all files into the temporary directory and create the archive.
async fn stage_files(
    staging_dir: &str,
    archive_path: &str,
    db_name: &str,
) -> Result<i64, Box<dyn std::error::Error + Send + Sync>> {
    // 1. PostgreSQL database dump
    tracing::debug!("Dumping PostgreSQL database...");
    let pg_output = crate::sudo::Sudo::new()
        .args(["-u", "postgres", "pg_dump", db_name])
        .output()
        .await?;

    if !pg_output.status.success() {
        let stderr = String::from_utf8_lossy(&pg_output.stderr);
        return Err(format!("pg_dump failed: {stderr}").into());
    }
    tokio::fs::write(
        format!("{staging_dir}/amira_database.sql"),
        &pg_output.stdout,
    )
    .await?;

    // 2. Copy configuration files
    tracing::debug!("Copying configuration files...");
    copy_if_exists(
        "/opt/amira-solo/config/solo.toml",
        &format!("{staging_dir}/amira.toml"),
    )
    .await;
    copy_if_exists(
        "/opt/amira-solo/config/.credentials",
        &format!("{staging_dir}/.credentials"),
    )
    .await;

    // 3. Copy SSL directory
    tracing::debug!("Copying SSL certificates...");
    let ssl_dest = format!("{staging_dir}/ssl");
    if tokio::fs::metadata("/opt/amira-solo/ssl").await.is_ok() {
        let output = crate::sudo::Sudo::new()
            .args(["cp", "-a", "--", "/opt/amira-solo/ssl", &ssl_dest])
            .output()
            .await?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(stderr = %stderr, "Failed to copy SSL directory");
        }
    }

    // 4. Copy Dovecot users file
    tracing::debug!("Copying Dovecot users file...");
    copy_if_exists(
        "/etc/dovecot/users",
        &format!("{staging_dir}/dovecot_users"),
    )
    .await;

    // 5. Create tar.gz archive from the staging directory
    tracing::debug!("Creating archive...");
    let tar_output = crate::sudo::Sudo::new()
        .args(["tar", "czf", archive_path, "-C", staging_dir, "."])
        .output()
        .await?;

    if !tar_output.status.success() {
        let stderr = String::from_utf8_lossy(&tar_output.stderr);
        return Err(format!("tar failed: {stderr}").into());
    }

    // 6. Hand ownership to the panel user and set restrictive permissions.
    // The archive is created by `sudo tar` as root:root; without this chown the
    // panel process (running as `amira`) cannot open it for off-site upload,
    // which then silently fails while reporting success.
    let chown_output = crate::sudo::Sudo::new()
        .args(["chown", "amira:amira", "--", archive_path])
        .output()
        .await?;
    if !chown_output.status.success() {
        tracing::warn!("Failed to chown backup archive to amira:amira (off-site upload may fail)");
    }
    // 0600 keeps the archive (credentials + DB dump) readable only by `amira`.
    let chmod_output = crate::sudo::Sudo::new()
        .args(["chmod", "0600", "--", archive_path])
        .output()
        .await?;
    if !chmod_output.status.success() {
        tracing::warn!("Failed to chmod backup archive to 0600");
    }

    // 7. Get archive size
    let meta = tokio::fs::metadata(archive_path).await?;
    #[allow(clippy::cast_possible_wrap)]
    let size_bytes = meta.len() as i64;

    Ok(size_bytes)
}

/// Copy a single file via `sudo cp`, logging a warning on failure.
async fn copy_if_exists(src: &str, dest: &str) {
    if tokio::fs::metadata(src).await.is_err() {
        tracing::warn!(path = src, "Source file not found, skipping");
        return;
    }

    let result = crate::sudo::Sudo::new()
        .args(["cp", "-a", "--", src, dest])
        .output()
        .await;

    match result {
        Ok(output) if !output.status.success() => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(src, stderr = %stderr, "Failed to copy file");
        }
        Err(e) => {
            tracing::warn!(src, error = %e, "Failed to run cp command");
        }
        _ => {}
    }
}

/// Remove the oldest `.tar.gz` files in `dir` so that at most
/// [`RETENTION_COUNT`] archives remain. Also marks the corresponding
/// `panel_backups` DB rows as `'pruned'`.
async fn enforce_retention(dir: &str, db: &PgPool) {
    let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
        return;
    };

    let mut archives: Vec<(String, std::time::SystemTime)> = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".tar.gz") {
            continue;
        }
        if let Ok(meta) = entry.metadata().await {
            if let Ok(modified) = meta.modified() {
                archives.push((format!("{dir}/{name_str}"), modified));
            }
        }
    }

    if archives.len() <= RETENTION_COUNT {
        return;
    }

    // Sort newest-first so we can remove the tail.
    archives.sort_by(|a, b| b.1.cmp(&a.1));

    for (path, _) in &archives[RETENTION_COUNT..] {
        if let Err(e) = tokio::fs::remove_file(path).await {
            tracing::warn!(path, error = %e, "Failed to remove old panel backup");
        } else {
            tracing::info!(path, "Removed old panel backup (retention enforcement)");

            // Mark the corresponding DB record as pruned.
            let _ = sqlx::query("UPDATE panel_backups SET status = 'pruned' WHERE file_path = $1")
                .bind(path)
                .execute(db)
                .await;
        }
    }
}
