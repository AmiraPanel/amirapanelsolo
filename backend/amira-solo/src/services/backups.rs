//! Backup creation, restore, and schedule management.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{MysqlConfig, PostgresUserConfig};
use crate::error::AppError;
use crate::services::pg_user_db;
use crate::models::backup::{
    Backup, BackupSchedule, CreateBackupRequest, CreateScheduleRequest, UpdateScheduleRequest,
};

/// Maximum number of concurrent (in_progress) backups per account.
const MAX_CONCURRENT_BACKUPS: i64 = 3;
pub(crate) const BACKUP_ROOT: &str = "/opt/amira-solo/backups";

/// Resolve a database-supplied backup path and prove it is a regular file
/// inside the product's backup tree. Call this immediately before every read
/// so a stale earlier check cannot authorize a replaced path.
pub async fn resolve_backup_file(path: &str) -> Result<std::path::PathBuf, AppError> {
    let root = tokio::fs::canonicalize(BACKUP_ROOT)
        .await
        .map_err(|e| AppError::Io(format!("failed to resolve backup directory: {e}")))?;
    let link_metadata = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|e| AppError::Io(format!("failed to inspect backup file path: {e}")))?;
    if link_metadata.file_type().is_symlink() {
        return Err(AppError::Validation(
            "Backup path must not be a symbolic link".to_owned(),
        ));
    }
    let resolved = tokio::fs::canonicalize(path)
        .await
        .map_err(|e| AppError::Io(format!("failed to resolve backup file path: {e}")))?;
    if !resolved.starts_with(&root) {
        return Err(AppError::Validation(
            "Backup file path is outside the allowed backup directory".to_owned(),
        ));
    }
    let metadata = tokio::fs::metadata(&resolved)
        .await
        .map_err(|e| AppError::Io(format!("failed to inspect backup file: {e}")))?;
    if !metadata.is_file() {
        return Err(AppError::Validation(
            "Backup path does not reference a regular file".to_owned(),
        ));
    }
    Ok(resolved)
}

async fn resolve_backup_file_if_exists(path: &str) -> Result<Option<PathBuf>, AppError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(_) => resolve_backup_file(path).await.map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AppError::Io(format!(
            "failed to inspect backup file before deletion: {e}"
        ))),
    }
}

/// Regex for validating names used in shell commands / file paths.
/// MySQL database names as cPanel creates them may hold capitals
/// (`exampleshop_WP`); the name is passed as one argv item, never a shell
/// word, so ASCII letters, digits, `_` and `-` (not leading) are safe.
pub(crate) fn is_safe_db_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Only allows lowercase letters, digits, underscores, and hyphens.
fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Validate that a domain name is safe for use in file paths.
pub(crate) fn is_safe_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !domain.contains("..")
}

/// Get the list of domain names owned by an account.
async fn get_account_domains(db: &PgPool, account_id: Uuid) -> Result<Vec<String>, AppError> {
    let domains: Vec<(String,)> =
        sqlx::query_as("SELECT domain FROM domains WHERE account_id = $1")
            .bind(account_id)
            .fetch_all(db)
            .await?;
    Ok(domains.into_iter().map(|(d,)| d).collect())
}


async fn validate_backup_destination(
    _db: &PgPool,
    destination_id: Option<Uuid>,
    _account_id: Uuid,
) -> Result<(), AppError> {
    match destination_id {
        None => Ok(()),
        Some(_) => Err(AppError::Validation(REMOTE_NEEDS_FULL.to_owned())),
    }
}

pub(crate) async fn create_private_directory(path: &str) -> Result<(), AppError> {
    tokio::fs::create_dir_all(path)
        .await
        .map_err(|e| AppError::Io(format!("failed to create private backup directory: {e}")))?;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .await
        .map_err(|e| AppError::Io(format!("failed to secure backup directory: {e}")))
}

/// Canonicalize `path` as root via `sudo realpath -e --`.
///
/// The panel runs as `amira`, which cannot traverse a `0750 usr_x:usr_x`
/// tenant home (nor the `0700 vmail` maildirs), so an in-process
/// `tokio::fs::canonicalize` fails with `EACCES` and every `files`/`full`
/// backup dies with "failed to inspect account web root: Permission denied".
/// Every other step in this module already runs through `sudo`.
pub(crate) async fn sudo_canonicalize(path: &Path, description: &str) -> Result<PathBuf, AppError> {
    let output = crate::sudo::Sudo::new()
        .arg("realpath")
        .arg("-e")
        .arg("--")
        .arg(path)
        .output()
        .await
        .map_err(|e| {
            AppError::Io(format!(
                "failed to resolve {description} ({}): {e}",
                path.display()
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::Io(format!(
            "failed to resolve {description} ({}): {stderr}",
            path.display()
        )));
    }
    let resolved = String::from_utf8(output.stdout)
        .map_err(|_| AppError::Io(format!("{description} path is not valid UTF-8")))?;
    let resolved = resolved.trim_end_matches(['\r', '\n']);
    if resolved.is_empty() {
        return Err(AppError::Io(format!(
            "realpath returned an empty {description} path"
        )));
    }
    Ok(PathBuf::from(resolved))
}

/// `sudo test -e <path>` — the privileged form of `Path::exists()`.
pub(crate) async fn sudo_path_exists(path: &Path) -> bool {
    crate::sudo::Sudo::new()
        .arg("test")
        .arg("-e")
        .arg(path)
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// `sudo test -d <path>` — the privileged form of `metadata().is_dir()`.
async fn sudo_is_dir(path: &Path) -> bool {
    crate::sudo::Sudo::new()
        .arg("test")
        .arg("-d")
        .arg(path)
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Directory probe for a tar source.
///
/// The staging directories (`full_tmp_*`, `db_tmp_*`, `email_tmp_*`) live under
/// the panel's own `BACKUP_ROOT/<account>/`, created `0700 amira` by
/// `create_private_directory`, so `amira` can stat them itself. sudoers has
/// no `test -d /opt/amira-solo/...` rule (and needs none). Tenant web
/// roots under 0750 homes still need the privileged probe.
async fn backup_source_is_dir(path: &Path) -> bool {
    if probe_in_process(path) {
        return tokio::fs::symlink_metadata(path)
            .await
            .map(|m| m.is_dir())
            .unwrap_or(false);
    }
    sudo_is_dir(path).await
}

/// True for paths inside the panel-owned backup tree (see `backup_source_is_dir`).
fn probe_in_process(path: &Path) -> bool {
    path.starts_with(BACKUP_ROOT)
}

/// What a file name in `BACKUP_ROOT/<account>/` is to backup `id`.
#[derive(Debug, PartialEq, Eq)]
enum BackupArtifact {
    /// A staging directory (`full_tmp_<id>`, `db_tmp_<id>`, `email_tmp_<ts>_<id>`).
    WorkDir,
    /// The archive (`<ts>_<id>_<type>_<mode>.tar.gz`) or snapshot (`<ts>_<id>_<type>.snar`).
    File,
}

fn backup_artifact_kind(name: &str, id: &str) -> Option<BackupArtifact> {
    if name.contains('/') || name.starts_with('.') {
        return None;
    }
    if name == format!("full_tmp_{id}")
        || name == format!("db_tmp_{id}")
        || (name.starts_with("email_tmp_") && name.ends_with(&format!("_{id}")))
    {
        return Some(BackupArtifact::WorkDir);
    }
    if name.contains(&format!("_{id}_")) && (name.ends_with(".tar.gz") || name.ends_with(".snar")) {
        return Some(BackupArtifact::File);
    }
    None
}

/// Remove the backup folder of a deleted account. The folder is the panel's
/// own (`amira`, 0700); a root-owned staging leftover inside it is removed
/// with the same helper the job cleanup uses. Best effort.
pub(crate) async fn remove_account_backup_dir(account_id: Uuid) {
    let dir = PathBuf::from(format!("{BACKUP_ROOT}/{account_id}"));
    match tokio::fs::symlink_metadata(&dir).await {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
        Ok(_) => {
            tracing::warn!(path = %dir.display(), "account backup path is not a directory; left alone");
            return;
        }
        Err(_) => return,
    }
    if tokio::fs::remove_dir_all(&dir).await.is_ok() {
        return;
    }
    // Something root-owned inside (an interrupted job's staging directory):
    // clear those through the helper, then try again.
    for sub in [dir.clone(), dir.join("snapshots")] {
        let Ok(mut entries) = tokio::fs::read_dir(&sub).await else { continue };
        while let Ok(Some(entry)) = entries.next_entry().await {
            if entry.file_type().await.is_ok_and(|t| t.is_dir()) {
                if let Some(p) = entry.path().to_str() {
                    let _ = remove_backup_work_directory(p).await;
                }
            }
        }
    }
    if let Err(e) = tokio::fs::remove_dir_all(&dir).await {
        tracing::warn!(path = %dir.display(), error = %e, "backup folder of a deleted account not removed");
    }
}

/// Remove everything a backup job left on disk: its staging directory and,
/// when `include_files`, a partial archive/snapshot. Called when a job fails
/// and when a backup record is deleted. Best effort: problems are logged.
pub(crate) async fn cleanup_backup_artifacts(account_id: Uuid, backup_id: Uuid, include_files: bool) {
    let id = backup_id.to_string();
    let account_dir = PathBuf::from(format!("{BACKUP_ROOT}/{account_id}"));
    for dir in [account_dir.clone(), account_dir.join("snapshots")] {
        let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            match backup_artifact_kind(&name, &id) {
                Some(BackupArtifact::WorkDir) => {
                    if let Some(p) = path.to_str() {
                        if let Err(e) = remove_backup_work_directory(p).await {
                            tracing::warn!(path = p, error = %e, "Failed to remove backup staging directory");
                        }
                    }
                }
                Some(BackupArtifact::File) if include_files => {
                    // The parent directory is amira's own 0700 dir, so even a
                    // root-owned partial archive can be unlinked in-process.
                    if let Err(e) = tokio::fs::remove_file(&path).await {
                        if e.kind() != std::io::ErrorKind::NotFound {
                            tracing::warn!(path = %path.display(), error = %e, "Failed to remove partial backup file");
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

async fn resolve_directory_within(
    path: &Path,
    allowed_root: &Path,
    description: &str,
) -> Result<PathBuf, AppError> {
    let canonical_root = sudo_canonicalize(allowed_root, &format!("{description} root")).await?;
    // A path the account's own view cannot resolve (a link to a folder
    // it may not enter, a missing folder) is the request's problem, not a
    // server error.
    let canonical = sudo_canonicalize(path, description).await.map_err(|e| {
        tracing::warn!(error = %e, path = %path.display(), "backup/restore folder does not resolve");
        AppError::Validation(format!(
            "{description} ({}) must be an existing folder, not a symbolic link",
            path.display()
        ))
    })?;

    // The leaf itself must not be a symlink: resolving the PARENT and
    // re-appending the original file name reproduces the pre-sudo
    // `symlink_metadata()` check without needing an lstat we cannot perform.
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        let canonical_parent =
            sudo_canonicalize(parent, &format!("{description} parent")).await?;
        if canonical != canonical_parent.join(name) {
            return Err(AppError::Validation(format!(
                "{description} must not be a symbolic link"
            )));
        }
    }

    if canonical == canonical_root || !canonical.starts_with(&canonical_root) {
        return Err(AppError::Validation(format!(
            "{description} resolves outside its allowed directory"
        )));
    }
    if !sudo_is_dir(&canonical).await {
        return Err(AppError::Validation(format!(
            "{description} is not a directory"
        )));
    }
    Ok(canonical)
}

async fn resolve_account_web_root(username: &str) -> Result<PathBuf, AppError> {
    if !is_safe_name(username) {
        return Err(AppError::Validation("Invalid account username".to_owned()));
    }
    let home_base = sudo_canonicalize(Path::new("/home"), "home directory root").await?;
    let account_home = PathBuf::from(format!("/home/{username}"));
    let canonical_home = sudo_canonicalize(&account_home, "account home directory").await?;
    if canonical_home == home_base || !canonical_home.starts_with(&home_base) {
        return Err(AppError::Validation(
            "Account home directory resolves outside /home".to_owned(),
        ));
    }
    resolve_directory_within(
        &account_home.join("public_html"),
        &canonical_home,
        "account web root",
    )
    .await
}

async fn resolve_mail_directory(domain: &str) -> Result<PathBuf, AppError> {
    if !is_safe_domain(domain) {
        return Err(AppError::Validation("Invalid mail domain".to_owned()));
    }
    resolve_directory_within(
        &PathBuf::from("/var/mail/vhosts").join(domain),
        Path::new("/var/mail/vhosts"),
        "mail directory",
    )
    .await
}

async fn ensure_mail_restore_directory(domain: &str) -> Result<PathBuf, AppError> {
    if !is_safe_domain(domain) {
        return Err(AppError::Validation("Invalid mail domain".to_owned()));
    }
    let mail_root = sudo_canonicalize(Path::new("/var/mail/vhosts"), "mail root").await?;
    let destination = mail_root.join(domain);
    // `sudo test -e` rather than an in-process lstat: /var/mail/vhosts/<domain>
    // is 0700 vmail:vmail and `amira` cannot stat inside it. The symlink check
    // itself lives in resolve_directory_within below.
    if !sudo_path_exists(&destination).await {
        let destination_str = destination.to_str().ok_or_else(|| {
            AppError::Io("mail restore destination is not valid UTF-8".to_owned())
        })?;
        run_sudo_checked(
            "mkdir",
            &["-p", "--", destination_str],
            "mail restore directory creation",
        )
        .await?;
    }
    resolve_directory_within(&destination, &mail_root, "mail restore destination").await
}

pub(crate) async fn run_sudo_checked(program: &str, args: &[&str], description: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .arg(program)
        .args(args)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to run {description}: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "{description} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

async fn remove_backup_work_directory(path: &str) -> Result<(), AppError> {
    let canonical_root = tokio::fs::canonicalize(BACKUP_ROOT)
        .await
        .map_err(|e| AppError::Io(format!("failed to resolve backup root: {e}")))?;
    let canonical = tokio::fs::canonicalize(path)
        .await
        .map_err(|e| AppError::Io(format!("failed to resolve backup work directory: {e}")))?;
    let name = canonical
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if !canonical.starts_with(&canonical_root)
        || !(name.starts_with("db_tmp_")
            || name.starts_with("full_tmp_")
            || name.starts_with("email_tmp_")
            || name == "full_stage")
    {
        return Err(AppError::Validation(
            "Refusing to remove an invalid backup work directory".to_owned(),
        ));
    }
    let canonical = canonical
        .to_str()
        .ok_or_else(|| AppError::Io("backup work directory is not valid UTF-8".to_owned()))?;
    run_sudo_checked(
        "rm",
        &["-rf", "--", canonical],
        "backup work directory cleanup",
    )
    .await
}

pub(crate) fn mysql_command(program: &str, config: &MysqlConfig) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(program);
    command
        .env("MYSQL_PWD", &config.root_password)
        .args(["-h", &config.host])
        .args(["-P", &config.port.to_string()])
        .args(["-u", &config.root_user]);
    command
}

pub(crate) async fn dump_mysql_database(
    config: &MysqlConfig,
    database: &str,
    destination: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if !is_safe_db_name(database) {
        return Err("invalid database name".into());
    }
    let output = mysql_command("mysqldump", config)
        .args(["--single-transaction", database])
        .output()
        .await?;
    if !output.status.success() {
        return Err(format!(
            "mysqldump failed for {database}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    tokio::fs::write(destination, &output.stdout).await?;
    Ok(())
}

// ── PostgreSQL databases ─────────────────────────────────────────────────
//
// Archive layout: a `database` backup holds `<db>.sql` (MySQL) and
// `pgsql/<db>.dump` (PostgreSQL) at its root; a `full` backup holds the same
// under `databases/`. The PostgreSQL dumps sit in their own folder because a
// MySQL and a PostgreSQL database may share a name, and because the MySQL
// importer only looks at `*.sql` files directly in `databases/` — so archives
// made before PostgreSQL was backed up (no `pgsql/` folder) restore exactly
// as before, and old panels ignore the new folder.
//
// Dumps use pg_dump's custom format (`-Fc`) and are restored with pg_restore,
// which executes the archive's SQL directly — no psql client commands (`\!`)
// can run. Both tools connect to the hosting cluster as the admin role
// (password in PGPASSWORD, never in argv) and run as the database's owner
// role (`--role`), see pg_user_db::acquire_backup_owner. No sudo is involved.

/// Folder holding PostgreSQL dumps inside an archive's database folder.
const PG_DUMP_DIR: &str = "pgsql";
/// Extension of a PostgreSQL dump (pg_dump custom format).
const PG_DUMP_EXT: &str = "dump";

/// A PostgreSQL database name the backup code accepts (the same rule as
/// pg_user_db's identifier check, lower-case as the panel creates them).
fn is_safe_pg_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// File name of a database's dump inside [`PG_DUMP_DIR`].
fn pg_dump_file_name(database: &str) -> String {
    format!("{database}.{PG_DUMP_EXT}")
}

/// The database a file in [`PG_DUMP_DIR`] is the dump of, if it is one.
fn pg_dump_database_name(path: &Path) -> Option<&str> {
    if path.extension().and_then(|e| e.to_str()) != Some(PG_DUMP_EXT) {
        return None;
    }
    let stem = path.file_stem()?.to_str()?;
    is_safe_pg_name(stem).then_some(stem)
}

/// pg_dump arguments: custom format, written straight to `destination`,
/// without ownership or GRANTs (restored objects belong to the owner role;
/// grants to other database users come back from the database's default
/// privileges or are re-granted in the panel).
fn pg_dump_args(
    config: &PostgresUserConfig,
    database: &str,
    owner: &str,
    destination: &str,
) -> Vec<String> {
    vec![
        format!("--host={}", config.host),
        format!("--port={}", config.port),
        format!("--username={}", config.admin_user),
        "--no-password".to_owned(),
        format!("--role={owner}"),
        "--format=custom".to_owned(),
        "--no-owner".to_owned(),
        "--no-privileges".to_owned(),
        format!("--file={destination}"),
        format!("--dbname={database}"),
    ]
}

/// pg_restore arguments: replace the objects in the dump (`--clean
/// --if-exists`) in one transaction, so a failed restore leaves the database
/// as it was.
fn pg_restore_args(
    config: &PostgresUserConfig,
    database: &str,
    owner: &str,
    dump: &str,
) -> Vec<String> {
    vec![
        format!("--host={}", config.host),
        format!("--port={}", config.port),
        format!("--username={}", config.admin_user),
        "--no-password".to_owned(),
        format!("--role={owner}"),
        "--no-owner".to_owned(),
        "--no-privileges".to_owned(),
        "--clean".to_owned(),
        "--if-exists".to_owned(),
        "--single-transaction".to_owned(),
        "--exit-on-error".to_owned(),
        format!("--dbname={database}"),
        dump.to_owned(),
    ]
}

/// Run pg_dump/pg_restore with the admin password in the environment.
async fn run_pg_tool(
    program: &str,
    config: &PostgresUserConfig,
    args: &[String],
) -> Result<(), String> {
    let output = tokio::process::Command::new(program)
        .env("PGPASSWORD", &config.admin_password)
        .env("PGCONNECT_TIMEOUT", "15")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| format!("could not run {program}: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let mut stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if !config.admin_password.is_empty() {
        stderr = stderr.replace(&config.admin_password, "[REDACTED]");
    }
    Err(stderr.chars().take(2000).collect())
}

/// PostgreSQL databases the account owns per the panel's `databases` table,
/// as `(name, owner role)`.
async fn get_user_pg_databases(
    db: &PgPool,
    account_id: Uuid,
) -> Result<Vec<(String, String)>, AppError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT name, db_user FROM databases \
         WHERE account_id = $1 AND db_type = 'postgresql' ORDER BY name",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    for (name, owner) in &rows {
        if !is_safe_pg_name(name) || !is_safe_pg_name(owner) {
            return Err(AppError::Validation(format!(
                "Account contains an invalid PostgreSQL database name: {name}"
            )));
        }
    }
    Ok(rows)
}

/// Dump one PostgreSQL database to `destination` as its owner role.
async fn dump_pg_database(
    config: &PostgresUserConfig,
    database: &str,
    panel_owner: &str,
    destination: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if !is_safe_pg_name(database) {
        return Err("invalid PostgreSQL database name".into());
    }
    let owner = pg_user_db::database_owner(config, database)
        .await?
        .ok_or_else(|| {
            format!("PostgreSQL database {database} does not exist on the hosting server")
        })?;
    if owner != panel_owner {
        tracing::warn!(
            database,
            owner,
            panel_owner,
            "PostgreSQL database owner differs from the panel record; dumping as the real owner"
        );
    }
    pg_user_db::acquire_backup_owner(config, &owner).await?;
    let result = run_pg_tool(
        "pg_dump",
        config,
        &pg_dump_args(config, database, &owner, destination),
    )
    .await;
    pg_user_db::release_backup_owner(config, &owner).await;
    result.map_err(|e| format!("pg_dump failed for {database}: {e}").into())
}

/// Dump every PostgreSQL database of the account into `<parent>/pgsql/`.
/// Creates nothing when the account has none.
async fn dump_account_pg_databases(
    db: &PgPool,
    account_id: Uuid,
    pg_config: Option<&PostgresUserConfig>,
    parent: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let pg_dbs = get_user_pg_databases(db, account_id).await?;
    if pg_dbs.is_empty() {
        return Ok(());
    }
    let pg_config = pg_config.ok_or("PostgreSQL is not configured")?;
    create_private_directory(parent).await?;
    let pg_dir = format!("{parent}/{PG_DUMP_DIR}");
    create_private_directory(&pg_dir).await?;
    for (name, owner) in &pg_dbs {
        let dump_path = format!("{pg_dir}/{}", pg_dump_file_name(name));
        dump_pg_database(pg_config, name, owner, &dump_path).await?;
    }
    Ok(())
}

/// A dump that uses PostGIS: create the extension through the panel's root
/// helper (the owner role may not), and write a restore list without its
/// EXTENSION and COMMENT entries next to the dump. `None` when nothing needs
/// that.
async fn prepare_helper_extensions(database: &str, dump: &str) -> Result<Option<String>, AppError> {
    let output = tokio::process::Command::new("pg_restore")
        .args(["--list", dump])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("could not run pg_restore: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "could not read the PostgreSQL dump of {database} ({dump}): {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let (extensions, list) =
        pg_user_db::split_helper_extensions(&String::from_utf8_lossy(&output.stdout));
    if extensions.is_empty() {
        return Ok(None);
    }
    for ext in &extensions {
        pg_user_db::set_extension(database, ext, true).await.map_err(|e| {
            AppError::SystemCommand(format!("database restore failed for {database}: {e}"))
        })?;
    }
    let list_path = format!("{dump}.list");
    tokio::fs::write(&list_path, list).await.map_err(|e| {
        AppError::Io(format!("could not write the restore list for {database} ({list_path}): {e}"))
    })?;
    Ok(Some(list_path))
}

/// Restore one PostgreSQL dump, recreating the database (and, if it is gone,
/// its owner role) first when it no longer exists.
async fn restore_pg_database(
    config: &PostgresUserConfig,
    database: &str,
    panel_owner: &str,
    dump: &Path,
) -> Result<(), AppError> {
    let dump = dump
        .to_str()
        .ok_or_else(|| AppError::Io(format!("PostgreSQL dump path is not valid UTF-8: {}", dump.display())))?;
    let existing_owner = pg_user_db::database_owner(config, database).await?;
    let owner = existing_owner.clone().unwrap_or_else(|| panel_owner.to_owned());
    if existing_owner.is_none() && !pg_user_db::role_exists(config, &owner).await? {
        pg_user_db::create_owner_role_for_restore(config, &owner).await?;
        tracing::warn!(
            database,
            owner,
            "recreated the missing PostgreSQL owner role without a password; set a new one in the panel"
        );
    }
    pg_user_db::acquire_backup_owner(config, &owner).await?;
    let result = async {
        if existing_owner.is_none() {
            pg_user_db::create_database_for_restore(config, database, &owner).await?;
        }
        let mut args = pg_restore_args(config, database, &owner, dump);
        if let Some(list) = prepare_helper_extensions(database, dump).await? {
            // The dump stays the last (positional) argument.
            args.insert(args.len() - 1, format!("--use-list={list}"));
        }
        run_pg_tool("pg_restore", config, &args)
        .await
        .map_err(|e| AppError::SystemCommand(format!("database restore failed for {database}: {e}")))
    }
    .await;
    pg_user_db::release_backup_owner(config, &owner).await;
    result
}

/// Restore the PostgreSQL dumps in `dir` (an archive's `pgsql/` folder) for
/// databases the account owns. A missing folder — every archive made before
/// PostgreSQL was backed up — is not an error.
async fn restore_pg_dumps(
    dir: &Path,
    username: &str,
    owned_pg_dbs: &[(String, String)],
    pg_config: Option<&PostgresUserConfig>,
) -> Result<Vec<String>, AppError> {
    let mut warnings = Vec::new();
    match tokio::fs::symlink_metadata(dir).await {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(AppError::Validation(
                "PostgreSQL restore source is not a regular directory".to_owned(),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(warnings),
        Err(e) => {
            return Err(AppError::Io(format!(
                "failed to inspect PostgreSQL restore source ({}): {e}",
                dir.display()
            )))
        }
    }
    let mut entries = tokio::fs::read_dir(dir).await.map_err(|e| {
        AppError::Io(format!("failed to read PostgreSQL restore source ({}): {e}", dir.display()))
    })?;
    let mut dumps = Vec::new();
    while let Some(entry) = entries.next_entry().await.map_err(|e| {
        AppError::Io(format!("failed to read PostgreSQL restore source ({}): {e}", dir.display()))
    })? {
        dumps.push(entry.path());
    }
    dumps.sort();
    for path in dumps {
        let Some(db_name) = pg_dump_database_name(&path) else {
            continue;
        };
        let Some((_, panel_owner)) = owned_pg_dbs.iter().find(|(name, _)| name == db_name) else {
            tracing::warn!(
                db_name,
                username,
                "Skipping PostgreSQL dump for a database this account does not own"
            );
            warnings.push(format!("PostgreSQL dump of {db_name} not restored: the account does not own that database"));
            continue;
        };
        match tokio::fs::symlink_metadata(&path).await {
            Ok(meta) if meta.is_file() => {}
            _ => {
                tracing::warn!(db_name, "Skipping PostgreSQL dump that is not a regular file");
                warnings.push(format!("PostgreSQL dump of {db_name} not restored: not a regular file"));
                continue;
            }
        }
        let pg_config = pg_config
            .ok_or_else(|| AppError::BadRequest("PostgreSQL is not configured".to_owned()))?;
        restore_pg_database(pg_config, db_name, panel_owner, &path).await?;
    }
    Ok(warnings)
}

/// Create a backup — inserts a record and spawns a background task.
pub async fn create_backup(
    db: &PgPool,
    account_id: Uuid,
    req: CreateBackupRequest,
    encryption_key: Option<[u8; 32]>,
    mysql_config: Option<MysqlConfig>,
    pg_config: Option<PostgresUserConfig>,
) -> Result<Backup, AppError> {
    validate_backup_destination(db, req.destination_id, account_id).await?;
    // Validate backup_type.
    let valid_types = ["full", "files", "database", "email"];
    if !valid_types.contains(&req.backup_type.as_str()) {
        return Err(AppError::Validation(
            "backup_type must be one of: full, files, database, email".to_owned(),
        ));
    }

    // Validate backup_mode.
    let backup_mode = req.backup_mode.as_deref().unwrap_or("full");
    if !["full", "incremental"].contains(&backup_mode) {
        return Err(AppError::Validation(
            "backup_mode must be 'full' or 'incremental'".to_owned(),
        ));
    }

    // Incremental only supported for files and full backup types.
    if backup_mode == "incremental" && !["files", "full"].contains(&req.backup_type.as_str()) {
        return Err(AppError::Validation(
            "Incremental backups are only supported for 'files' and 'full' backup types".to_owned(),
        ));
    }

    // For incremental: find the latest completed full backup to use as parent.
    let (parent_backup_id, parent_snapshot) = if backup_mode == "incremental" {
        find_parent_backup(db, account_id, &req.backup_type).await?
    } else {
        (None, None)
    };

    // Lock the owning account while checking the quota and reserving the job.
    // This makes the limit exact even for simultaneous create requests.
    let mut tx = db.begin().await?;
    let account: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT system_username, home_directory FROM accounts WHERE id = $1 FOR UPDATE",
    )
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;

    let (username, home_dir) = match account {
        Some((Some(u), Some(h))) => (u, h),
        _ => {
            return Err(AppError::BadRequest(
                "Account has no system user provisioned".to_owned(),
            ))
        }
    };

    // Validate username before using in paths/commands.
    if !is_safe_name(&username) {
        return Err(AppError::Validation(
            "Account username contains invalid characters".to_owned(),
        ));
    }

    let (active_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM backups WHERE account_id = $1 AND status = 'in_progress'",
    )
    .bind(account_id)
    .fetch_one(&mut *tx)
    .await?;
    if active_count >= MAX_CONCURRENT_BACKUPS {
        return Err(AppError::BadRequest(format!(
            "Maximum of {MAX_CONCURRENT_BACKUPS} concurrent backups allowed. Wait for existing backups to complete."
        )));
    }

    // Snapshot only domains owned by this account.
    let domain_rows: Vec<(String,)> =
        sqlx::query_as("SELECT domain FROM domains WHERE account_id = $1")
            .bind(account_id)
            .fetch_all(&mut *tx)
            .await?;
    let domains: Vec<String> = domain_rows.into_iter().map(|(domain,)| domain).collect();

    // Insert backup record.
    let backup: Backup = sqlx::query_as(
        r#"INSERT INTO backups (account_id, backup_type, status, started_at, destination_id, backup_mode, parent_backup_id)
           VALUES ($1, $2, 'in_progress', NOW(), $3, $4, $5)
           RETURNING *"#,
    )
    .bind(account_id)
    .bind(&req.backup_type)
    .bind(req.destination_id)
    .bind(backup_mode)
    .bind(parent_backup_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    let backup_id = backup.id;
    let backup_type = req.backup_type.clone();
    let destination_id = req.destination_id;
    let pool = db.clone();
    let mode = backup_mode.to_owned();

    // Spawn background task.
    tokio::task::spawn(async move {
        let result = execute_backup_job(
            backup_id,
            &pool,
            &username,
            &home_dir,
            &backup_type,
            account_id,
            &domains,
            &mode,
            parent_snapshot.as_deref(),
            mysql_config.as_ref(),
            pg_config.as_ref(),
        )
        .await;
        match result {
            Ok((path, size, snapshot_path)) => {
                if let Err(e) = sqlx::query(
                    r#"UPDATE backups SET status = 'completed', file_path = $2,
                       size_bytes = $3, completed_at = NOW(), snapshot_path = $4 WHERE id = $1"#,
                )
                .bind(backup_id)
                .bind(&path)
                .bind(size)
                .bind(&snapshot_path)
                .execute(&pool)
                .await
                {
                    tracing::error!(backup_id = %backup_id, error = %e, "Failed to update backup status to completed");
                }
                tracing::info!(backup_id = %backup_id, "Backup completed");

                // Trigger remote upload if destination is configured.
                if let Some(dest_id) = destination_id {
                    if let Some(key) = encryption_key {
                        trigger_remote_upload(&pool, backup_id, account_id, &path, dest_id, &key)
                            .await;
                    } else {
                        // No encryption key — mark as failed so user knows.
                        let _ = sqlx::query(
                            "UPDATE backups SET remote_status = 'failed', remote_error = $2 WHERE id = $1",
                        )
                        .bind(backup_id)
                        .bind("Server missing backup encryption key for remote destinations")
                        .execute(&pool)
                        .await;
                        tracing::warn!(backup_id = %backup_id, "Skipping remote upload: no encryption key configured");
                    }
                }
            }
            Err(e) => {
                cleanup_backup_artifacts(account_id, backup_id, true).await;
                if let Err(db_err) = sqlx::query(
                    "UPDATE backups SET status = 'failed', error_message = $2 WHERE id = $1",
                )
                .bind(backup_id)
                .bind(format!("{e}"))
                .execute(&pool)
                .await
                {
                    tracing::error!(backup_id = %backup_id, error = %db_err, "Failed to update backup status to failed");
                }
                tracing::error!(backup_id = %backup_id, error = %e, "Backup failed");
            }
        }
    });

    Ok(backup)
}

/// Find the latest completed backup of the same type/account to use as parent
/// for an incremental backup. Returns (parent_id, parent_snapshot_path).
async fn find_parent_backup(
    db: &PgPool,
    account_id: Uuid,
    backup_type: &str,
) -> Result<(Option<Uuid>, Option<String>), AppError> {
    let parent: Option<(Uuid, Option<String>)> = sqlx::query_as(
        r#"SELECT id, snapshot_path FROM backups
           WHERE account_id = $1 AND backup_type = $2 AND status = 'completed'
             AND snapshot_path IS NOT NULL
           ORDER BY created_at DESC LIMIT 1"#,
    )
    .bind(account_id)
    .bind(backup_type)
    .fetch_optional(db)
    .await?;

    match parent {
        Some((id, snap)) => Ok((Some(id), snap)),
        None => Err(AppError::BadRequest(
            "No completed backup with snapshot found for incremental. Create a full backup first."
                .to_owned(),
        )),
    }
}


/// Remote destinations are a Solo Full feature. A backup that names one (a
/// schedule kept from a Full install) is still made locally; its remote copy
/// is marked failed with the reason.
pub(crate) async fn trigger_remote_upload(
    db: &PgPool,
    backup_id: Uuid,
    _account_id: Uuid,
    _local_path: &str,
    _destination_id: Uuid,
    _encryption_key: &[u8; 32],
) {
    let _ = sqlx::query(
        "UPDATE backups SET remote_status = 'failed', remote_error = $2 WHERE id = $1",
    )
    .bind(backup_id)
    .bind(REMOTE_NEEDS_FULL)
    .execute(db)
    .await;
}

const REMOTE_NEEDS_FULL: &str = "Remote backup destinations need Amira Solo Full";

/// Disk space a backup of an account needs while it runs, from the
/// account's usage (files + mail, `accounts.disk_usage_mb`, refreshed by
/// `tasks::account_usage`): a full backup copies everything into
/// `full_tmp_*` and then writes the archive, so about twice the account;
/// files/email only the archive; databases little.
fn backup_space_needed(backup_type: &str, usage_bytes: u64) -> u64 {
    match backup_type {
        "full" => usage_bytes.saturating_mul(2),
        "files" | "email" => usage_bytes,
        _ => 0,
    }
}

/// Whether a backup needing `needed` bytes fits: `available` must still
/// leave 5% of the disk (at least 2 GB) free afterwards. A full disk stops
/// the panel database, mail delivery and every site (it happened on an
/// Amira Pro server: nightly backups filled a 541 GB disk).
fn backup_fits(needed: u64, available: u64, total: u64) -> bool {
    let reserve = (total / 20).max(2 << 30);
    available >= needed.saturating_add(reserve)
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / f64::from(1u32 << 30))
}

/// Refuse a backup that would leave less than 5% (at least 2 GB) of the
/// backup disk free. Unknown usage (not measured yet) or an unreadable
/// filesystem lets the backup run, as before.
async fn ensure_backup_fits(
    db: &PgPool,
    account_id: Uuid,
    backup_type: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let usage_mb: Option<i64> =
        sqlx::query_scalar("SELECT disk_usage_mb FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?;
    let usage = u64::try_from(usage_mb.unwrap_or(0)).unwrap_or(0) << 20;
    let needed = backup_space_needed(backup_type, usage);
    if needed == 0 {
        return Ok(());
    }
    if let (Ok(available), Ok(total)) =
        (fs2::available_space(BACKUP_ROOT), fs2::total_space(BACKUP_ROOT))
    {
        if !backup_fits(needed, available, total) {
            return Err(format!(
                "Not enough free disk space for this backup: it needs about {} while it runs and {} is free \
                 (5% of the disk, at least 2 GB, is kept free so the server keeps working). \
                 Free some space or delete old backups, then try again.",
                gib(needed),
                gib(available)
            )
            .into());
        }
    }
    Ok(())
}

pub(crate) async fn execute_backup_job(
    backup_id: Uuid,
    db: &PgPool,
    username: &str,
    _home_dir: &str,
    backup_type: &str,
    account_id: Uuid,
    domains: &[String],
    backup_mode: &str,
    parent_snapshot: Option<&str>,
    mysql_config: Option<&MysqlConfig>,
    pg_config: Option<&PostgresUserConfig>,
) -> Result<(String, i64, Option<String>), Box<dyn std::error::Error + Send + Sync>> {
    ensure_backup_fits(db, account_id, backup_type).await?;

    let timestamp = Utc::now().format("%Y%m%d_%H%M%S");
    let dest_dir = format!("{BACKUP_ROOT}/{account_id}");
    create_private_directory(&dest_dir).await?;

    let mode_tag = if backup_mode == "incremental" {
        "inc"
    } else {
        "full"
    };
    let filename = format!("{timestamp}_{backup_id}_{backup_type}_{mode_tag}.tar.gz");
    let dest_path = format!("{dest_dir}/{filename}");

    // Snapshot handling for incremental backups.
    let snapshot_dir = format!("{dest_dir}/snapshots");
    create_private_directory(&snapshot_dir).await?;
    let snapshot_path = format!("{snapshot_dir}/{timestamp}_{backup_id}_{backup_type}.snar");

    // For incremental: copy parent snapshot so tar can compute diff.
    if backup_mode == "incremental" {
        if let Some(parent_snap) = parent_snapshot {
            let parent_snap = resolve_backup_file(parent_snap).await?;
            tokio::fs::copy(parent_snap, &snapshot_path).await?;
        } else {
            return Err("incremental backup requires a parent snapshot".into());
        }
    }

    // Only files and full types use incremental tar with snapshot tracking.
    let uses_snapshot = backup_type == "files" || backup_type == "full";
    // What the finished archive must hold (checked after tar).
    let mut expect = ArchiveExpect::default();

    match backup_type {
        "files" => {
            let source = resolve_account_web_root(username).await?;
            let source = source
                .to_str()
                .ok_or("account web root is not valid UTF-8")?;
            if backup_mode != "incremental" && source_has_files(source).await {
                expect.regular_files = true;
            }
            run_tar_incremental(source, &dest_path, &snapshot_path).await?;
        }
        "database" => {
            // Dump only this user's MySQL databases (username-prefixed).
            let dbs = get_user_databases(db, account_id, username).await?;
            let mysql_config = if dbs.is_empty() {
                None
            } else {
                Some(mysql_config.ok_or("MySQL is not configured")?)
            };
            let tmp_dir = format!("{dest_dir}/db_tmp_{backup_id}");
            create_private_directory(&tmp_dir).await?;

            for db_name in &dbs {
                let dump_path = format!("{tmp_dir}/{db_name}.sql");
                dump_mysql_database(mysql_config.expect("checked above"), db_name, &dump_path)
                    .await?;
            }
            // PostgreSQL: pgsql/<db>.dump beside the MySQL dumps.
            dump_account_pg_databases(db, account_id, pg_config, &tmp_dir).await?;
            run_tar(&tmp_dir, &dest_path).await?;
            remove_backup_work_directory(&tmp_dir).await?;
        }
        "email" => {
            backup_account_email(
                domains,
                &dest_dir,
                &dest_path,
                &format!("{timestamp}_{backup_id}"),
            )
            .await?;
        }
        "full" => {
            // A kept staging copy. Unchanged files keep their inode
            // (`cp -aT --delete` leaves them as they are), so an incremental
            // tar archives only what changed.
            // Kept only for an account whose full backups are
            // incremental (a running incremental, or an active schedule with
            // incremental on); otherwise a temporary copy that goes after the
            // archive, and no second copy of the site stays on disk.
            let chain: bool = backup_mode == "incremental"
                || sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM backup_schedules WHERE account_id = $1 AND backup_type = 'full' \
                     AND incremental_enabled AND is_active)",
                )
                .bind(account_id)
                .fetch_one(db)
                .await
                .unwrap_or(false);
            let tmp_dir = if chain { format!("{dest_dir}/full_stage") } else { format!("{dest_dir}/full_tmp_{backup_id}") };
            if !chain && tokio::fs::symlink_metadata(format!("{dest_dir}/full_stage")).await.is_ok() {
                remove_backup_work_directory(&format!("{dest_dir}/full_stage")).await?;
            }
            create_private_directory(&tmp_dir).await?;
            let stale_dumps = format!("{tmp_dir}/databases");
            if tokio::fs::symlink_metadata(&stale_dumps).await.is_ok() {
                run_sudo_checked("rm", &["-rf", "--", &stale_dumps], "old database dumps").await?;
            }

            // Files.
            let files_src = resolve_account_web_root(username).await?;
            let files_src = files_src
                .to_str()
                .ok_or("account web root is not valid UTF-8")?;
            let files_dest = format!("{tmp_dir}/public_html");
            expect.dirs.push("public_html".to_owned());
            if backup_mode != "incremental" && source_has_files(files_src).await {
                expect.regular_files = true;
            }
            run_sudo_checked(
                "cp",
                &if chain { vec!["-aT", "--delete", "--", files_src, files_dest.as_str()] } else { vec!["-aT", "--", files_src, files_dest.as_str()] },
                "web files backup copy",
            )
            .await?;

            // Databases.
            let dbs = get_user_databases(db, account_id, username).await?;
            if !dbs.is_empty() {
                let mysql_config = mysql_config.ok_or("MySQL is not configured")?;
                let db_dir = format!("{tmp_dir}/databases");
                create_private_directory(&db_dir).await?;
                for db_name in &dbs {
                    let dump_path = format!("{db_dir}/{db_name}.sql");
                    dump_mysql_database(mysql_config, db_name, &dump_path).await?;
                }
            }
            // PostgreSQL: databases/pgsql/<db>.dump.
            dump_account_pg_databases(db, account_id, pg_config, &format!("{tmp_dir}/databases"))
                .await?;

            // Email — only account's domains.
            for domain in domains {
                if !is_safe_domain(domain) {
                    continue;
                }
                // `sudo test -e`: /var/mail/vhosts is hardened to 0700
                // vmail:vmail, so an in-process lstat on a child fails with
                // EACCES.
                // resolve_mail_directory() still does the real symlink check.
                let mail_src = format!("/var/mail/vhosts/{domain}");
                if sudo_path_exists(Path::new(&mail_src)).await {
                    let mail_src = resolve_mail_directory(domain).await?;
                    let mail_src = mail_src
                        .to_str()
                        .ok_or("mail directory is not valid UTF-8")?;
                    let mail_dest = format!("{tmp_dir}/mail/{domain}");
                    expect.dirs.push(format!("mail/{domain}"));
                    create_private_directory(&format!("{tmp_dir}/mail")).await?;
                    run_sudo_checked(
                        "cp",
                        &if chain { vec!["-aT", "--delete", "--", mail_src, mail_dest.as_str()] } else { vec!["-aT", "--", mail_src, mail_dest.as_str()] },
                        "mail backup copy",
                    )
                    .await?;
                }
            }

            // A chain's staging copy stays for the next incremental backup
            // (removed with the last backup and with the account).
            run_tar_incremental(&tmp_dir, &dest_path, &snapshot_path).await?;
            if !chain {
                remove_backup_work_directory(&tmp_dir).await?;
            }
        }
        _ => return Err(format!("unknown backup type: {backup_type}").into()),
    }

    secure_backup_file(&dest_path).await?;
    if uses_snapshot {
        secure_backup_file(&snapshot_path).await?;
    }
    if !expect.is_empty() {
        // An archive holding links (or nothing) where the site's files
        // should be is a failed backup, not a "completed" one.
        let listing = archive_listing(&dest_path).await?;
        if let Err(problem) = expect.check(&listing) {
            return Err(format!("backup archive check failed: {problem}").into());
        }
    }
    let meta = tokio::fs::metadata(&dest_path).await?;
    let final_snapshot = if uses_snapshot {
        Some(snapshot_path)
    } else {
        None
    };
    Ok((dest_path, meta.len() as i64, final_snapshot))
}

/// What a finished backup archive must contain: the site's folders
/// themselves, not links to them.
#[derive(Debug, Default)]
struct ArchiveExpect {
    /// The source had files: the archive must list at least one.
    regular_files: bool,
    /// Folders (relative to the archive root) that must be folders.
    dirs: Vec<String>,
}

impl ArchiveExpect {
    fn is_empty(&self) -> bool {
        !self.regular_files && self.dirs.is_empty()
    }

    /// `listing`: (type character from `tar -tv`, member name without `./`).
    fn check(&self, listing: &[(char, String)]) -> Result<(), String> {
        for dir in &self.dirs {
            match listing.iter().find(|(_, n)| n.trim_end_matches('/') == dir) {
                Some(('d', _)) => {}
                Some((t, _)) => return Err(format!("{dir} is archived as type '{t}', not as a folder")),
                None => return Err(format!("{dir} is missing from the archive")),
            }
        }
        if self.regular_files && !listing.iter().any(|(t, _)| *t == '-') {
            return Err("the source has files but the archive holds none".to_owned());
        }
        Ok(())
    }
}

/// `tar -tzvf` of a finished (amira-owned) archive.
async fn archive_listing(path: &str) -> Result<Vec<(char, String)>, Box<dyn std::error::Error + Send + Sync>> {
    let out = tokio::process::Command::new("tar")
        .args(["-tzvf", path])
        .output()
        .await?;
    if !out.status.success() {
        return Err(format!("could not list the backup archive: {}", String::from_utf8_lossy(&out.stderr).trim()).into());
    }
    Ok(parse_tar_listing(&String::from_utf8_lossy(&out.stdout)))
}

fn parse_tar_listing(text: &str) -> Vec<(char, String)> {
    text.lines()
        .filter_map(|line| {
            let kind = line.chars().next()?;
            // perms owner size date time name [-> target]
            let mut rest = line;
            for _ in 0..5 {
                rest = rest.trim_start();
                rest = &rest[rest.find(char::is_whitespace)?..];
            }
            let name = rest.trim_start();
            let name = name.split(" -> ").next().unwrap_or(name);
            Some((kind, name.strip_prefix("./").unwrap_or(name).to_owned()))
        })
        .collect()
}

/// Whether a backup source folder holds a file at its top (a privileged
/// listing: homes are 0750). Errors count as "no": the archive check only
/// tightens, it never fails a backup on a probe it could not run.
async fn source_has_files(path: &str) -> bool {
    let Ok(out) = crate::sudo::Sudo::new()
        .args(["find", path, "-maxdepth", "1", "-mindepth", "1", "-printf", "%y\n"])
        .output()
        .await
    else {
        return false;
    };
    out.status.success() && String::from_utf8_lossy(&out.stdout).lines().any(|l| l == "f")
}

pub(crate) async fn secure_backup_file(path: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    for (program, args) in [
        ("chown", vec!["amira:amira", "--", path]),
        ("chmod", vec!["600", "--", path]),
    ] {
        let output = crate::sudo::Sudo::new()
            .arg(program)
            .args(args)
            .output()
            .await?;
        if !output.status.success() {
            return Err(format!(
                "failed to secure backup file: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into());
        }
    }
    Ok(())
}

/// Run tar with --listed-incremental for snapshot-based incremental archives.
pub(crate) async fn run_tar_incremental(
    source: &str,
    dest: &str,
    snapshot: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // `sudo test -d`, never `tokio::fs::metadata`: for a `files`/`full` backup
    // the source is `/home/<user>/public_html` under a 0750 tenant home, which
    // `amira` cannot stat. The in-process probe returned EACCES and the job
    // failed with the misleading "source path does not exist".
    if !backup_source_is_dir(Path::new(source)).await {
        return Err(format!("backup source is not a readable directory: {source}").into());
    }
    let output = crate::sudo::Sudo::new()
        .args([
            "tar",
            "--listed-incremental",
            snapshot,
            "-czf",
            dest,
            "-C",
            source,
            ".",
        ])
        .output()
        .await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tar (incremental) failed: {stderr}").into());
    }
    Ok(())
}

/// Backup only the account's domain mail directories.
async fn backup_account_email(
    domains: &[String],
    dest_dir: &str,
    dest_path: &str,
    timestamp: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tmp_dir = format!("{dest_dir}/email_tmp_{timestamp}");
    create_private_directory(&tmp_dir).await?;

    let mut found_any = false;
    for domain in domains {
        if !is_safe_domain(domain) {
            continue;
        }
        // See execute_backup_job: the maildirs are 0700 vmail:vmail, so the
        // existence probe has to be privileged.
        let mail_src = format!("/var/mail/vhosts/{domain}");
        if sudo_path_exists(Path::new(&mail_src)).await {
            let mail_src = resolve_mail_directory(domain).await?;
            let mail_src = mail_src
                .to_str()
                .ok_or("mail directory is not valid UTF-8")?;
            let mail_dest = format!("{tmp_dir}/{domain}");
            run_sudo_checked(
                "cp",
                &["-aT", "--", mail_src, &mail_dest],
                "mail backup copy",
            )
            .await?;
            found_any = true;
        }
    }

    if !found_any {
        // Create a marker file so the archive is valid.
        tokio::fs::write(
            format!("{tmp_dir}/no_mail.txt"),
            "No mail directories found",
        )
        .await?;
    }

    run_tar(&tmp_dir, dest_path).await?;
    remove_backup_work_directory(&tmp_dir).await?;
    Ok(())
}

pub(crate) async fn run_tar(source: &str, dest: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // See `run_tar_incremental`: the probe has to be privileged.
    if !backup_source_is_dir(Path::new(source)).await {
        return Err(format!("backup source is not a readable directory: {source}").into());
    }
    let output = crate::sudo::Sudo::new()
        .args(["tar", "czf", dest, "-C", source, "."])
        .output()
        .await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("tar failed: {stderr}").into());
    }
    Ok(())
}

async fn get_user_databases(
    db: &PgPool,
    account_id: Uuid,
    username: &str,
) -> Result<Vec<String>, AppError> {
    if !is_safe_name(username) {
        return Err(AppError::Validation("Invalid username format".to_owned()));
    }

    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT name FROM databases WHERE account_id = $1 AND db_type = 'mysql' ORDER BY name",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    let prefix = format!("{username}_");
    let mut dbs = Vec::with_capacity(rows.len());
    for (name,) in rows {
        if !is_safe_db_name(&name) || !name.starts_with(&prefix) {
            return Err(AppError::Validation(
                "Account contains an invalid MySQL database name".to_owned(),
            ));
        }
        dbs.push(name);
    }
    Ok(dbs)
}

/// List backups for an account.
pub async fn list_backups(db: &PgPool, account_id: Uuid) -> Result<Vec<Backup>, AppError> {
    let backups = sqlx::query_as::<_, Backup>(
        "SELECT * FROM backups WHERE account_id = $1 ORDER BY created_at DESC LIMIT 500",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(backups)
}

/// Get a single backup (with ownership check).
pub async fn get_backup(db: &PgPool, id: Uuid, account_id: Uuid) -> Result<Backup, AppError> {
    sqlx::query_as::<_, Backup>("SELECT * FROM backups WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Delete a backup (file + record) and cascade-delete any dependent incrementals.
pub async fn delete_backup(db: &PgPool, id: Uuid, account_id: Uuid) -> Result<(), AppError> {
    let mut tx = db.begin().await?;
    let account_exists: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM accounts WHERE id = $1 FOR UPDATE")
            .bind(account_id)
            .fetch_optional(&mut *tx)
            .await?;
    if account_exists.is_none() {
        return Err(AppError::NotFound);
    }

    let backup: Backup =
        sqlx::query_as("SELECT * FROM backups WHERE id = $1 AND account_id = $2 FOR UPDATE")
            .bind(id)
            .bind(account_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(AppError::NotFound)?;

    // Find all same-account incrementals that depend on this backup.
    let dependents: Vec<(Uuid, Option<String>, Option<String>)> = sqlx::query_as(
        r#"WITH RECURSIVE chain AS (
               SELECT id, file_path, snapshot_path FROM backups
               WHERE parent_backup_id = $1 AND account_id = $2
               UNION
               SELECT b.id, b.file_path, b.snapshot_path FROM backups b
               INNER JOIN chain c ON b.parent_backup_id = c.id
               WHERE b.account_id = $2
           ) SELECT id, file_path, snapshot_path FROM chain"#,
    )
    .bind(id)
    .bind(account_id)
    .fetch_all(&mut *tx)
    .await?;

    // Resolve every existing database-supplied path before mutating the DB.
    // A tampered row pointing outside BACKUP_ROOT aborts the whole deletion.
    let mut files = Vec::new();
    for path in backup
        .file_path
        .iter()
        .chain(backup.snapshot_path.iter())
        .chain(dependents.iter().filter_map(|(_, path, _)| path.as_ref()))
        .chain(dependents.iter().filter_map(|(_, _, path)| path.as_ref()))
    {
        if let Some(path) = resolve_backup_file_if_exists(path).await? {
            files.push(path);
        }
    }
    files.sort();
    files.dedup();

    for (dep_id, dep_path, dep_snap) in &dependents {
        let _ = (dep_path, dep_snap);
        sqlx::query("DELETE FROM backups WHERE id = $1 AND account_id = $2")
            .bind(dep_id)
            .bind(account_id)
            .execute(&mut *tx)
            .await?;
        tracing::debug!(backup_id = %dep_id, "Cascade-deleted dependent incremental backup");
    }

    // Delete the target backup's record.
    sqlx::query("DELETE FROM backups WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    // Records are gone atomically; remove only the canonical, validated files.
    cleanup_backup_artifacts(account_id, id, true).await;
    for (dep_id, _, _) in &dependents {
        cleanup_backup_artifacts(account_id, *dep_id, true).await;
    }
    for path in files {
        if let Err(e) = tokio::fs::remove_file(&path).await {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(path = %path.display(), error = %e, "Failed to delete backup file");
            }
        }
    }

    // With the account's last backup goes the kept staging copy and the
    // snapshot folder of its incremental chain.
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM backups WHERE account_id = $1")
        .bind(account_id)
        .fetch_one(db)
        .await
        .unwrap_or(1);
    if left == 0 {
        let stage = format!("{BACKUP_ROOT}/{account_id}/full_stage");
        if tokio::fs::symlink_metadata(&stage).await.is_ok() {
            let _ = remove_backup_work_directory(&stage).await;
        }
        let snaps = format!("{BACKUP_ROOT}/{account_id}/snapshots");
        let _ = run_sudo_checked("rm", &["-rf", "--", &snaps], "backup snapshots").await;
    }

    Ok(())
}

/// Restore a backup (handles both full and incremental chain restore).
pub async fn restore_backup(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    mysql_config: Option<&MysqlConfig>,
    pg_config: Option<&PostgresUserConfig>,
) -> Result<Vec<String>, AppError> {
    let backup = get_backup(db, id, account_id).await?;
    let mut warnings: Vec<String> = Vec::new();

    if backup.status.as_deref() != Some("completed") {
        return Err(AppError::BadRequest(
            "Can only restore completed backups".to_owned(),
        ));
    }

    // Get account info.
    let (username,): (Option<String>,) =
        sqlx::query_as("SELECT system_username FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_one(db)
            .await?;

    let username =
        username.ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))?;

    if !is_safe_name(&username) {
        return Err(AppError::Validation(
            "Account username contains invalid characters".to_owned(),
        ));
    }

    // A restore has no status row: Server -> Reboot must still see it running.
    let _running = crate::services::reboot_schedule::track_job(
        "restore",
        format!("Restore of a {} backup of {username}", backup.backup_type),
    );

    let domains = get_account_domains(db, account_id).await?;

    // A mode-0700 random work directory: its path is not predictable and no
    // other user can place anything in it. Archives are copied into it before
    // validation, so validation and extraction operate on the same immutable
    // staged bytes.
    let work_dir = tempfile::Builder::new()
        .prefix("amira_solo_restore_")
        .tempdir()
        .map_err(|e| AppError::Io(format!("failed to create private restore dir: {e}")))?;
    let archive_dir = work_dir.path().join("archives");
    let extract_dir = work_dir.path().join("extract");
    tokio::fs::create_dir(&archive_dir)
        .await
        .map_err(|e| AppError::Io(format!("failed to create archive staging dir: {e}")))?;
    tokio::fs::create_dir(&extract_dir)
        .await
        .map_err(|e| AppError::Io(format!("failed to create extraction dir: {e}")))?;

    if backup.backup_mode == "incremental" {
        let chain = get_backup_chain(db, id, account_id).await?;
        for (index, chain_backup) in chain.iter().enumerate() {
            let path = chain_backup.file_path.as_deref().ok_or_else(|| {
                AppError::BadRequest("Backup in chain has no file path".to_owned())
            })?;
            let staged = archive_dir.join(format!("layer-{index}.tar.gz"));
            tokio::fs::copy(resolve_backup_file(path).await?, &staged)
                .await
                .map_err(|e| AppError::Io(format!("failed to stage backup archive: {e}")))?;
            let skipped = validate_archive(&staged, Some(&format!("/home/{username}"))).await?;
            let exclude = write_exclude_file(work_dir.path(), index, &skipped).await?;
            warnings.extend(skipped_warnings(&skipped));
            extract_restore_tar(&staged, &extract_dir, &exclude, true)
                .await
                .map_err(|e| AppError::SystemCommand(format!("incremental tar extract failed: {e}")))?;
        }
        strip_special_bits(&extract_dir).await?;
    } else {
        let file_path = backup
            .file_path
            .as_deref()
            .ok_or_else(|| AppError::BadRequest("Backup has no file path".to_owned()))?;
        let staged = archive_dir.join("backup.tar.gz");
        tokio::fs::copy(resolve_backup_file(file_path).await?, &staged)
            .await
            .map_err(|e| AppError::Io(format!("failed to stage backup archive: {e}")))?;
        warnings.extend(restore_tar(&staged, &extract_dir, &format!("/home/{username}")).await?);
    }

    let extract_path = extract_dir
        .to_str()
        .ok_or_else(|| AppError::Io("restore path is not valid UTF-8".to_owned()))?;
    // PostgreSQL dumps are restored only for databases the account owns
    // per the panel's `databases` table.
    let owned_pg_dbs = if matches!(backup.backup_type.as_str(), "database" | "full") {
        get_user_pg_databases(db, account_id).await?
    } else {
        Vec::new()
    };
    // Same for MySQL: the `<user>_` name prefix alone is not ownership, since
    // `usr_a` + `b_app` and `usr_a_b` + `app` share the name `usr_a_b_app`.
    let owned_mysql_dbs = if matches!(backup.backup_type.as_str(), "database" | "full") {
        get_user_mysql_databases(db, account_id).await?
    } else {
        Vec::new()
    };
    // Dumps that were skipped (a database the account does not own) are
    // reported, not only logged.
    warnings.extend(
        restore_from_dir(
            extract_path,
            &backup.backup_type,
            &username,
            &domains,
            &owned_pg_dbs,
            &owned_mysql_dbs,
            mysql_config,
            pg_config,
        )
        .await?,
    );
    if let (Some(cfg), false) = (pg_config, owned_pg_dbs.is_empty()) {
        let names: Vec<String> = owned_pg_dbs.iter().map(|(name, _)| name.clone()).collect();
        crate::services::databases::sync_postgis_flags(db, cfg, &names).await;
    }

    tracing::info!(backup_id = %id, username = %username, skipped = warnings.len(), "Backup restored");
    Ok(warnings)
}

/// Archive member names that are not restored (links leaving the backed-up
/// tree or the home), for the restore's warnings.
fn skipped_warnings(skipped: &[String]) -> Vec<String> {
    skipped
        .iter()
        .map(|p| format!("{p}: a link pointing outside the account was not restored"))
        .collect()
}

/// A `--exclude-from` file (one archive member name per line) in the private
/// work dir. Names with a line break cannot be listed, so such an archive is
/// refused.
async fn write_exclude_file(work: &std::path::Path, index: usize, skipped: &[String]) -> Result<std::path::PathBuf, AppError> {
    if skipped.iter().any(|p| p.contains(['\n', '\r'])) {
        return Err(AppError::Validation("Archive contains an unsafe link with a line break in its name".to_owned()));
    }
    let path = work.join(format!("exclude-{index}"));
    let mut body = skipped.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    tokio::fs::write(&path, body)
        .await
        .map_err(|e| AppError::Io(format!("failed to write the restore exclude list {}: {e}", path.display())))?;
    Ok(path)
}

/// Unpack a validated, staged backup archive into the private restore dir.
///
/// Modes are kept exactly (umask 000) but tar never sets the setuid, setgid
/// or sticky bit: the service runs with RestrictSUIDSGID=yes, so
/// `--same-permissions` would fail on any backup holding such a file or
/// folder. `--no-same-permissions` applies `mode & 0777 &
/// ~umask` (GNU tar 1.35). Members in `exclude` (unsafe links) are skipped.
async fn extract_restore_tar(
    archive: &std::path::Path,
    dest: &std::path::Path,
    exclude: &std::path::Path,
    incremental: bool,
) -> Result<(), String> {
    let mut cmd = tokio::process::Command::new("sh");
    cmd.args(["-c", "umask 000 && exec tar \"$@\"", "tar"]);
    if incremental {
        cmd.arg("--listed-incremental=/dev/null");
    }
    let output = cmd
        .arg("--no-same-owner")
        .arg("--no-same-permissions")
        .arg("--no-wildcards")
        .arg("--anchored")
        .arg(format!("--exclude-from={}", exclude.display()))
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(dest)
        .output()
        .await
        .map_err(|e| format!("failed to run tar: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

async fn validate_archive(archive: &std::path::Path, home: Option<&str>) -> Result<Vec<String>, AppError> {
    let archive = archive.to_path_buf();
    let home = home.map(str::to_owned);
    tokio::task::spawn_blocking(move || validate_archive_sync(&archive, home.as_deref()))
        .await
        .map_err(|e| AppError::Internal(format!("archive validation task failed: {e}")))?
        .map_err(AppError::Validation)
}

/// `home`: the account's home; an absolute symlink may point inside it.
/// Returns the member names of links that point outside (they are skipped
/// with a warning, not restored; the rest of the backup is restored).
fn validate_archive_sync(archive_path: &std::path::Path, home: Option<&str>) -> Result<Vec<String>, String> {
    let mut skipped: Vec<String> = Vec::new();
    let file = std::fs::File::open(archive_path)
        .map_err(|e| format!("failed to open staged archive: {e}"))?;
    let decoder = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|e| format!("invalid gzip/tar archive: {e}"))?;
    let mut expanded_bytes = 0_u64;
    for (index, entry) in entries.enumerate() {
        if index >= 1_000_000 {
            return Err("Archive contains too many entries".to_owned());
        }
        let entry = entry.map_err(|e| format!("invalid archive entry: {e}"))?;
        let path = entry
            .path()
            .map_err(|e| format!("invalid archive path: {e}"))?;
        if !is_safe_archive_path(&path) {
            return Err("Archive contains an unsafe path".to_owned());
        }
        expanded_bytes = expanded_bytes
            .checked_add(
                entry
                    .header()
                    .size()
                    .map_err(|e| format!("invalid archive entry size: {e}"))?,
            )
            .ok_or_else(|| "Archive expanded size overflowed".to_owned())?;
        if expanded_bytes > (1_u64 << 40) {
            return Err("Archive expands beyond the 1 TiB restore limit".to_owned());
        }
        let entry_type = entry.header().entry_type();
        if entry_type.is_character_special()
            || entry_type.is_block_special()
            || entry_type.is_fifo()
        {
            return Err("Archive contains a device or FIFO entry".to_owned());
        }
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            let target = entry
                .link_name()
                .map_err(|e| format!("invalid archive link: {e}"))?
                .ok_or_else(|| "Archive link is missing its target".to_owned())?;
            let safe = if entry_type.is_symlink() {
                is_safe_symlink_target(&path, &target, home)
            } else {
                is_safe_archive_path(&target)
            };
            if !safe {
                tracing::warn!(link = %path.display(), target = %target.display(), "backup link points outside the account; not restored");
                let raw = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
                skipped.push(raw);
            }
        }
    }
    Ok(skipped)
}

/// A symlink in a backup may point anywhere inside the backed-up tree
/// (relative, resolved from the link's own folder without climbing above the
/// archive root — `node_modules/.bin/x -> ../x/cli.js`) or, absolutely,
/// inside the account's home (Laravel's `public/storage ->
/// /home/<user>/…/storage/app/public`). Every other target is refused. The
/// restore copies links as links (`cp -a`) and never follows them.
fn is_safe_symlink_target(link: &Path, target: &Path, home: Option<&str>) -> bool {
    use std::path::Component;
    use std::os::unix::ffi::OsStrExt;
    if target.as_os_str().is_empty() || target.as_os_str().as_bytes().len() > 4096 {
        return false;
    }
    if target.is_absolute() {
        return home.is_some_and(|h| {
            let h = Path::new(h);
            h.is_absolute()
                && target.starts_with(h)
                && target.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        });
    }
    let mut depth = link
        .parent()
        .map_or(0, |p| p.components().filter(|c| matches!(c, Component::Normal(_))).count());
    for c in target.components() {
        match c {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return false,
            },
            _ => return false,
        }
    }
    true
}

fn is_safe_archive_path(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    !path.as_os_str().is_empty()
        && path.as_os_str().as_bytes().len() <= 4096
        && !path.is_absolute()
        && path.components().all(|component| {
            matches!(
                component,
                std::path::Component::CurDir | std::path::Component::Normal(_)
            )
        })
}

/// Clear a destination directory's contents before a restore so files deleted
/// since the backup — or a planted webshell — don't survive a "restore". Guard:
/// only clears when the source has content, so a corrupt/empty archive can
/// never wipe a live site.
async fn clear_dest_for_restore(src_dir: &Path, dest: &Path) -> Result<(), AppError> {
    let mut entries = tokio::fs::read_dir(src_dir)
        .await
        .map_err(|e| AppError::Io(format!("failed to inspect restore source: {e}")))?;
    if entries
        .next_entry()
        .await
        .map_err(|e| AppError::Io(format!("failed to inspect restore source: {e}")))?
        .is_none()
    {
        return Ok(());
    }
    let dest = dest
        .to_str()
        .ok_or_else(|| AppError::Io("restore destination is not valid UTF-8".to_owned()))?;
    run_sudo_checked(
        "find",
        &[dest, "-mindepth", "1", "-delete"],
        "restore destination cleanup",
    )
    .await
}

async fn restore_web_directory(source: &Path, username: &str) -> Result<(), AppError> {
    let source_metadata = tokio::fs::symlink_metadata(source)
        .await
        .map_err(|e| AppError::Io(format!("failed to inspect web restore source: {e}")))?;
    if source_metadata.file_type().is_symlink() || !source_metadata.is_dir() {
        return Err(AppError::Validation(
            "Web restore source is not a regular directory".to_owned(),
        ));
    }

    let destination = resolve_account_web_root(username).await?;
    clear_dest_for_restore(source, &destination).await?;
    let destination = resolve_account_web_root(username).await?;
    let source = source
        .to_str()
        .ok_or_else(|| AppError::Io("web restore source is not valid UTF-8".to_owned()))?;
    let destination = destination
        .to_str()
        .ok_or_else(|| AppError::Io("web restore destination is not valid UTF-8".to_owned()))?;
    // The helper gives everything it copies into the home to the account,
    // and leaves the existing top folder's own owner and mode alone (a
    // `chown -R` here turned public_html from usr:root into usr:usr).
    let _ = username;
    run_sudo_checked(
        "cp",
        &["-aT", "--", source, destination],
        "web files restore",
    )
    .await
}

async fn restore_mail_directory(source: &Path, domain: &str) -> Result<(), AppError> {
    let source_metadata = tokio::fs::symlink_metadata(source)
        .await
        .map_err(|e| AppError::Io(format!("failed to inspect mail restore source: {e}")))?;
    if source_metadata.file_type().is_symlink() || !source_metadata.is_dir() {
        return Err(AppError::Validation(
            "Mail restore source is not a regular directory".to_owned(),
        ));
    }

    let destination = ensure_mail_restore_directory(domain).await?;
    clear_dest_for_restore(source, &destination).await?;
    let destination = ensure_mail_restore_directory(domain).await?;
    let source = source
        .to_str()
        .ok_or_else(|| AppError::Io("mail restore source is not valid UTF-8".to_owned()))?;
    let destination = destination
        .to_str()
        .ok_or_else(|| AppError::Io("mail restore destination is not valid UTF-8".to_owned()))?;
    // Everything copied belongs to vmail (the helper sets it); the domain
    // folder keeps its own owner and mode.
    run_sudo_checked("cp", &["-aT", "--", source, destination], "mail restore").await
}

/// Restore files from an already-extracted temp directory based on backup type.
async fn restore_from_dir(
    tmp_dir: &str,
    backup_type: &str,
    username: &str,
    domains: &[String],
    owned_pg_dbs: &[(String, String)],
    owned_mysql_dbs: &[String],
    mysql_config: Option<&MysqlConfig>,
    pg_config: Option<&PostgresUserConfig>,
) -> Result<Vec<String>, AppError> {
    let mut warnings = Vec::new();
    match backup_type {
        "files" => {
            restore_web_directory(Path::new(tmp_dir), username).await?;
        }
        "email" => {
            for domain in domains {
                if !is_safe_domain(domain) {
                    continue;
                }
                let source = PathBuf::from(tmp_dir).join(domain);
                match tokio::fs::symlink_metadata(&source).await {
                    Ok(_) => restore_mail_directory(&source, domain).await?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(AppError::Io(format!(
                            "failed to inspect mail restore source: {e}"
                        )))
                    }
                }
            }
        }
        "database" => {
            warnings.extend(import_sql_dumps(tmp_dir, username, owned_mysql_dbs, mysql_config).await?);
            warnings.extend(
                restore_pg_dumps(&Path::new(tmp_dir).join(PG_DUMP_DIR), username, owned_pg_dbs, pg_config).await?,
            );
        }
        "full" => {
            // Restore files.
            let files_source = PathBuf::from(tmp_dir).join("public_html");
            match tokio::fs::symlink_metadata(&files_source).await {
                Ok(_) => restore_web_directory(&files_source, username).await?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(AppError::Io(format!(
                        "failed to inspect web restore source: {e}"
                    )))
                }
            }

            // Restore databases.
            let db_source = PathBuf::from(tmp_dir).join("databases");
            match tokio::fs::symlink_metadata(&db_source).await {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                    let db_source = db_source.to_str().ok_or_else(|| {
                        AppError::Io("database restore source is not valid UTF-8".to_owned())
                    })?;
                    warnings.extend(import_sql_dumps(db_source, username, owned_mysql_dbs, mysql_config).await?);
                    warnings.extend(
                        restore_pg_dumps(&Path::new(db_source).join(PG_DUMP_DIR), username, owned_pg_dbs, pg_config)
                            .await?,
                    );
                }
                Ok(_) => {
                    return Err(AppError::Validation(
                        "Database restore source is not a regular directory".to_owned(),
                    ))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(AppError::Io(format!(
                        "failed to inspect database restore source: {e}"
                    )))
                }
            }

            // Restore mail.
            let mail_source = PathBuf::from(tmp_dir).join("mail");
            if tokio::fs::metadata(&mail_source).await.is_ok() {
                for domain in domains {
                    if !is_safe_domain(domain) {
                        continue;
                    }
                    let source = mail_source.join(domain);
                    match tokio::fs::symlink_metadata(&source).await {
                        Ok(_) => restore_mail_directory(&source, domain).await?,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(AppError::Io(format!(
                                "failed to inspect mail restore source: {e}"
                            )))
                        }
                    }
                }
            }
        }
        _ => return Err(AppError::Validation("Unknown backup type".to_owned())),
    }
    Ok(warnings)
}

/// Get the ordered chain of backups needed to restore an incremental backup.
/// Returns [root_full, inc1, inc2, ..., target] in application order.
pub async fn get_backup_chain(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
) -> Result<Vec<Backup>, AppError> {
    let target = get_backup(db, id, account_id).await?;

    let backup_type = target.backup_type.clone();
    let mut chain = vec![target.clone()];
    let mut current = target;
    let mut seen = std::collections::HashSet::new();

    // Walk parent_backup_id until a full backup, rejecting cycles, cross-type
    // chains, and unbounded chains caused by corrupted database state.
    for _ in 0..100 {
        if !seen.insert(current.id) {
            return Err(AppError::Internal(
                "Incremental backup chain contains a cycle".to_owned(),
            ));
        }
        if current.backup_mode == "full" {
            chain.reverse();
            return Ok(chain);
        }
        let parent_id = current.parent_backup_id.ok_or_else(|| {
            AppError::Internal("Incremental backup chain is broken: missing parent".to_owned())
        })?;

        let parent = get_backup(db, parent_id, account_id).await?;
        if parent.backup_type != backup_type || parent.status.as_deref() != Some("completed") {
            return Err(AppError::Internal(
                "Incremental backup chain contains an invalid parent".to_owned(),
            ));
        }
        chain.push(parent.clone());
        current = parent;
    }

    Err(AppError::Internal(
        "Incremental backup chain exceeds 100 layers".to_owned(),
    ))
}

/// Extract tar archive with path traversal protection.
async fn restore_tar(archive: &std::path::Path, dest: &std::path::Path, home: &str) -> Result<Vec<String>, AppError> {
    let skipped = validate_archive(archive, Some(home)).await?;
    let work = dest.parent().unwrap_or(dest);
    let exclude = write_exclude_file(work, 0, &skipped).await?;
    extract_restore_tar(archive, dest, &exclude, false)
        .await
        .map_err(|e| AppError::SystemCommand(format!("tar extract failed: {e}")))?;
    strip_special_bits(dest).await?;
    Ok(skipped_warnings(&skipped))
}

/// Drop setuid, setgid and sticky bits from a freshly unpacked restore tree
/// (owned by the panel user; `chmod -R` does not follow links). Owners are
/// never restored: tar runs with --no-same-owner and the account's own tar
/// / ownership fix writes the files into the home.
async fn strip_special_bits(dir: &std::path::Path) -> Result<(), AppError> {
    let out = tokio::process::Command::new("chmod")
        .args(["-R", "ug-s,-t", "--"])
        .arg(dir)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to run chmod: {e}")))?;
    if !out.status.success() {
        return Err(AppError::SystemCommand(format!(
            "could not clear special permission bits in the restore copy: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// MySQL databases the account owns per the panel's `databases` table.
async fn get_user_mysql_databases(db: &PgPool, account_id: Uuid) -> Result<Vec<String>, AppError> {
    Ok(sqlx::query_scalar::<_, String>(
        "SELECT name FROM databases WHERE account_id = $1 AND db_type = 'mysql'",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?)
}

/// Whether a dump named `db_name` may be imported for this account: it must
/// carry the account prefix AND be a database the account owns right now.
fn may_import_mysql_dump(db_name: &str, username: &str, owned: &[String]) -> bool {
    db_name.starts_with(&format!("{username}_")) && owned.iter().any(|o| o == db_name)
}

/// Import SQL dumps, only for databases the account owns (panel record).
async fn import_sql_dumps(
    dir: &str,
    username: &str,
    owned: &[String],
    mysql_config: Option<&MysqlConfig>,
) -> Result<Vec<String>, AppError> {
    let mut warnings = Vec::new();
    let mut entries = tokio::fs::read_dir(dir)
        .await
        .map_err(|e| AppError::Io(format!("failed to read dir: {e}")))?;

    while let Some(entry) = entries
        .next_entry()
        .await
        .map_err(|e| AppError::Io(format!("failed to read dir entry: {e}")))?
    {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("sql") {
            if let Some(db_name) = path.file_stem().and_then(|s| s.to_str()) {
                // Only import databases that belong to this account.
                if !may_import_mysql_dump(db_name, username, owned) {
                    tracing::warn!(
                        db_name,
                        username,
                        "Skipping SQL dump of a database this account does not own"
                    );
                    warnings.push(format!("MySQL dump of {db_name} not restored: the account does not own that database"));
                    continue;
                }
                // Validate db_name is safe for command arguments.
                if !is_safe_db_name(db_name) {
                    tracing::warn!(db_name, "Skipping SQL dump with unsafe name");
                    warnings.push(format!("MySQL dump {db_name} not restored: unsafe name"));
                    continue;
                }
                let mysql_config = mysql_config
                    .ok_or_else(|| AppError::BadRequest("MySQL is not configured".to_owned()))?;
                let output = mysql_command("mysql", mysql_config)
                    .arg(db_name)
                    .stdin(std::process::Stdio::from(
                        std::fs::File::open(&path)
                            .map_err(|e| AppError::Io(format!("failed to open sql file: {e}")))?,
                    ))
                    .output()
                    .await
                    .map_err(|e| AppError::SystemCommand(format!("failed to run mysql: {e}")))?;
                if !output.status.success() {
                    return Err(AppError::SystemCommand(format!(
                        "database import failed for {db_name}: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )));
                }
            }
        }
    }
    Ok(warnings)
}

// -- Schedule CRUD --------------------------------------------------------

/// Backup schedules an account may have.
const MAX_SCHEDULES_PER_ACCOUNT: i64 = 10;
/// Hourly ones among them (as Pro).
const MAX_HOURLY_SCHEDULES_PER_ACCOUNT: i64 = 2;

/// Create a backup schedule.
pub async fn create_schedule(
    db: &PgPool,
    account_id: Uuid,
    req: CreateScheduleRequest,
) -> Result<BackupSchedule, AppError> {
    validate_backup_destination(db, req.destination_id, account_id).await?;
    // One server-wide scheduler runs every account's schedules: an account
    // gets a bounded number of them.
    let (schedules, hourly): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(*) FILTER (WHERE schedule = 'hourly') FROM backup_schedules WHERE account_id = $1",
    )
    .bind(account_id)
    .fetch_one(db)
    .await?;
    if schedules >= MAX_SCHEDULES_PER_ACCOUNT {
        return Err(AppError::Conflict(format!(
            "An account can have at most {MAX_SCHEDULES_PER_ACCOUNT} backup schedules"
        )));
    }
    if req.schedule == "hourly" && hourly >= MAX_HOURLY_SCHEDULES_PER_ACCOUNT {
        return Err(AppError::Conflict(format!(
            "An account can have at most {MAX_HOURLY_SCHEDULES_PER_ACCOUNT} hourly backup schedules"
        )));
    }
    let valid_types = ["full", "files", "database", "email"];
    if !valid_types.contains(&req.backup_type.as_str()) {
        return Err(AppError::Validation(
            "backup_type must be one of: full, files, database, email".to_owned(),
        ));
    }
    let valid_schedules = ["hourly", "daily", "weekly", "monthly"];
    if !valid_schedules.contains(&req.schedule.as_str()) {
        return Err(AppError::Validation(
            "schedule must be one of: hourly, daily, weekly, monthly".to_owned(),
        ));
    }
    let retention = req.retention_count.unwrap_or(5);
    if !(1..=100).contains(&retention) {
        return Err(AppError::Validation(
            "retention_count must be between 1 and 100".to_owned(),
        ));
    }

    // Validate full_frequency if incremental is enabled.
    let incremental = req.incremental_enabled.unwrap_or(false);
    let full_freq = req.full_frequency.as_deref().unwrap_or("weekly");
    if incremental {
        let valid_full_freqs = ["daily", "weekly", "biweekly", "monthly"];
        if !valid_full_freqs.contains(&full_freq) {
            return Err(AppError::Validation(
                "full_frequency must be one of: daily, weekly, biweekly, monthly".to_owned(),
            ));
        }
    }

    let mut time_of_day = validate_time_of_day(&req.schedule, req.time_of_day.as_deref())?;
    if time_of_day.is_none() && req.schedule != "hourly" {
        // No time given: start at 01:00 server time, before the 04:00
        // maintenance window, on the first half hour
        // up to 02:30 that no other active schedule uses. Existing
        // schedules keep their time.
        let used: Vec<Option<String>> =
            sqlx::query_scalar("SELECT time_of_day FROM backup_schedules WHERE is_active = TRUE AND schedule <> 'hourly'")
                .fetch_all(db)
                .await
                .unwrap_or_default();
        time_of_day = Some(default_time_of_day(&used.into_iter().flatten().collect::<Vec<_>>()));
    }
    let next_run = calculate_next_run(&req.schedule, time_of_day.as_deref());

    let schedule: BackupSchedule = sqlx::query_as(
        r#"INSERT INTO backup_schedules (account_id, backup_type, schedule, retention_count, next_run, destination_id, incremental_enabled, full_frequency, time_of_day)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
           RETURNING *"#,
    )
    .bind(account_id)
    .bind(&req.backup_type)
    .bind(&req.schedule)
    .bind(retention)
    .bind(next_run)
    .bind(req.destination_id)
    .bind(incremental)
    .bind(full_freq)
    .bind(&time_of_day)
    .fetch_one(db)
    .await?;

    Ok(schedule)
}

/// List backup schedules for an account.
pub async fn list_schedules(
    db: &PgPool,
    account_id: Uuid,
) -> Result<Vec<BackupSchedule>, AppError> {
    let schedules = sqlx::query_as::<_, BackupSchedule>(
        "SELECT * FROM backup_schedules WHERE account_id = $1 ORDER BY created_at DESC",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(schedules)
}

/// Update a backup schedule.
pub async fn update_schedule(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    req: UpdateScheduleRequest,
) -> Result<BackupSchedule, AppError> {
    // Verify ownership.
    let existing = sqlx::query_as::<_, BackupSchedule>(
        "SELECT * FROM backup_schedules WHERE id = $1 AND account_id = $2",
    )
    .bind(id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let schedule_val = req.schedule.as_deref().unwrap_or(&existing.schedule);
    let valid_schedules = ["hourly", "daily", "weekly", "monthly"];
    if !valid_schedules.contains(&schedule_val) {
        return Err(AppError::Validation(
            "schedule must be one of: hourly, daily, weekly, monthly".to_owned(),
        ));
    }
    if schedule_val == "hourly" && existing.schedule != "hourly" {
        let hourly: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM backup_schedules WHERE account_id = $1 AND schedule = 'hourly'",
        )
        .bind(account_id)
        .fetch_one(db)
        .await?;
        if hourly >= MAX_HOURLY_SCHEDULES_PER_ACCOUNT {
            return Err(AppError::Conflict(format!(
                "An account can have at most {MAX_HOURLY_SCHEDULES_PER_ACCOUNT} hourly backup schedules"
            )));
        }
    }

    let retention = req.retention_count.unwrap_or(existing.retention_count);
    if !(1..=100).contains(&retention) {
        return Err(AppError::Validation(
            "retention_count must be between 1 and 100".to_owned(),
        ));
    }
    let is_active = req.is_active.unwrap_or(existing.is_active.unwrap_or(true));
    let requested_time = match &req.time_of_day {
        Some(t) => t.clone(),
        None => existing.time_of_day.clone(),
    };
    // Changing the frequency to hourly drops a kept time instead of failing.
    let requested_time = if schedule_val == "hourly" && req.time_of_day.is_none() {
        None
    } else {
        requested_time
    };
    let time_of_day = validate_time_of_day(schedule_val, requested_time.as_deref())?;
    let next_run = if req.schedule.is_some() || req.time_of_day.is_some() {
        Some(calculate_next_run(schedule_val, time_of_day.as_deref()))
    } else {
        existing.next_run
    };

    let incremental = req
        .incremental_enabled
        .unwrap_or(existing.incremental_enabled);
    let full_freq = req
        .full_frequency
        .as_deref()
        .unwrap_or(&existing.full_frequency);

    if incremental {
        let valid_full_freqs = ["daily", "weekly", "biweekly", "monthly"];
        if !valid_full_freqs.contains(&full_freq) {
            return Err(AppError::Validation(
                "full_frequency must be one of: daily, weekly, biweekly, monthly".to_owned(),
            ));
        }
    }

    let dest_id = req.destination_id.unwrap_or(existing.destination_id);
    validate_backup_destination(db, dest_id, account_id).await?;

    let updated = sqlx::query_as::<_, BackupSchedule>(
        r#"UPDATE backup_schedules
           SET schedule = $3, retention_count = $4, is_active = $5, next_run = $6,
               incremental_enabled = $7, full_frequency = $8, destination_id = $9,
               time_of_day = $10, updated_at = NOW()
           WHERE id = $1 AND account_id = $2
           RETURNING *"#,
    )
    .bind(id)
    .bind(account_id)
    .bind(schedule_val)
    .bind(retention)
    .bind(is_active)
    .bind(next_run)
    .bind(incremental)
    .bind(full_freq)
    .bind(dest_id)
    .bind(&time_of_day)
    .fetch_one(db)
    .await?;

    Ok(updated)
}

/// Delete a backup schedule.
pub async fn delete_schedule(db: &PgPool, id: Uuid, account_id: Uuid) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM backup_schedules WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Default start times of new schedules, in order (server time).
const DEFAULT_BACKUP_TIMES: &[&str] = &["01:00", "01:30", "02:00", "02:30"];

/// The default time for a new schedule: the first of
/// [`DEFAULT_BACKUP_TIMES`] no other active schedule uses, else 01:00.
fn default_time_of_day(used: &[String]) -> String {
    DEFAULT_BACKUP_TIMES.iter().find(|t| !used.iter().any(|u| u == *t)).unwrap_or(&DEFAULT_BACKUP_TIMES[0]).to_string()
}

/// Validate an optional schedule time (`HH:MM`, 24-hour, server local time).
/// Returns the normalised `HH:MM` string. Hourly schedules take no time.
fn validate_time_of_day(schedule: &str, time: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(time) = time.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    let parsed = chrono::NaiveTime::parse_from_str(time, "%H:%M").map_err(|_| {
        AppError::Validation("time_of_day must be HH:MM (24-hour, e.g. 02:30)".to_owned())
    })?;
    if schedule == "hourly" {
        return Err(AppError::Validation(
            "time_of_day applies to daily, weekly and monthly schedules, not hourly".to_owned(),
        ));
    }
    Ok(Some(parsed.format("%H:%M").to_string()))
}

/// Next run of a schedule, computed in the server's local time zone.
pub(crate) fn calculate_next_run(schedule: &str, time_of_day: Option<&str>) -> DateTime<Utc> {
    next_run_in(schedule, time_of_day, Utc::now().with_timezone(&chrono::Local))
}

/// Without a time: one interval from `now`. With `HH:MM`: the first moment
/// at that local time that is after `now` (daily), or at least 6 days / 29
/// days later (weekly / monthly), so a run that fires at 02:00 is next due at
/// 02:00 the following day/week/month. A time skipped by a DST change runs an
/// hour later.
fn next_run_in<Tz: chrono::TimeZone>(
    schedule: &str,
    time_of_day: Option<&str>,
    now: DateTime<Tz>,
) -> DateTime<Utc> {
    let interval = match schedule {
        "hourly" => chrono::Duration::hours(1),
        "weekly" => chrono::Duration::weeks(1),
        "monthly" => chrono::Duration::days(30),
        _ => chrono::Duration::days(1),
    };
    let time = time_of_day
        .filter(|_| schedule != "hourly")
        .and_then(|t| chrono::NaiveTime::parse_from_str(t, "%H:%M").ok());
    let Some(time) = time else {
        return (now + interval).with_timezone(&Utc);
    };
    let earliest = now.clone()
        + match schedule {
            "weekly" => chrono::Duration::days(6),
            "monthly" => chrono::Duration::days(29),
            _ => chrono::Duration::zero(),
        };
    let tz = now.timezone();
    let mut day = earliest.date_naive();
    for _ in 0..3 {
        let naive = day.and_time(time);
        let local = tz
            .from_local_datetime(&naive)
            .earliest()
            .or_else(|| tz.from_local_datetime(&(naive + chrono::Duration::hours(1))).earliest());
        if let Some(local) = local {
            if local > earliest {
                return local.with_timezone(&Utc);
            }
        }
        day = day.succ_opt().unwrap_or(day);
    }
    (now + interval).with_timezone(&Utc)
}
#[cfg(test)]
mod tests {
    #[test]
    fn archive_check_catches_links_and_empty_archives() {
        let listing = parse_tar_listing(
            "drwx------ root/root         0 2026-11-20 10:25 ./\n\
             lrwxrwxrwx root/root         0 2026-11-20 10:25 ./public_html -> /proc/self/fd/5\n",
        );
        let expect = ArchiveExpect { regular_files: true, dirs: vec!["public_html".to_owned()] };
        assert!(expect.check(&listing).unwrap_err().contains("type 'l'"));
        let empty = parse_tar_listing("drwx------ root/root 0 2026-11-20 10:25 ./\n");
        assert!(ArchiveExpect { regular_files: true, dirs: vec![] }.check(&empty).is_err());
        let good = parse_tar_listing(
            "drwx------ root/root         0 2026-11-20 10:25 ./\n\
             drwxr-x--- usr_a/usr_a       0 2026-11-20 10:25 ./public_html/\n\
             -rw-r--r-- usr_a/usr_a      19 2026-11-20 10:25 ./public_html/my file.php\n\
             drwx------ vmail/vmail       0 2026-11-20 10:25 ./mail/example.com/\n",
        );
        assert_eq!(good[2], ('-', "public_html/my file.php".to_owned()));
        let expect = ArchiveExpect {
            regular_files: true,
            dirs: vec!["public_html".to_owned(), "mail/example.com".to_owned()],
        };
        assert!(expect.check(&good).is_ok());
        assert!(ArchiveExpect { regular_files: false, dirs: vec!["mail/x.la".to_owned()] }.check(&good).is_err());
    }

    use super::*;

    #[test]
    fn mysql_restore_needs_the_database_record_not_just_the_prefix() {
        // usr_alice backed up `usr_alice_bob_app` (her DB `bob_app`), deleted
        // it, and usr_alice_bob now owns `usr_alice_bob_app`.
        let alice_owns = vec!["usr_alice_shop".to_owned()];
        assert!(!may_import_mysql_dump("usr_alice_bob_app", "usr_alice", &alice_owns));
        assert!(may_import_mysql_dump("usr_alice_shop", "usr_alice", &alice_owns));
        // A record without the prefix is refused too.
        assert!(!may_import_mysql_dump("other_db", "usr_alice", &["other_db".to_owned()]));
    }

    #[test]
    fn backups_that_would_fill_the_disk_are_refused() {
        const G: u64 = 1 << 30;
        // A 103 GB site with 35 GB free of 541 GB.
        let need = backup_space_needed("full", 103 * G);
        assert_eq!(need, 206 * G);
        assert!(!backup_fits(need, 35 * G, 541 * G));
        // A 2 GB site with room to spare.
        assert!(backup_fits(backup_space_needed("full", 2 * G), 100 * G, 541 * G));
        // The 5% reserve counts: 30 GB needed, 50 GB free of 541 GB -> 27 GB reserve.
        assert!(!backup_fits(30 * G, 50 * G, 541 * G));
        // Small disks keep at least 2 GB: 1 GB needed, 2.5 GB free of 20 GB.
        assert!(!backup_fits(G, 5 * G / 2, 20 * G));
        assert!(backup_fits(G, 4 * G, 20 * G));
        assert_eq!(backup_space_needed("files", 3 * G), 3 * G);
        assert_eq!(backup_space_needed("database", 50 * G), 0);
        assert_eq!(gib(3 * G / 2), "1.5 GB");
    }

    #[test]
    fn schedule_times_land_on_the_requested_local_time() {
        use chrono::TimeZone;
        let tz = chrono::FixedOffset::east_opt(7 * 3600).unwrap();
        let now = tz.with_ymd_and_hms(2026, 10, 16, 15, 0, 0).unwrap();
        let at = |s: &str, t: Option<&str>| next_run_in(s, t, now).with_timezone(&tz);
        // Daily 02:30 at 15:00 -> tomorrow 02:30; 18:00 -> today 18:00.
        assert_eq!(at("daily", Some("02:30")), tz.with_ymd_and_hms(2026, 10, 17, 2, 30, 0).unwrap());
        assert_eq!(at("daily", Some("18:00")), tz.with_ymd_and_hms(2026, 10, 16, 18, 0, 0).unwrap());
        // Weekly is at least 6 days out, at the time.
        assert_eq!(at("weekly", Some("02:30")), tz.with_ymd_and_hms(2026, 10, 23, 2, 30, 0).unwrap());
        // No time: one interval (old behaviour); hourly ignores a time.
        assert_eq!(at("daily", None), tz.with_ymd_and_hms(2026, 10, 17, 15, 0, 0).unwrap());
        assert_eq!(at("hourly", Some("02:30")), tz.with_ymd_and_hms(2026, 10, 16, 16, 0, 0).unwrap());
        // A run firing exactly at its time is next due the following day.
        let fired = tz.with_ymd_and_hms(2026, 10, 17, 2, 30, 0).unwrap();
        assert_eq!(
            next_run_in("daily", Some("02:30"), fired).with_timezone(&tz),
            tz.with_ymd_and_hms(2026, 10, 18, 2, 30, 0).unwrap()
        );
    }

    #[test]
    fn new_schedules_default_to_one_oclock_and_spread() {
        assert_eq!(default_time_of_day(&[]), "01:00");
        assert_eq!(default_time_of_day(&["03:00".into()]), "01:00");
        assert_eq!(default_time_of_day(&["01:00".into()]), "01:30");
        assert_eq!(default_time_of_day(&["01:00".into(), "01:30".into(), "02:00".into()]), "02:30");
        let all: Vec<String> = DEFAULT_BACKUP_TIMES.iter().map(|s| s.to_string()).collect();
        assert_eq!(default_time_of_day(&all), "01:00");
    }

    #[test]
    fn schedule_time_validation() {
        assert_eq!(validate_time_of_day("daily", Some("2:05")).unwrap().as_deref(), Some("02:05"));
        assert_eq!(validate_time_of_day("daily", Some(" ")).unwrap(), None);
        assert_eq!(validate_time_of_day("weekly", None).unwrap(), None);
        assert!(validate_time_of_day("daily", Some("24:00")).is_err());
        assert!(validate_time_of_day("daily", Some("noon")).is_err());
        assert!(validate_time_of_day("hourly", Some("02:00")).is_err());
    }

    #[test]
    fn staging_dirs_are_probed_in_process_tenant_dirs_with_sudo() {
        assert!(probe_in_process(Path::new(
            "/opt/amira-solo/backups/0e265a62-f2ad-495e-8038-f004506d900d/full_tmp_x"
        )));
        assert!(!probe_in_process(Path::new("/home/usr_admin/public_html")));
        assert!(!probe_in_process(Path::new("/opt/amira-solo/backups-evil/x")));
    }

    #[test]
    fn backup_artifacts_are_matched_by_exact_id() {
        let id = "3f0c1d6e-0000-4000-8000-000000000001";
        assert_eq!(backup_artifact_kind(&format!("full_tmp_{id}"), id), Some(BackupArtifact::WorkDir));
        assert_eq!(backup_artifact_kind(&format!("db_tmp_{id}"), id), Some(BackupArtifact::WorkDir));
        assert_eq!(
            backup_artifact_kind(&format!("email_tmp_20261016_101010_{id}"), id),
            Some(BackupArtifact::WorkDir)
        );
        assert_eq!(
            backup_artifact_kind(&format!("20261016_101010_{id}_full_full.tar.gz"), id),
            Some(BackupArtifact::File)
        );
        assert_eq!(
            backup_artifact_kind(&format!("20261016_101010_{id}_full.snar"), id),
            Some(BackupArtifact::File)
        );
        assert_eq!(backup_artifact_kind("full_tmp_other", id), None);
        assert_eq!(backup_artifact_kind("20261016_101010_other_full_full.tar.gz", id), None);
        assert_eq!(backup_artifact_kind("panel", id), None);
    }

    #[test]
    fn archive_paths_reject_escape_and_absolute_components() {
        assert!(is_safe_archive_path(Path::new("public_html/index.html")));
        assert!(is_safe_archive_path(Path::new("./public_html")));
        assert!(!is_safe_archive_path(Path::new("../etc/passwd")));
        assert!(!is_safe_archive_path(Path::new("public_html/../../etc")));
        assert!(!is_safe_archive_path(Path::new("/etc/passwd")));
        assert!(!is_safe_archive_path(Path::new("")));
    }

    #[test]
    fn validates_a_normal_gzip_tar_archive() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("safe.tar.gz");
        let file = std::fs::File::create(&archive_path).unwrap();
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);

        let contents = b"safe backup";
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o600);
        header.set_size(contents.len() as u64);
        header.set_cksum();
        builder
            .append_data(&mut header, "public_html/index.html", &contents[..])
            .unwrap();

        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap();
        validate_archive_sync(&archive_path, None).unwrap();
    }

    #[test]
    fn command_names_cannot_be_option_arguments() {
        assert!(is_safe_name("usr_example"));
        assert!(is_safe_db_name("exampleshop_WP"));
        assert!(!is_safe_db_name("--all-databases"));
        assert!(!is_safe_name("--all-databases"));
        assert!(!is_safe_domain("../example.com"));
    }

    fn pg_test_config() -> PostgresUserConfig {
        PostgresUserConfig {
            host: "127.0.0.1".into(),
            port: 5433,
            admin_user: "amira_pgadmin".into(),
            admin_password: "s3cret-pw".into(),
        }
    }

    #[test]
    fn pg_dump_paths_round_trip_and_reject_foreign_files() {
        assert_eq!(pg_dump_file_name("usr_alice_shop"), "usr_alice_shop.dump");
        let dir = Path::new("databases").join(PG_DUMP_DIR);
        assert_eq!(dir, Path::new("databases/pgsql"));
        assert_eq!(
            pg_dump_database_name(&dir.join(pg_dump_file_name("usr_alice_shop"))),
            Some("usr_alice_shop")
        );
        // MySQL dumps, other files and unsafe names are not PostgreSQL dumps.
        assert_eq!(pg_dump_database_name(Path::new("pgsql/usr_alice_shop.sql")), None);
        assert_eq!(pg_dump_database_name(Path::new("pgsql/no_extension")), None);
        assert_eq!(pg_dump_database_name(Path::new("pgsql/Bad-Name.dump")), None);
        assert_eq!(pg_dump_database_name(Path::new("pgsql/.dump")), None);
        assert_eq!(pg_dump_database_name(Path::new("pgsql/a;drop.dump")), None);
    }

    #[test]
    fn pg_names_are_plain_identifiers() {
        assert!(is_safe_pg_name("usr_alice_shop"));
        assert!(is_safe_pg_name("laowildlifeheroe_maindb"));
        assert!(!is_safe_pg_name(""));
        assert!(!is_safe_pg_name("host=evil"));
        assert!(!is_safe_pg_name("usr-alice"));
        assert!(!is_safe_pg_name("Usr_Alice"));
        assert!(!is_safe_pg_name(&"a".repeat(65)));
    }

    #[test]
    fn pg_dump_args_run_as_owner_and_never_carry_the_password() {
        let cfg = pg_test_config();
        let args = pg_dump_args(&cfg, "usr_alice_shop", "usr_alice_shop", "/opt/x/pgsql/usr_alice_shop.dump");
        assert!(args.iter().all(|a| !a.contains("s3cret-pw")));
        for expected in [
            "--port=5433",
            "--username=amira_pgadmin",
            "--no-password",
            "--role=usr_alice_shop",
            "--format=custom",
            "--no-owner",
            "--no-privileges",
            "--file=/opt/x/pgsql/usr_alice_shop.dump",
            "--dbname=usr_alice_shop",
        ] {
            assert!(args.iter().any(|a| a == expected), "missing {expected}");
        }
    }

    #[test]
    fn pg_restore_args_replace_in_one_transaction() {
        let cfg = pg_test_config();
        let args = pg_restore_args(&cfg, "usr_alice_shop", "usr_alice_shop", "/tmp/r/pgsql/usr_alice_shop.dump");
        assert!(args.iter().all(|a| !a.contains("s3cret-pw")));
        for expected in [
            "--port=5433",
            "--role=usr_alice_shop",
            "--no-owner",
            "--clean",
            "--if-exists",
            "--single-transaction",
            "--exit-on-error",
            "--dbname=usr_alice_shop",
        ] {
            assert!(args.iter().any(|a| a == expected), "missing {expected}");
        }
        // The dump file is the last (positional) argument.
        assert_eq!(args.last().map(String::as_str), Some("/tmp/r/pgsql/usr_alice_shop.dump"));
    }

    #[tokio::test]
    async fn archives_without_pg_dumps_restore_nothing() {
        // Archives made before PostgreSQL was backed up have no pgsql/ folder.
        let dir = tempfile::tempdir().unwrap();
        restore_pg_dumps(&dir.path().join(PG_DUMP_DIR), "usr_alice", &[], None)
            .await
            .unwrap();
        // A folder with only foreign/unowned files needs no PostgreSQL config.
        let pg = dir.path().join(PG_DUMP_DIR);
        std::fs::create_dir(&pg).unwrap();
        std::fs::write(pg.join("usr_bob_other.dump"), b"x").unwrap();
        std::fs::write(pg.join("readme.txt"), b"x").unwrap();
        let owned = vec![("usr_alice_shop".to_owned(), "usr_alice_shop".to_owned())];
        restore_pg_dumps(&pg, "usr_alice", &owned, None).await.unwrap();
        // An owned dump without PostgreSQL configured is a clear error.
        std::fs::write(pg.join("usr_alice_shop.dump"), b"x").unwrap();
        assert!(restore_pg_dumps(&pg, "usr_alice", &owned, None).await.is_err());
    }
}

#[cfg(test)]
mod symlink_target_tests {

    /// A real archive with setuid/setgid/sticky entries
    /// and a link leaving the account extracts completely with the restore
    /// command, rwx modes kept, no special bit, the outside link skipped.
    #[tokio::test]
    async fn restore_extract_keeps_modes_drops_special_bits_and_outside_links() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let site = src.join("home/public_html");
        std::fs::create_dir_all(site.join("sgid")).unwrap();
        std::fs::write(site.join("suid.sh"), b"x").unwrap();
        std::fs::set_permissions(site.join("suid.sh"), std::fs::Permissions::from_mode(0o4755)).unwrap();
        std::fs::write(site.join("gw.txt"), b"w").unwrap();
        std::fs::set_permissions(site.join("gw.txt"), std::fs::Permissions::from_mode(0o664)).unwrap();
        std::fs::set_permissions(site.join("sgid"), std::fs::Permissions::from_mode(0o2775)).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", site.join("outside")).unwrap();
        std::os::unix::fs::symlink("../gw.txt", site.join("sgid/inside")).unwrap();
        let archive = dir.path().join("b.tar.gz");
        assert!(std::process::Command::new("tar")
            .args(["-czf", archive.to_str().unwrap(), "-C", src.to_str().unwrap(), "home"])
            .status()
            .unwrap()
            .success());
        let dest = dir.path().join("extract");
        std::fs::create_dir(&dest).unwrap();
        let warnings = super::restore_tar(&archive, &dest, "/home/usr_x").await.unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("home/public_html/outside"));
        let out = dest.join("home/public_html");
        let mode = |p: &str| std::fs::symlink_metadata(out.join(p)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode("suid.sh"), 0o755);
        assert_eq!(mode("gw.txt"), 0o664);
        assert_eq!(mode("sgid"), 0o775);
        assert!(std::fs::symlink_metadata(out.join("outside")).is_err());
        assert_eq!(std::fs::read_link(out.join("sgid/inside")).unwrap().to_str(), Some("../gw.txt"));
    }

    use super::is_safe_symlink_target;
    use std::path::Path;

    #[test]
    fn backup_symlinks_inside_the_tree_or_home_are_restorable() {
        let home = Some("/home/usr_admin");
        let ok = |l: &str, t: &str| is_safe_symlink_target(Path::new(l), Path::new(t), home);
        // Laravel storage:link (absolute, inside the home)
        assert!(ok("./public_html/a.example/public/storage", "/home/usr_admin/public_html/a.example/storage/app/public"));
        // npm bin links (relative, inside the tree)
        assert!(ok("./apps/x/node_modules/.bin/vite", "../vite/bin/vite.js"));
        assert!(ok("./a/b", "c/d"));
        // escapes
        assert!(!ok("./a", "../../etc/passwd"));
        assert!(!ok("./public_html/x", "/etc/passwd"));
        assert!(!ok("./public_html/x", "/home/usr_other/secret"));
        assert!(!ok("./public_html/x", "/home/usr_admin/../usr_other"));
        assert!(!ok("./public_html/x", "/home/usr_adminx/y"));
        assert!(!is_safe_symlink_target(Path::new("./x"), Path::new("/home/usr_admin/y"), None));
    }
}

#[cfg(test)]
mod recorded_shapes {
    //! The real write path runs with sudo recorded; every argv it
    //! builds must be one the root helper accepts.
    #[tokio::test]
    async fn backup_file_secured() {
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let (r, calls) = crate::sudo::record_sudo(async { super::secure_backup_file("/opt/amira-solo/backups/9f1/a.tar.gz").await }).await;
        assert!(r.is_ok(), "{:?}", r.err().map(|e| e.to_string()));
        crate::sudo::assert_helper_accepts_all(&calls);
    }
}
