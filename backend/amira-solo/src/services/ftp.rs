//! FTP virtual-account management and atomic ProFTPD passwd synchronization.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::ftp::{CreateFtpAccountRequest, FtpAccount, UpdateFtpAccountRequest};
use crate::services::system_user;

const FTP_PASSWD_PATH: &str = "/etc/proftpd/ftpd.passwd";
const FTP_ADVISORY_LOCK: i64 = 0x414d_4952_4146_5450;
const MAX_PASSWD_BYTES: u64 = 10 * 1024 * 1024;
static FTP_PROCESS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn validate_username(username: &str) -> Result<String, AppError> {
    let username = username.trim().to_lowercase();
    if username.is_empty()
        || username.len() > 100
        || username.starts_with('-')
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
    {
        return Err(AppError::Validation(
            "Username must be 1-100 characters using letters, digits, '_', '-', '.', or '@'"
                .to_owned(),
        ));
    }
    Ok(username)
}

fn validate_password(password: &str) -> Result<(), AppError> {
    if !(8..=1024).contains(&password.len()) || password.chars().any(char::is_control) {
        return Err(AppError::Validation(
            "Password must be 8-1024 characters without control characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_quota(quota_mb: i32) -> Result<(), AppError> {
    if !(0..=1_048_576).contains(&quota_mb) {
        return Err(AppError::Validation(
            "FTP quota must be between 0 and 1048576 MiB".to_owned(),
        ));
    }
    Ok(())
}

async fn sudo_realpath(path: &Path, allow_missing: bool) -> Result<PathBuf, AppError> {
    let output = crate::sudo::Sudo::new()
        .args([
            "--non-interactive",
            "--",
            "/usr/bin/realpath",
            if allow_missing { "-m" } else { "-e" },
            "--",
        ])
        .arg(path)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to resolve FTP path: {e}")))?;
    if !output.status.success() {
        return Err(AppError::Validation(format!(
            "Unable to resolve FTP directory: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let value = String::from_utf8(output.stdout)
        .map_err(|_| AppError::Validation("FTP directory must be valid UTF-8".to_owned()))?;
    Ok(PathBuf::from(value.trim()))
}

async fn resolve_ftp_directory(
    home_directory: &str,
    system_username: &str,
    requested: Option<&str>,
) -> Result<String, AppError> {
    system_user::validate_username(system_username)?;
    let home = Path::new(home_directory);
    if !home.is_absolute() || home_directory.chars().any(char::is_control) {
        return Err(AppError::Validation(
            "Account home directory is invalid".to_owned(),
        ));
    }
    let canonical_home = sudo_realpath(home, false).await?;
    let relative = requested.unwrap_or("").trim_matches('/');
    if relative.len() > 1024 || relative.chars().any(char::is_control) {
        return Err(AppError::Validation("FTP directory is invalid".to_owned()));
    }
    for component in Path::new(relative).components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(AppError::Validation(
                "FTP directory contains an unsafe path component".to_owned(),
            ));
        }
    }
    let candidate = if relative.is_empty() {
        canonical_home.clone()
    } else {
        canonical_home.join(relative)
    };
    let before = sudo_realpath(&candidate, true).await?;
    if !before.starts_with(&canonical_home) {
        return Err(AppError::Validation(
            "FTP directory must remain within the account home".to_owned(),
        ));
    }
    let mkdir = crate::sudo::Sudo::new()
        .args([
            "--non-interactive",
            "-u",
            system_username,
            "--",
            "/usr/bin/mkdir",
            "-p",
            "--",
        ])
        .arg(&before)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to create FTP directory: {e}")))?;
    if !mkdir.status.success() {
        return Err(AppError::SystemCommand(format!(
            "failed to create FTP directory: {}",
            String::from_utf8_lossy(&mkdir.stderr).trim()
        )));
    }
    let after = sudo_realpath(&before, false).await?;
    if !after.starts_with(&canonical_home) {
        return Err(AppError::Validation(
            "FTP directory changed during creation and was rejected".to_owned(),
        ));
    }
    after
        .into_os_string()
        .into_string()
        .map_err(|_| AppError::Validation("FTP directory must be valid UTF-8".to_owned()))
}

async fn hash_password(password: &str) -> Result<String, AppError> {
    validate_password(password)?;
    let mut child = tokio::process::Command::new("openssl")
        .args(["passwd", "-6", "-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("failed to start password hashing: {e}")))?;
    let mut stdin = child.stdin.take().ok_or_else(|| {
        AppError::SystemCommand("failed to open password hasher stdin".to_owned())
    })?;
    stdin
        .write_all(password.as_bytes())
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to hash password: {e}")))?;
    stdin
        .write_all(b"\n")
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to hash password: {e}")))?;
    drop(stdin);
    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .map_err(|_| AppError::SystemCommand("password hashing timed out".to_owned()))?
        .map_err(|e| AppError::SystemCommand(format!("password hashing failed: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "password hashing failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let hash = String::from_utf8(output.stdout)
        .map_err(|_| AppError::SystemCommand("password hash was not UTF-8".to_owned()))?;
    let hash = hash.trim().to_owned();
    if !valid_password_hash(&hash) {
        return Err(AppError::SystemCommand(
            "password hasher returned an invalid value".to_owned(),
        ));
    }
    Ok(hash)
}

fn valid_password_hash(hash: &str) -> bool {
    hash.starts_with("$6$")
        && hash.len() <= 512
        && !hash.contains(':')
        && !hash.chars().any(char::is_control)
}

async fn sudo_read_passwd() -> Result<String, AppError> {
    let stat = crate::sudo::Sudo::new()
        .args([
            "--non-interactive",
            "--",
            "/usr/bin/stat",
            "-c",
            "%s",
            "--",
            FTP_PASSWD_PATH,
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to inspect FTP passwd: {e}")))?;
    if !stat.status.success() {
        let missing = crate::sudo::Sudo::new()
            .args([
                "--non-interactive",
                "--",
                "/usr/bin/test",
                "!",
                "-e",
                FTP_PASSWD_PATH,
            ])
            .output()
            .await
            .map_err(|e| AppError::SystemCommand(format!("failed to inspect FTP passwd: {e}")))?;
        if missing.status.success() {
            return Ok(String::new());
        }
        return Err(AppError::SystemCommand(format!(
            "failed to inspect FTP passwd: {}",
            String::from_utf8_lossy(&stat.stderr).trim()
        )));
    }
    let size: u64 = String::from_utf8_lossy(&stat.stdout)
        .trim()
        .parse()
        .map_err(|_| AppError::SystemCommand("invalid FTP passwd size".to_owned()))?;
    if size > MAX_PASSWD_BYTES {
        return Err(AppError::SystemCommand(
            "FTP passwd file exceeds the safety limit".to_owned(),
        ));
    }
    let output = crate::sudo::Sudo::new()
        .args([
            "--non-interactive",
            "--",
            "/usr/bin/cat",
            "--",
            FTP_PASSWD_PATH,
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to read FTP passwd: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "failed to read FTP passwd: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| AppError::SystemCommand("FTP passwd is not UTF-8".to_owned()))
}

async fn sudo_tee_file(path: &str, content: &str) -> Result<(), AppError> {
    let operation = async {
        let mut child = crate::sudo::Sudo::new()
            .args(["--non-interactive", "--", "/usr/bin/tee", "--", path])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| AppError::SystemCommand(format!("failed to write FTP passwd: {e}")))?;
        let mut stdin = child.stdin.take().ok_or_else(|| {
            AppError::SystemCommand("failed to open FTP passwd writer".to_owned())
        })?;
        stdin
            .write_all(content.as_bytes())
            .await
            .map_err(|e| AppError::SystemCommand(format!("failed to write FTP passwd: {e}")))?;
        drop(stdin);
        let output = child
            .wait_with_output()
            .await
            .map_err(|e| AppError::SystemCommand(format!("FTP passwd writer failed: {e}")))?;
        if !output.status.success() {
            return Err(AppError::SystemCommand(format!(
                "FTP passwd writer failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(30), operation)
        .await
        .map_err(|_| AppError::SystemCommand("FTP passwd writer timed out".to_owned()))?
}

async fn sudo_write_passwd(content: &str) -> Result<(), AppError> {
    if content.len() as u64 > MAX_PASSWD_BYTES {
        return Err(AppError::SystemCommand(
            "Generated FTP passwd exceeds the safety limit".to_owned(),
        ));
    }
    let temp = format!(
        "/etc/proftpd/.ftpd.passwd.amira-{}.tmp",
        Uuid::new_v4().simple()
    );
    let operation = async {
        // Tighten permissions while the new file is still empty so password
        // hashes are never present in a default-mode temporary file.
        sudo_tee_file(&temp, "").await?;
        sudo_checked("/usr/bin/chown", &["root:root", "--", &temp]).await?;
        sudo_checked("/usr/bin/chmod", &["0640", "--", &temp]).await?;
        sudo_tee_file(&temp, content).await?;
        sudo_checked("/usr/bin/mv", &["-f", "--", &temp, FTP_PASSWD_PATH]).await?;
        Ok(())
    }
    .await;
    if operation.is_err() {
        let _ = sudo_checked("/usr/bin/rm", &["-f", "--", &temp]).await;
    }
    operation
}

async fn sudo_checked(program: &str, args: &[&str]) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["--non-interactive", "--", program])
        .args(args)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to run {program}: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

async fn acquire_db_lock(tx: &mut Transaction<'_, Postgres>) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(FTP_ADVISORY_LOCK)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn read_existing_hashes(content: &str) -> HashMap<String, String> {
    content
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let username = fields.next()?;
            let hash = fields.next()?;
            valid_password_hash(hash).then(|| (username.to_owned(), hash.to_owned()))
        })
        .collect()
}

async fn backfill_legacy_hashes(tx: &mut Transaction<'_, Postgres>) -> Result<(), AppError> {
    let content = sudo_read_passwd().await?;
    let hashes = read_existing_hashes(&content);
    for (username, hash) in hashes {
        sqlx::query(
            "UPDATE ftp_accounts SET password_hash = $1 WHERE username = $2 AND password_hash IS NULL",
        )
        .bind(hash)
        .bind(username)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

/// uid:gid an FTP account runs as: the hosting user whose home holds the FTP
/// folder, from the passwd database, never from the folder itself (what the
/// path resolves to is not the account's identity). Only hosting accounts
/// (uid/gid 5001-65533) qualify.
async fn uid_for_home(home: &str) -> Result<(u32, u32), AppError> {
    let tenant = crate::services::files::tenant_for_path(home).ok_or_else(|| {
        AppError::Validation(format!("FTP home {home} is not inside a site user's home"))
    })?;
    let (uid, gid) = crate::services::docker::tenant_uid_gid(&tenant).await?;
    if !(5001..=65533).contains(&uid) || !(5001..=65533).contains(&gid) {
        return Err(AppError::Validation(format!(
            "FTP home {home} belongs to {tenant}, which is not a hosting account"
        )));
    }
    Ok((uid, gid))
}

/// Whether `home` exists and resolves to itself (no symlink anywhere on the
/// way). ProFTPD chroots into the home (`DefaultRoot ~`) and follows links,
/// so only a folder that is really inside the home becomes an FTP root.
async fn home_is_link_free(home: &str) -> bool {
    crate::sudo::Sudo::new()
        .args(["--non-interactive", "--", "/usr/bin/realpath", "-e", "--", home])
        .output()
        .await
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim_end_matches('\n') == home)
}

async fn sync_tx(tx: &mut Transaction<'_, Postgres>) -> Result<(), AppError> {
    let accounts = sqlx::query_as::<_, FtpAccount>(
        // Accounts that are suspended keep their FTP rows but cannot log in.
        "SELECT f.* FROM ftp_accounts f JOIN accounts a ON a.id = f.account_id \
         WHERE f.is_active = TRUE AND a.status = 'active' ORDER BY f.username",
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut lines = Vec::with_capacity(accounts.len());
    for account in accounts {
        validate_username(&account.username)?;
        if account.home_directory.contains(':')
            || account.home_directory.chars().any(char::is_control)
        {
            return Err(AppError::Validation(
                "Stored FTP home directory is unsafe".to_owned(),
            ));
        }
        // One bad row must not stop every other FTP account from syncing.
        let (uid, gid) = match uid_for_home(&account.home_directory).await {
            Ok(ids) => ids,
            Err(e) => {
                tracing::warn!(user = %account.username, error = %e, "FTP account left out of the passwd file");
                continue;
            }
        };
        // The home must be inside the OWNING account's home (not another
        // site user's) and free of symlinks; otherwise the login is disabled.
        let owner: Option<String> = sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1")
            .bind(account.account_id)
            .fetch_optional(&mut **tx)
            .await?
            .flatten();
        let home_ok = owner.as_deref().is_some_and(|u| {
            crate::services::files::tenant_for_path(&account.home_directory).as_deref() == Some(u)
        });
        let link_free = home_ok && home_is_link_free(&account.home_directory).await;
        if !link_free {
            tracing::warn!(user = %account.username, home = %account.home_directory,
                "FTP home is outside the account or passes through a symlink; login disabled");
        }
        let hash = account
            .password_hash
            .as_deref()
            .filter(|value| link_free && valid_password_hash(value))
            .unwrap_or("!");
        lines.push(format!(
            "{}:{}:{}:{}::{}:/sbin/nologin",
            account.username, hash, uid, gid, account.home_directory
        ));
    }
    let content = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    sudo_write_passwd(&content).await
}

async fn restore_from_database(db: &PgPool) {
    let result = async {
        let mut tx = db.begin().await?;
        acquire_db_lock(&mut tx).await?;
        backfill_legacy_hashes(&mut tx).await?;
        sync_tx(&mut tx).await?;
        tx.commit().await?;
        Ok::<(), AppError>(())
    }
    .await;
    if let Err(error) = result {
        tracing::error!(%error, "failed to restore ProFTPD passwd after transaction failure");
    }
}

pub async fn list_ftp_accounts(db: &PgPool, account_id: Uuid) -> Result<Vec<FtpAccount>, AppError> {
    Ok(sqlx::query_as::<_, FtpAccount>(
        "SELECT * FROM ftp_accounts WHERE account_id = $1 ORDER BY username",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?)
}

pub async fn get_ftp_account(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
) -> Result<FtpAccount, AppError> {
    sqlx::query_as::<_, FtpAccount>("SELECT * FROM ftp_accounts WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

pub async fn create_ftp_account(
    db: &PgPool,
    account_id: Uuid,
    home_directory: &str,
    system_username: &str,
    req: &CreateFtpAccountRequest,
) -> Result<FtpAccount, AppError> {
    let username = validate_username(&req.username)?;
    let password_hash = hash_password(&req.password).await?;
    let home =
        resolve_ftp_directory(home_directory, system_username, req.directory.as_deref()).await?;
    let quota = req.quota_mb.unwrap_or(0);
    validate_quota(quota)?;

    let _guard = FTP_PROCESS_LOCK.lock().await;
    let mut tx = db.begin().await?;
    acquire_db_lock(&mut tx).await?;
    backfill_legacy_hashes(&mut tx).await?;
    // The plan's FTP account limit (0 or no plan = unlimited), checked in the
    // same statement as the insert (the advisory lock above serialises it).
    let ftp = sqlx::query_as::<_, FtpAccount>(
        r#"INSERT INTO ftp_accounts
           (account_id, username, password_hash, home_directory, quota_mb)
           SELECT $1, $2, $3, $4, $5
           WHERE COALESCE((SELECT NULLIF(p.max_ftp_accounts, 0) FROM accounts a
                           JOIN plans p ON p.id = a.plan_id WHERE a.id = $1), 2147483647)
                 > (SELECT COUNT(*) FROM ftp_accounts WHERE account_id = $1)
           RETURNING *"#,
    )
    .bind(account_id)
    .bind(&username)
    .bind(&password_hash)
    .bind(&home)
    .bind(quota)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(dbe) if dbe.constraint() == Some("ftp_accounts_username_key") => {
            AppError::Conflict("An FTP account with this username already exists".to_owned())
        }
        _ => AppError::Database(e),
    })?
    .ok_or_else(|| AppError::Validation("FTP account limit of your plan reached".to_owned()))?;
    sync_tx(&mut tx).await?;
    if let Err(error) = tx.commit().await {
        restore_from_database(db).await;
        return Err(AppError::Database(error));
    }
    Ok(ftp)
}

pub async fn update_ftp_account(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    home_directory: &str,
    system_username: &str,
    req: &UpdateFtpAccountRequest,
) -> Result<FtpAccount, AppError> {
    let existing = sqlx::query_as::<_, FtpAccount>(
        "SELECT * FROM ftp_accounts WHERE id = $1 AND account_id = $2",
    )
    .bind(id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;
    let home = match req.directory.as_deref() {
        Some(directory) => {
            resolve_ftp_directory(home_directory, system_username, Some(directory)).await?
        }
        None => existing.home_directory.clone(),
    };
    let quota = req.quota_mb.unwrap_or(existing.quota_mb);
    validate_quota(quota)?;
    let password_hash = match req.password.as_deref() {
        Some(password) => Some(hash_password(password).await?),
        None => None,
    };
    let active = req.is_active.unwrap_or(existing.is_active);

    let _guard = FTP_PROCESS_LOCK.lock().await;
    let mut tx = db.begin().await?;
    acquire_db_lock(&mut tx).await?;
    backfill_legacy_hashes(&mut tx).await?;
    let ftp = sqlx::query_as::<_, FtpAccount>(
        r#"UPDATE ftp_accounts
           SET home_directory = $1, quota_mb = $2, is_active = $3,
               password_hash = COALESCE($4, password_hash), updated_at = NOW()
           WHERE id = $5 AND account_id = $6 RETURNING *"#,
    )
    .bind(home)
    .bind(quota)
    .bind(active)
    .bind(password_hash)
    .bind(id)
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    sync_tx(&mut tx).await?;
    if let Err(error) = tx.commit().await {
        restore_from_database(db).await;
        return Err(AppError::Database(error));
    }
    Ok(ftp)
}

pub async fn delete_ftp_account(db: &PgPool, id: Uuid, account_id: Uuid) -> Result<(), AppError> {
    let _guard = FTP_PROCESS_LOCK.lock().await;
    let mut tx = db.begin().await?;
    acquire_db_lock(&mut tx).await?;
    backfill_legacy_hashes(&mut tx).await?;
    let result = sqlx::query("DELETE FROM ftp_accounts WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    sync_tx(&mut tx).await?;
    if let Err(error) = tx.commit().await {
        restore_from_database(db).await;
        return Err(AppError::Database(error));
    }
    Ok(())
}

/// Reconcile legacy hashes and regenerate the passwd file from PostgreSQL.
pub async fn sync_ftp_passwd(db: &PgPool) -> Result<(), AppError> {
    let _guard = FTP_PROCESS_LOCK.lock().await;
    let mut tx = db.begin().await?;
    acquire_db_lock(&mut tx).await?;
    backfill_legacy_hashes(&mut tx).await?;
    sync_tx(&mut tx).await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_usernames_and_hashes() {
        assert_eq!(validate_username(" User.Name ").unwrap(), "user.name");
        assert!(validate_username("-option").is_err());
        assert!(validate_username("bad:name").is_err());
        assert!(valid_password_hash("$6$salt$hash"));
        assert!(!valid_password_hash("x"));
        assert!(!valid_password_hash("$6$salt:hash"));
    }
}

#[cfg(test)]
mod recorded_shapes {
    //! The real write path runs with sudo recorded; every argv it
    //! builds must be one the root helper accepts.
    #[tokio::test]
    async fn ftp_passwd_write() {
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let (r, calls) = crate::sudo::record_sudo(async { super::sudo_write_passwd("bob:x:5001:5001::/home/usr_a/public_html:/sbin/nologin\n").await }).await;
        assert!(r.is_ok(), "{:?}", r.err().map(|e| e.to_string()));
        crate::sudo::assert_helper_accepts_all(&calls);
    }
}
