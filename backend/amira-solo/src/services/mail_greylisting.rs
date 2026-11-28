//! Rspamd greylisting configuration and domain whitelist management.
//!
//! Persists settings in the panel database and synchronises the on-disk
//! Rspamd configuration files, reloading the service after every change.

use std::sync::LazyLock;

use crate::error::AppError;
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

/// Pre-compiled domain validation regex.
static DOMAIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(DOMAIN_REGEX).expect("valid domain regex"));

/// Current greylisting configuration (single-row table).
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct GreylistConfig {
    pub id: i32,
    pub enabled: bool,
    pub expire_hours: i32,
    pub timeout_minutes: i32,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Payload for updating greylisting settings.
#[derive(Debug, Deserialize)]
pub struct UpdateGreylistConfig {
    pub enabled: bool,
    pub expire_hours: i32,
    pub timeout_minutes: i32,
}

/// A whitelisted domain that bypasses greylisting.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct WhitelistEntry {
    pub id: Uuid,
    pub domain: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Payload for adding a domain to the greylist whitelist.
#[derive(Debug, Deserialize)]
pub struct AddWhitelistEntry {
    pub domain: String,
}

const GREYLIST_CONF: &str = "/etc/rspamd/local.d/greylist.conf";
const WHITELIST_FILE: &str = "/etc/rspamd/local.d/greylist-whitelist-domains.inc";
const DOMAIN_REGEX: &str = r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$";

/// Fetch the current greylisting configuration.
pub async fn get_config(db: &PgPool) -> Result<GreylistConfig, AppError> {
    let config = sqlx::query_as::<_, GreylistConfig>(
        "SELECT id, enabled, expire_hours, timeout_minutes, updated_at \
         FROM email_greylist_config LIMIT 1",
    )
    .fetch_one(db)
    .await
    .map_err(AppError::Database)?;
    Ok(config)
}

/// Validate and persist new greylisting settings, then rebuild config files.
pub async fn update_config(
    db: &PgPool,
    input: &UpdateGreylistConfig,
) -> Result<GreylistConfig, AppError> {
    if !(1..=168).contains(&input.expire_hours) {
        return Err(AppError::Validation(
            "expire_hours must be between 1 and 168".into(),
        ));
    }
    if !(1..=60).contains(&input.timeout_minutes) {
        return Err(AppError::Validation(
            "timeout_minutes must be between 1 and 60".into(),
        ));
    }

    let config = sqlx::query_as::<_, GreylistConfig>(
        "UPDATE email_greylist_config \
         SET enabled = $1, expire_hours = $2, timeout_minutes = $3, updated_at = NOW() \
         WHERE id = 1 \
         RETURNING id, enabled, expire_hours, timeout_minutes, updated_at",
    )
    .bind(input.enabled)
    .bind(input.expire_hours)
    .bind(input.timeout_minutes)
    .fetch_one(db)
    .await
    .map_err(AppError::Database)?;

    rebuild_config(db).await?;
    Ok(config)
}

/// List all whitelisted domains, newest first.
pub async fn list_whitelist(db: &PgPool) -> Result<Vec<WhitelistEntry>, AppError> {
    let entries = sqlx::query_as::<_, WhitelistEntry>(
        "SELECT id, domain, created_at FROM email_greylist_whitelist ORDER BY created_at DESC",
    )
    .fetch_all(db)
    .await
    .map_err(AppError::Database)?;
    Ok(entries)
}

/// Add a domain to the greylist whitelist and rebuild config files.
pub async fn add_whitelist(
    db: &PgPool,
    input: &AddWhitelistEntry,
) -> Result<WhitelistEntry, AppError> {
    if !DOMAIN_RE.is_match(&input.domain) {
        return Err(AppError::Validation(format!(
            "Invalid domain: {}",
            input.domain
        )));
    }

    let entry = sqlx::query_as::<_, WhitelistEntry>(
        "INSERT INTO email_greylist_whitelist (domain) \
         VALUES ($1) \
         RETURNING id, domain, created_at",
    )
    .bind(&input.domain)
    .fetch_one(db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) if dbe.constraint().is_some() => {
            AppError::Conflict(format!("Domain '{}' is already whitelisted", input.domain))
        }
        other => AppError::Database(other),
    })?;

    rebuild_config(db).await?;
    Ok(entry)
}

/// Remove a whitelisted domain by ID and rebuild config files.
pub async fn remove_whitelist(db: &PgPool, id: Uuid) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM email_greylist_whitelist WHERE id = $1")
        .bind(id)
        .execute(db)
        .await
        .map_err(AppError::Database)?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    rebuild_config(db).await?;
    Ok(())
}

/// Rebuild the on-disk Rspamd greylist configuration and whitelist file,
/// then reload the Rspamd service to pick up changes.
async fn rebuild_config(db: &PgPool) -> Result<(), AppError> {
    // Fetch current settings
    let config = sqlx::query_as::<_, GreylistConfig>(
        "SELECT id, enabled, expire_hours, timeout_minutes, updated_at \
         FROM email_greylist_config LIMIT 1",
    )
    .fetch_one(db)
    .await
    .map_err(AppError::Database)?;

    // Write greylist.conf
    let conf_content = format!(
        "enabled = {};\n\
         expire = {}h;\n\
         timeout = {}min;\n\
         whitelist_domains_url = \"{}\";\n",
        config.enabled, config.expire_hours, config.timeout_minutes, WHITELIST_FILE,
    );
    sudo_write(GREYLIST_CONF, &conf_content)
        .await
        .map_err(|e| AppError::Io(format!("Write {GREYLIST_CONF}: {e}")))?;

    // Fetch whitelist domains and write the include file
    let domains = sqlx::query_scalar::<_, String>(
        "SELECT domain FROM email_greylist_whitelist ORDER BY domain",
    )
    .fetch_all(db)
    .await
    .map_err(AppError::Database)?;

    let mut whitelist_content = String::new();
    for domain in &domains {
        whitelist_content.push_str(domain);
        whitelist_content.push('\n');
    }
    sudo_write(WHITELIST_FILE, &whitelist_content)
        .await
        .map_err(|e| AppError::Io(format!("Write {WHITELIST_FILE}: {e}")))?;

    // Reload Rspamd
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", "reload", "rspamd"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("Reload rspamd: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "Reload rspamd failed: {stderr}"
        )));
    }

    Ok(())
}


/// Write a root-owned rspamd config file via the whitelisted `sudo tee`.
/// `/etc/rspamd/local.d` is root-owned; a plain `tokio::fs::write` as `amira`
/// always failed with EACCES after the DB had already been updated, leaving
/// the UI and rspamd permanently out of sync.
async fn sudo_write(path: &str, content: &str) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut child = crate::sudo::Sudo::new()
        .args(["tee", "--", path])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(content.as_bytes()).await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        return Err(std::io::Error::other(format!(
            "sudo tee {path}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod recorded_shapes {
    //! The real write path runs with sudo recorded; every argv it builds
    //! must be one the root helper accepts.
    #[tokio::test]
    async fn greylist_write() {
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let (r, calls) = crate::sudo::record_sudo(async { super::sudo_write(super::GREYLIST_CONF, "enabled = true;\n").await }).await;
        assert!(r.is_ok(), "{:?}", r.err().map(|e| e.to_string()));
        crate::sudo::assert_helper_accepts_all(&calls);
    }
}
