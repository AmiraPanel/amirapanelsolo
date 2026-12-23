//! Email account, forwarder, and DKIM orchestration.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{DnsConfig, EmailConfig};
use crate::error::AppError;
use crate::models::email::{
    CreateEmailAccountRequest, CreateForwarderRequest, DkimKey, EmailAccount, EmailForwarder,
    UpdateEmailAccountRequest,
};
use crate::services::{dovecot, postfix};

/// Maximum forwarders per domain (hard cap).
const MAX_FORWARDERS_PER_DOMAIN: i64 = 100;

// ── Email Accounts ──────────────────────────────────────────────────

/// List email accounts for a domain.
/// List accounts for a domain with `used_mb` refreshed from the maildir on
/// disk. `used_mb` was previously never computed anywhere, so every mailbox
/// reported 0 MB regardless of content and quotas were meaningless.
pub async fn list_accounts_with_usage(
    db: &PgPool,
    domain_id: Uuid,
    mail_base_dir: &str,
) -> Result<Vec<EmailAccount>, AppError> {
    let mut accounts = list_accounts(db, domain_id).await?;
    for acct in &mut accounts {
        let Some((local, domain)) = acct.email.split_once('@') else { continue };
        // Maildir tree is vmail-owned (2700); size it via the narrowly
        // whitelisted `sudo du -sm -- /var/mail/vhosts/*` rule.
        let path = format!("{}/{domain}/{local}", mail_base_dir.trim_end_matches('/'));
        let out = crate::sudo::Sudo::new()
            .args(["du", "-sm", "--", &path])
            .output()
            .await;
        if let Ok(o) = out {
            if o.status.success() {
                if let Some(mb) = String::from_utf8_lossy(&o.stdout)
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<i32>().ok())
                {
                    if acct.used_mb != Some(mb) {
                        acct.used_mb = Some(mb);
                        let _ = sqlx::query("UPDATE email_accounts SET used_mb = $1 WHERE id = $2")
                            .bind(mb)
                            .bind(acct.id)
                            .execute(db)
                            .await;
                    }
                }
            }
        }
    }
    Ok(accounts)
}

pub async fn list_accounts(db: &PgPool, domain_id: Uuid) -> Result<Vec<EmailAccount>, AppError> {
    let accounts = sqlx::query_as::<_, EmailAccount>(
        "SELECT * FROM email_accounts WHERE domain_id = $1 ORDER BY email",
    )
    .bind(domain_id)
    .fetch_all(db)
    .await?;
    Ok(accounts)
}

/// Get a single email account.
pub async fn get_account(
    db: &PgPool,
    email_id: Uuid,
    domain_id: Uuid,
) -> Result<EmailAccount, AppError> {
    sqlx::query_as::<_, EmailAccount>(
        "SELECT * FROM email_accounts WHERE id = $1 AND domain_id = $2",
    )
    .bind(email_id)
    .bind(domain_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Validate that an email local-part is safe (no path traversal, no special chars).
fn validate_local_part(local: &str) -> Result<(), AppError> {
    if local.is_empty() || local.len() > 64 {
        return Err(AppError::Validation(
            "Email local-part must be 1-64 characters".to_owned(),
        ));
    }
    // Reject path traversal and unsafe characters
    if local.contains("..") || local.contains('/') || local.contains('\\') || local.contains('\0') {
        return Err(AppError::Validation(
            "Email local-part contains invalid characters".to_owned(),
        ));
    }
    // Only allow alphanumeric, dots, hyphens, underscores, plus
    if !local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
    {
        return Err(AppError::Validation(
            "Email local-part contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validate password length using character count and enforce bcrypt 72-byte limit.
fn validate_password(pwd: &str) -> Result<(), AppError> {
    let char_count = pwd.chars().count();
    if char_count < 8 {
        return Err(AppError::Validation(
            "Password must be at least 8 characters".to_owned(),
        ));
    }
    if pwd.len() > 72 {
        return Err(AppError::Validation(
            "Password must be at most 72 bytes (bcrypt limit)".to_owned(),
        ));
    }
    Ok(())
}

/// Validate that an email address has a proper format (used for forwarder destinations).
/// Rejects newlines, control chars, and requires exactly one @ with non-empty parts.
fn validate_email_address(email: &str) -> Result<(), AppError> {
    // Reject newlines and control characters (they would add Postfix map entries)
    if email
        .chars()
        .any(|c| c == '\n' || c == '\r' || c == '\0' || c.is_control())
    {
        return Err(AppError::Validation(
            "Email address contains invalid characters".to_owned(),
        ));
    }

    let parts: Vec<&str> = email.splitn(2, '@').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(AppError::Validation(
            "Invalid email address format".to_owned(),
        ));
    }

    // Destination domain must contain at least one dot
    if !parts[1].contains('.') {
        return Err(AppError::Validation(
            "Email domain must contain at least one dot".to_owned(),
        ));
    }

    Ok(())
}

/// Validate that the email domain part matches the target domain.
fn validate_email_domain(
    email: &str,
    _domain_id: Uuid,
    domain_name: &str,
) -> Result<(String, String), AppError> {
    let parts: Vec<&str> = email.splitn(2, '@').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(AppError::Validation(
            "Invalid email address format".to_owned(),
        ));
    }
    let local_part = parts[0].to_owned();
    let email_domain = parts[1];

    if !email_domain.eq_ignore_ascii_case(domain_name) {
        return Err(AppError::Validation(format!(
            "Email domain '@{email_domain}' does not match domain '{domain_name}'"
        )));
    }

    validate_local_part(&local_part)?;

    Ok((local_part, email_domain.to_lowercase()))
}

/// Hash a password using bcrypt on a blocking thread (avoid blocking Tokio runtime).
async fn hash_password(password: &str) -> Result<String, AppError> {
    let pwd = password.to_owned();
    tokio::task::spawn_blocking(move || {
        bcrypt::hash(&pwd, 10).map_err(|e| AppError::Internal(format!("bcrypt: {e}")))
    })
    .await
    .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
}

/// Create a new email account.
pub async fn create_account(
    db: &PgPool,
    owner_id: Uuid,
    domain_id: Uuid,
    req: CreateEmailAccountRequest,
    email_config: &EmailConfig,
) -> Result<EmailAccount, AppError> {
    let email = req.email.trim().to_lowercase();

    // Look up the domain to validate the email domain part
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    let (local_part, domain_name) = validate_email_domain(&email, domain_id, &domain.domain)?;

    // Validate password (char count, bcrypt 72-byte limit)
    validate_password(&req.password)?;

    // Validate quota bounds: 0 = unlimited; no quota sent = Settings →
    // Email "default mailbox quota" (was stored, never used).
    let quota_mb = match req.quota_mb {
        Some(q) => mailbox_quota(q)?,
        None => Some(default_mailbox_quota(db).await),
    };

    // Hash password on blocking thread to avoid blocking Tokio runtime
    let password_hash = hash_password(&req.password).await?;

    insert_account(
        db,
        owner_id,
        domain_id,
        &email,
        &local_part,
        &domain_name,
        &password_hash,
        quota_mb,
        email_config,
    )
    .await
}


/// A requested mailbox quota in MB: 0 = unlimited (`NULL`, no Dovecot
/// rule), else 1..=102400.
pub fn mailbox_quota(quota_mb: i32) -> Result<Option<i32>, AppError> {
    match quota_mb {
        0 => Ok(None),
        1..=102_400 => Ok(Some(quota_mb)),
        _ => Err(AppError::Validation(
            "Quota must be 0 (unlimited) or between 1 and 102400 MB".to_owned(),
        )),
    }
}

/// The quota an update stores: the requested one (0 = unlimited), or the
/// current one when the request has none (`NULL`/0 stay unlimited).
pub fn resolve_update_quota(
    requested: Option<i32>,
    existing: Option<i32>,
) -> Result<Option<i32>, AppError> {
    match requested {
        Some(q) => mailbox_quota(q),
        None => Ok(existing.filter(|q| *q > 0)),
    }
}

/// Settings → Email → default mailbox quota (MB) for a new mailbox created
/// without one; 250 when unset or out of range.
async fn default_mailbox_quota(db: &PgPool) -> i32 {
    sqlx::query_scalar::<_, String>(
        "SELECT value FROM panel_settings WHERE key = 'default_mail_quota_mb'",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .and_then(|v| v.trim().parse::<i32>().ok())
    .filter(|q| (1..=102_400).contains(q))
    .unwrap_or(250)
}

/// Insert a mailbox row with an already hashed password, create its maildir
/// and rebuild the Postfix/Dovecot maps.
#[allow(clippy::too_many_arguments)]
async fn insert_account(
    db: &PgPool,
    owner_id: Uuid,
    domain_id: Uuid,
    email: &str,
    local_part: &str,
    domain_name: &str,
    password_hash: &str,
    quota_mb: Option<i32>,
    email_config: &EmailConfig,
) -> Result<EmailAccount, AppError> {
    // Atomic plan limit check — use INSERT ... SELECT with count guard.
    // This prevents TOCTOU: the count and insert happen in one atomic statement.
    let account_info = crate::services::accounts::get_account(db, owner_id).await?;
    let max_accounts: i64 = if let Some(plan_id) = account_info.plan_id {
        let plan = crate::services::plans::get_plan(db, plan_id).await?;
        if plan.max_email_accounts == 0 {
            i64::MAX // 0 = unlimited
        } else {
            plan.max_email_accounts as i64
        }
    } else {
        i64::MAX // No plan means unlimited
    };

    // DB insert FIRST, then create filesystem (reverse the order).
    // The unique constraint on email prevents duplicates atomically.
    let acct = sqlx::query_as::<_, EmailAccount>(
        r#"
        INSERT INTO email_accounts (account_id, domain_id, email, password_hash, quota_mb)
        SELECT $1, $2, $3, $4, $5
        WHERE (SELECT COUNT(*) FROM email_accounts WHERE account_id = $1) < $6
        RETURNING *
        "#,
    )
    .bind(owner_id)
    .bind(domain_id)
    .bind(email)
    .bind(password_hash)
    .bind(quota_mb)
    .bind(max_accounts)
    .fetch_optional(db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) if dbe.constraint() == Some("email_accounts_email_key") => {
            AppError::Conflict(format!("Email account '{email}' already exists"))
        }
        _ => AppError::Database(e),
    })?
    .ok_or_else(|| {
        AppError::Conflict(format!("Email account limit reached (max {max_accounts})"))
    })?;

    // Now create maildir (after successful DB insert).
    // Use `sudo mkdir` because the mail base dir is owned by vmail:vmail with
    // restrictive permissions (2700) and the API process runs as `amira`.
    let maildir = format!(
        "{}/{domain_name}/{local_part}/Maildir",
        email_config.mail_base_dir
    );
    let user_dir = format!("{}/{domain_name}/{local_part}", email_config.mail_base_dir);

    // Create maildir and standard subdirectories in one sudo call.
    let mkdir_result = crate::sudo::Sudo::new()
        .args([
            "mkdir",
            "-p",
            "--",
            &format!("{maildir}/cur"),
            &format!("{maildir}/new"),
            &format!("{maildir}/tmp"),
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("mkdir maildir: {e}")));

    // If maildir creation fails, roll back the DB record so the user doesn't
    // end up with an orphaned email account that shows in the list but can't
    // receive mail.
    let mkdir_output = match mkdir_result {
        Ok(out) => out,
        Err(e) => {
            rollback_email_account(db, acct.id).await;
            return Err(e);
        }
    };

    if !mkdir_output.status.success() {
        let stderr = String::from_utf8_lossy(&mkdir_output.stderr);
        tracing::error!(error = %stderr, "sudo mkdir failed for maildir");
        rollback_email_account(db, acct.id).await;
        return Err(AppError::SystemCommand(format!(
            "Failed to create maildir: {stderr}"
        )));
    }

    // Set ownership to vmail:vmail so Dovecot can deliver mail.
    let chown_output = crate::sudo::Sudo::new()
        .args(["chown", "-R", "vmail:vmail", "--", &user_dir])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("chown: {e}")));

    let chown_output = match chown_output {
        Ok(out) => out,
        Err(e) => {
            rollback_email_account(db, acct.id).await;
            return Err(e);
        }
    };

    if !chown_output.status.success() {
        let stderr = String::from_utf8_lossy(&chown_output.stderr);
        tracing::error!(error = %stderr, "chown vmail failed for maildir");
        rollback_email_account(db, acct.id).await;
        return Err(AppError::SystemCommand(format!(
            "Failed to set maildir ownership: {stderr}"
        )));
    }

    // Rebuild Postfix maps + Dovecot passwd-file
    postfix::rebuild_all(db, email_config).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to rebuild Postfix maps");
        // The Dovecot rebuild below is skipped: MiraMail grants follow here.
        dovecot::mailbox_grants_follow(db);
        AppError::SystemCommand(format!("The change was saved but the mail server was not updated: {e}"))
    })?;
    dovecot::rebuild_and_reload(db, email_config).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to rebuild Dovecot users");
        AppError::SystemCommand(format!("The change was saved but the mail server was not updated: {e}"))
    })?;

    Ok(acct)
}

/// Roll back a just-created email account record if post-insert steps fail.
async fn rollback_email_account(db: &PgPool, email_id: Uuid) {
    if let Err(e) = sqlx::query("DELETE FROM email_accounts WHERE id = $1")
        .bind(email_id)
        .execute(db)
        .await
    {
        tracing::error!(error = %e, email_id = %email_id, "Failed to roll back email account after maildir creation failure");
    }
}

/// Update an email account.
pub async fn update_account(
    db: &PgPool,
    email_id: Uuid,
    domain_id: Uuid,
    req: UpdateEmailAccountRequest,
    email_config: &EmailConfig,
) -> Result<EmailAccount, AppError> {
    let existing = get_account(db, email_id, domain_id).await?;
    let password_changed = req.password.is_some();
    let autoresponder_touched = req.autoresponder_enabled.is_some()
        || req.autoresponder_subject.is_some()
        || req.autoresponder_body.is_some();

    // Hash new password if provided (spawn_blocking)
    let password_hash = if let Some(ref pwd) = req.password {
        validate_password(pwd)?;
        hash_password(pwd).await?
    } else {
        existing.password_hash.clone()
    };

    // Re-validate quota bounds on update. No quota in the request
    // keeps the current one: an unlimited mailbox (cPanel import, or 0) got a
    // 250 MB limit from a save that only changed its password (Pro 1.24.5).
    let quota_mb = resolve_update_quota(req.quota_mb, existing.quota_mb)?;

    let is_active = req.is_active.unwrap_or(existing.is_active.unwrap_or(true));
    let catchall = req.catchall.unwrap_or(existing.catchall.unwrap_or(false));

    // Enforce at most one catchall per domain
    if catchall && !existing.catchall.unwrap_or(false) {
        let existing_catchall: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM email_accounts WHERE domain_id = $1 AND catchall = TRUE AND id != $2",
        )
        .bind(domain_id)
        .bind(email_id)
        .fetch_one(db)
        .await?;
        if existing_catchall.0 > 0 {
            return Err(AppError::Conflict(
                "Only one catch-all account is allowed per domain".to_owned(),
            ));
        }
    }

    let autoresponder_enabled = req
        .autoresponder_enabled
        .unwrap_or(existing.autoresponder_enabled.unwrap_or(false));
    let autoresponder_subject = req.autoresponder_subject.or(existing.autoresponder_subject);
    let autoresponder_body = req.autoresponder_body.or(existing.autoresponder_body);

    let acct = sqlx::query_as::<_, EmailAccount>(
        r#"
        UPDATE email_accounts SET
            -- A new password: forget the weak-password result, and lift a
            -- lock the panel set because of the old one (mail_login_guard).
            password_weak = CASE WHEN password_hash IS DISTINCT FROM $2 THEN NULL ELSE password_weak END,
            login_lock = CASE WHEN password_hash IS DISTINCT FROM $2 AND login_lock_reason LIKE 'Automatic:%' THEN NULL ELSE login_lock END,
            password_hash = $2,
            quota_mb = $3,
            is_active = $4,
            catchall = $5,
            autoresponder_enabled = $6,
            autoresponder_subject = $7,
            autoresponder_body = $8,
            updated_at = NOW()
        WHERE id = $1 AND domain_id = $9
        RETURNING *
        "#,
    )
    .bind(email_id)
    .bind(&password_hash)
    .bind(quota_mb)
    .bind(is_active)
    .bind(catchall)
    .bind(autoresponder_enabled)
    .bind(autoresponder_subject.as_deref())
    .bind(autoresponder_body.as_deref())
    .bind(domain_id)
    .fetch_one(db)
    .await;
    let acct = match acct {
        Ok(a) => a,
        Err(e) => {
            // Committed or not, unknown: grants that may have ended follow.
            dovecot::mailbox_grants_follow(db);
            return Err(e.into());
        }
    };

    // Rebuild maps
    postfix::rebuild_all(db, email_config).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to rebuild Postfix maps");
        // The Dovecot rebuild below is skipped: MiraMail grants follow here.
        dovecot::mailbox_grants_follow(db);
        AppError::SystemCommand(format!("The change was saved but the mail server was not updated: {e}"))
    })?;
    dovecot::rebuild_and_reload(db, email_config).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to rebuild Dovecot users");
        AppError::SystemCommand(format!("The change was saved but the mail server was not updated: {e}"))
    })?;

    // A new password or a disabled mailbox ends its webmail sessions.
    let disabled_now = existing.is_active.unwrap_or(true) && !acct.is_active.unwrap_or(true);
    if password_changed || disabled_now {
        crate::services::webmail::on_mailbox_credentials_changed(db, &acct.email).await;
    }
    // The autoresponder is applied as the webmail Sieve vacation rule (the
    // same script webmail's Settings → Vacation edits).
    if autoresponder_touched && acct.is_active.unwrap_or(true) {
        sync_autoresponder_to_sieve(&acct);
    }

    Ok(acct)
}

/// Push the panel's autoresponder fields to the mailbox's Sieve vacation
/// script (background, best effort; needs `[webmail]`).
fn sync_autoresponder_to_sieve(acct: &EmailAccount) {
    let Some(wm) = crate::services::webmail::runtime() else { return };
    let cfg = wm.cfg.clone();
    let mailbox = acct.email.to_lowercase();
    let vacation = crate::services::webmail::sieve::Vacation {
        enabled: acct.autoresponder_enabled.unwrap_or(false),
        subject: acct.autoresponder_subject.clone().unwrap_or_default(),
        body: acct.autoresponder_body.clone().unwrap_or_default(),
        start_date: None,
        end_date: None,
    };
    tokio::spawn(async move {
        if let Err(e) = crate::services::webmail::sieve::set_vacation(&cfg, &mailbox, &vacation).await {
            tracing::warn!(mailbox = %mailbox, error = %e, "Could not apply the autoresponder as a Sieve vacation rule");
        }
    });
}

/// Set a mailbox password by address (webmail "change password"). Uses the
/// panel's mailbox password policy and rebuilds the Dovecot users file. The
/// caller ends the other webmail sessions itself (it keeps its own).
pub async fn set_mailbox_password(
    db: &PgPool,
    email: &str,
    new_password: &str,
    email_config: &EmailConfig,
) -> Result<(), AppError> {
    validate_password(new_password)?;
    let hash = hash_password(new_password).await?;
    let r = sqlx::query(
        "UPDATE email_accounts SET password_hash = $2, password_weak = NULL, \
         login_lock = CASE WHEN login_lock_reason LIKE 'Automatic:%' THEN NULL ELSE login_lock END, updated_at = NOW() \
         WHERE lower(email) = lower($1) AND is_active = TRUE",
    )
    .bind(email)
    .bind(&hash)
    .execute(db)
    .await;
    let r = match r {
        Ok(r) => r,
        Err(e) => {
            dovecot::mailbox_grants_follow(db);
            return Err(e.into());
        }
    };
    if r.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    dovecot::rebuild_and_reload(db, email_config).await?;
    Ok(())
}

/// Keep the panel's autoresponder columns in step with webmail's vacation
/// settings, so the panel shows what is active.
pub async fn record_autoresponder(
    db: &PgPool,
    email: &str,
    enabled: bool,
    subject: &str,
    body: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE email_accounts SET autoresponder_enabled = $2, autoresponder_subject = $3, \
         autoresponder_body = $4, updated_at = NOW() WHERE lower(email) = lower($1)",
    )
    .bind(email)
    .bind(enabled)
    .bind(subject)
    .bind(body)
    .execute(db)
    .await?;
    Ok(())
}

/// Delete an email account.
pub async fn delete_account(
    db: &PgPool,
    email_id: Uuid,
    domain_id: Uuid,
    email_config: &EmailConfig,
) -> Result<(), AppError> {
    let existing = get_account(db, email_id, domain_id).await?;

    if let Err(e) = sqlx::query("DELETE FROM email_accounts WHERE id = $1").bind(email_id).execute(db).await {
        dovecot::mailbox_grants_follow(db);
        return Err(e.into());
    }

    // Webmail sessions, contacts and settings of the mailbox go with it.
    crate::services::webmail::on_mailbox_deleted(db, &existing.email).await;
    // So do its shared-address locks (mail login protection).
    if let Err(e) = sqlx::query("DELETE FROM mail_address_locks WHERE email = lower($1)")
        .bind(&existing.email)
        .execute(db)
        .await
    {
        tracing::warn!(error = %e, email = %existing.email, "could not remove the mailbox's address locks");
    }

    // Remove the maildir on deletion.
    // Use sudo because /var/vmail/ is owned by vmail:vmail and not writable by amira.
    let parts: Vec<&str> = existing.email.splitn(2, '@').collect();
    if parts.len() == 2 {
        let local = parts[0];
        let domain_name = parts[1];
        let user_dir = format!("{}/{domain_name}/{local}", email_config.mail_base_dir);
        let rm_output = crate::sudo::Sudo::new()
            .args(["rm", "-rf", "--", &user_dir])
            .output()
            .await;
        match rm_output {
            Ok(out) if !out.status.success() => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                tracing::warn!(error = %stderr, path = %user_dir, "Failed to remove maildir on account deletion");
            }
            Err(e) => {
                tracing::warn!(error = %e, path = %user_dir, "Failed to remove maildir on account deletion");
            }
            _ => {}
        }
    }

    // Rebuild maps
    postfix::rebuild_all(db, email_config).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to rebuild Postfix maps");
        // The Dovecot rebuild below is skipped: MiraMail grants follow here.
        dovecot::mailbox_grants_follow(db);
        AppError::SystemCommand(format!("The change was saved but the mail server was not updated: {e}"))
    })?;
    dovecot::rebuild_and_reload(db, email_config).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to rebuild Dovecot users");
        AppError::SystemCommand(format!("The change was saved but the mail server was not updated: {e}"))
    })?;

    Ok(())
}

// ── Email Forwarders ────────────────────────────────────────────────

/// List forwarders for a domain.
pub async fn list_forwarders(
    db: &PgPool,
    domain_id: Uuid,
) -> Result<Vec<EmailForwarder>, AppError> {
    let fwds = sqlx::query_as::<_, EmailForwarder>(
        "SELECT * FROM email_forwarders WHERE domain_id = $1 ORDER BY source_email",
    )
    .bind(domain_id)
    .fetch_all(db)
    .await?;
    Ok(fwds)
}

/// Create a forwarder.
pub async fn create_forwarder(
    db: &PgPool,
    owner_id: Uuid,
    domain_id: Uuid,
    req: CreateForwarderRequest,
    email_config: &EmailConfig,
) -> Result<EmailForwarder, AppError> {
    let source = req.source_email.trim().to_lowercase();
    let dest = req.destination_email.trim().to_lowercase();

    // Validate both addresses properly (reject newlines, require format)
    validate_email_address(&source)?;
    validate_email_address(&dest)?;

    // Validate source email local-part
    let source_parts: Vec<&str> = source.splitn(2, '@').collect();
    if source_parts.len() == 2 {
        validate_local_part(source_parts[0])?;
    }

    // Validate source email domain matches the target domain
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    if domain.account_id != owner_id {
        return Err(AppError::NotFound);
    }
    let source_domain = source.splitn(2, '@').nth(1).unwrap_or("");
    if !source_domain.eq_ignore_ascii_case(&domain.domain) {
        return Err(AppError::Validation(format!(
            "Source email domain '@{source_domain}' does not match domain '{}'",
            domain.domain
        )));
    }

    let mut tx = db.begin().await?;
    sqlx::query("SELECT id FROM domains WHERE id = $1 AND account_id = $2 FOR UPDATE")
        .bind(domain_id)
        .bind(owner_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;

    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_forwarders WHERE domain_id = $1")
            .bind(domain_id)
            .fetch_one(&mut *tx)
            .await?;
    if count >= MAX_FORWARDERS_PER_DOMAIN {
        return Err(AppError::Conflict(format!(
            "Forwarder limit reached (max {MAX_FORWARDERS_PER_DOMAIN} per domain)"
        )));
    }

    let fwd = sqlx::query_as::<_, EmailForwarder>(
        r#"
        INSERT INTO email_forwarders (account_id, domain_id, source_email, destination_email)
        VALUES ($1, $2, $3, $4)
        RETURNING *
        "#,
    )
    .bind(owner_id)
    .bind(domain_id)
    .bind(&source)
    .bind(&dest)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe)
            if dbe.constraint() == Some("idx_email_forwarders_unique") =>
        {
            AppError::Conflict(format!(
                "Forwarder from '{source}' to '{dest}' already exists"
            ))
        }
        _ => AppError::Database(e),
    })?;
    tx.commit().await?;

    // Rebuild alias map
    postfix::rebuild_virtual_aliases(db, email_config).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to rebuild Postfix aliases");
        AppError::SystemCommand(format!("The change was saved but the mail server was not updated: {e}"))
    })?;
    if let Err(e) = postfix::reload_postfix().await {
        tracing::error!(error = %e, "Failed to reload Postfix");
    }

    Ok(fwd)
}

/// Delete a forwarder.
pub async fn delete_forwarder(
    db: &PgPool,
    fwd_id: Uuid,
    domain_id: Uuid,
    email_config: &EmailConfig,
) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM email_forwarders WHERE id = $1 AND domain_id = $2")
        .bind(fwd_id)
        .bind(domain_id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    // Rebuild alias map
    postfix::rebuild_virtual_aliases(db, email_config).await.map_err(|e| {
        tracing::error!(error = %e, "Failed to rebuild Postfix aliases");
        AppError::SystemCommand(format!("The change was saved but the mail server was not updated: {e}"))
    })?;
    if let Err(e) = postfix::reload_postfix().await {
        tracing::error!(error = %e, "Failed to reload Postfix");
    }

    Ok(())
}

// ── DKIM ────────────────────────────────────────────────────────────

/// Generate a DKIM key pair for a domain, store it, and inject the DNS TXT record.
/// Create (or replace) the domain's DKIM key: the private key in the Rspamd
/// key directory, the public part in `dkim_keys`. Publishes nothing — the
/// mailbox path publishes through `mail_dns`, which never overwrites a
/// record that holds something else.
pub async fn create_dkim_key(
    db: &PgPool,
    domain_id: Uuid,
    domain_name: &str,
    email_config: &EmailConfig,
) -> Result<DkimKey, AppError> {
    // The domain name is interpolated into a privileged (sudo) key path:
    // only a plain domain name is taken.
    if domain_name.is_empty()
        || domain_name.contains('/')
        || domain_name.contains("..")
        || domain_name.contains('\0')
    {
        return Err(AppError::Validation("Invalid domain name".to_owned()));
    }
    let selector = "default";

    // Generate RSA 2048-bit key pair using openssl with random tmp path
    let random_suffix = Uuid::new_v4();
    let tmp_dir = format!("/tmp/amira_dkim_{random_suffix}");
    // 0700: the private key is generated in here.
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&tmp_dir)
            .map_err(|e| AppError::Io(format!("mkdir {tmp_dir}: {e}")))?;
    }

    let priv_path = format!("{tmp_dir}/private.pem");
    let pub_path = format!("{tmp_dir}/public.pem");

    // Generate private key
    let output = tokio::process::Command::new("openssl")
        .args(["genrsa", "-out", &priv_path, "2048"])
        .output()
        .await
        .map_err(|e| {
            // Clean up temp dir on error
            let td = tmp_dir.clone();
            tokio::spawn(async move {
                let _ = tokio::fs::remove_dir_all(&td).await;
            });
            AppError::SystemCommand(format!("openssl genrsa: {e}"))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
        return Err(AppError::SystemCommand(format!(
            "openssl genrsa failed: {stderr}"
        )));
    }

    // Extract public key
    let output = tokio::process::Command::new("openssl")
        .args(["rsa", "-in", &priv_path, "-pubout", "-out", &pub_path])
        .output()
        .await
        .map_err(|e| {
            let td = tmp_dir.clone();
            tokio::spawn(async move {
                let _ = tokio::fs::remove_dir_all(&td).await;
            });
            AppError::SystemCommand(format!("openssl rsa: {e}"))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
        return Err(AppError::SystemCommand(format!(
            "openssl rsa pubout failed: {stderr}"
        )));
    }

    let private_key = tokio::fs::read_to_string(&priv_path)
        .await
        .map_err(|e| AppError::Io(format!("read private key: {e}")))?;
    let public_key = tokio::fs::read_to_string(&pub_path)
        .await
        .map_err(|e| AppError::Io(format!("read public key: {e}")))?;

    // Clean up temp files
    let _ = tokio::fs::remove_dir_all(&tmp_dir).await;

    // Extract the base64 portion of the public key (strip headers/footers/newlines)
    let pub_b64: String = public_key
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<&str>>()
        .join("");

    // Build the DNS TXT record value
    let dns_record = format!("v=DKIM1; k=rsa; p={pub_b64}");

    // Save to filesystem for Rspamd DKIM signing (directory is root-owned,
    // so we must use sudo for all file operations).
    let key_dir = format!("{}/{domain_name}", email_config.dkim_key_dir);

    let mkdir_out = crate::sudo::Sudo::new()
        .args(["mkdir", "-p", "--", &key_dir])
        .output()
        .await
        .map_err(|e| AppError::Io(format!("mkdir dkim key dir: {e}")))?;
    if !mkdir_out.status.success() {
        return Err(AppError::Io(format!(
            "mkdir dkim key dir: {}",
            String::from_utf8_lossy(&mkdir_out.stderr)
        )));
    }

    let priv_key_path = format!("{key_dir}/{selector}.private");
    // Created empty and narrowed first, the key written last: `tee` makes a
    // new file 0644, so the key is never written into a readable file.
    sudo_write_file(&priv_key_path, "")
        .await
        .map_err(|e| AppError::Io(format!("create dkim private key {priv_key_path}: {e}")))?;

    // Restrictive but rspamd-readable permissions: Rspamd's dkim_signing
    // module runs as `_rspamd` and mmaps this file at signing time. root:root
    // 600 (the previous setting) made every signing attempt fail with
    // "cannot map key file: Permission denied" — mail went out UNSIGNED.
    let _ = crate::sudo::Sudo::new()
        .args(["chown", "root:_rspamd", "--", &priv_key_path])
        .output()
        .await;
    let chmod = crate::sudo::Sudo::new()
        .args(["chmod", "640", "--", &priv_key_path])
        .output()
        .await
        .map_err(|e| AppError::Io(format!("chmod dkim private key {priv_key_path}: {e}")))?;
    if !chmod.status.success() {
        return Err(AppError::Io(format!(
            "could not restrict the DKIM key file {priv_key_path}: {}",
            String::from_utf8_lossy(&chmod.stderr).trim()
        )));
    }
    sudo_write_file(&priv_key_path, &private_key)
        .await
        .map_err(|e| AppError::Io(format!("write dkim private key {priv_key_path}: {e}")))?;

    let txt_path = format!("{key_dir}/{selector}.txt");
    sudo_write_file(&txt_path, &dns_record)
        .await
        .map_err(|e| AppError::Io(format!("write dkim txt: {e}")))?;

    // Only public DKIM material belongs in PostgreSQL. The signing key is kept
    // in the root-managed Rspamd key directory and is never duplicated in the
    // database or API model.
    let dkim = sqlx::query_as::<_, DkimKey>(
        r#"
        INSERT INTO dkim_keys (domain_id, selector, public_key, dns_record)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (domain_id, selector) DO UPDATE SET
            public_key = EXCLUDED.public_key,
            dns_record = EXCLUDED.dns_record,
            created_at = NOW()
        RETURNING id, domain_id, selector, public_key, dns_record, created_at
        "#,
    )
    .bind(domain_id)
    .bind(selector)
    .bind(&public_key)
    .bind(&dns_record)
    .fetch_one(db)
    .await?;

    Ok(dkim)
}

pub async fn generate_dkim(
    db: &PgPool,
    domain_id: Uuid,
    domain_name: &str,
    email_config: &EmailConfig,
    dns_config: Option<&DnsConfig>,
    http_client: Option<&reqwest::Client>,
    encryption_key: Option<&[u8; 32]>,
) -> Result<DkimKey, AppError> {
    let selector = "default";
    let dkim = create_dkim_key(db, domain_id, domain_name, email_config).await?;
    let dns_record = dkim.dns_record.clone();

    // Inject DNS TXT records (DKIM, SPF, DMARC) if PowerDNS is configured.
    //
    // Each of these is persisted in `dns_records` FIRST and then published as a
    // complete RRset: a PowerDNS `REPLACE` carrying one TXT would drop
    // every other TXT at the same name (verification records the user added).
    if let (Some(dns_cfg), Some(client)) = (dns_config, http_client) {
        let dkim_name = format!("{selector}._domainkey");

        // Upsert DKIM record in panel DB — delete old record for this name+type first, then insert
        let _ = sqlx::query(
            "DELETE FROM dns_records WHERE domain_id = $1 AND record_type = 'TXT' AND name = $2",
        )
        .bind(domain_id)
        .bind(&dkim_name)
        .execute(db)
        .await;
        let _ = sqlx::query(
            r#"
            INSERT INTO dns_records (domain_id, record_type, name, content, ttl)
            VALUES ($1, 'TXT', $2, $3, 3600)
            "#,
        )
        .bind(domain_id)
        .bind(&dkim_name)
        .bind(&dns_record)
        .execute(db)
        .await;

        if let Err(e) = crate::services::dns::sync_rrset(
            db,
            client,
            dns_cfg,
            domain_name,
            crate::services::dns::RrsetScope::Domain(domain_id),
            &dkim_name,
            "TXT",
            3600,
            Some((&dns_record, None)),
        )
        .await
        {
            tracing::error!(error = %e, "Failed to inject DKIM DNS record");
        }

        // Include IPv6 in SPF record if available
        // Use pool IPs if any exist, otherwise fall back to config IPs.
        let spf_value = build_spf_value(db, dns_cfg).await;
        if let Err(e) =
            upsert_spf_record(db, client, dns_cfg, domain_id, domain_name, &spf_value).await
        {
            tracing::error!(error = %e, "Failed to inject SPF DNS record");
        }

        // DMARC record
        let dmarc_value = format!(
            "v=DMARC1; p=quarantine; rua=mailto:postmaster@{domain_name}; ruf=mailto:postmaster@{domain_name}; fo=1"
        );
        if let Err(e) =
            upsert_dmarc_record(db, client, dns_cfg, domain_id, domain_name, &dmarc_value).await
        {
            tracing::error!(error = %e, "Failed to inject DMARC DNS record");
        }
    }

    // Publish to Cloudflare when this domain's DNS is Cloudflare-managed.
    // Previously these records went ONLY to PowerDNS, so a panel whose zone
    // lives on Cloudflare silently published nothing: mail was signed with a
    // key no receiver could look up (or not signed at all) and landed in spam.
    if let (Some(client), Some(enc_key)) = (http_client, encryption_key) {
        if let Some(creds) =
            crate::services::cloudflare_setup::resolve_cf_credentials(db, domain_id, enc_key).await
        {
            publish_email_dns_cloudflare(db, domain_id, client, &creds, domain_name, &dns_record).await;
        }
    }

    Ok(dkim)
}

/// Best-effort publish of the email-auth TXT records to a Cloudflare-managed
/// zone. DKIM is upserted (a regenerated key MUST replace the old record);
/// DMARC is created only when absent so a hand-tuned policy is never
/// clobbered. SPF is intentionally left alone here — Cloudflare zones are
/// user-managed and overwriting an existing SPF could break other senders.
async fn publish_email_dns_cloudflare(
    db: &PgPool,
    domain_id: Uuid,
    client: &reqwest::Client,
    creds: &crate::models::cloudflare::ResolvedCfCredentials,
    domain_name: &str,
    dkim_txt: &str,
) {
    use crate::models::cloudflare::CfCreateRecord;
    use crate::services::cloudflare;

    let existing = match cloudflare::list_dns_records(client, &creds.token, &creds.zone_id).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "Cloudflare: cannot list records for DKIM publish");
            return;
        }
    };

    let dkim_name = format!("default._domainkey.{domain_name}");
    let record = CfCreateRecord {
        record_type: "TXT".to_owned(),
        name: dkim_name.clone(),
        content: dkim_txt.to_owned(),
        ttl: 3600,
        proxied: false,
        priority: None,
    };
    let result = if let Some(old) = existing
        .iter()
        .find(|r| r.record_type == "TXT" && r.name == dkim_name)
    {
        cloudflare::update_dns_record(client, &creds.token, &creds.zone_id, &old.id, &record).await
    } else {
        cloudflare::create_or_adopt_dns_record(client, &creds.token, &creds.zone_id, &record).await.map(|(r, _)| r)
    };
    // The record now holds this server's key: the panel's to clean up.
    if let Ok(rec) = &result {
        crate::services::cloudflare_zones::record_written(
            db,
            domain_id,
            domain_name,
            &creds.zone_id,
            rec,
            crate::services::cloudflare_zones::Origin::Created,
        )
        .await;
    }
    match result.map(|_| ()) {
        Ok(()) => tracing::info!(%dkim_name, "DKIM record published to Cloudflare"),
        Err(e) => tracing::error!(error = %e, %dkim_name, "Cloudflare DKIM publish failed"),
    }

    let dmarc_name = format!("_dmarc.{domain_name}");
    if !existing
        .iter()
        .any(|r| r.record_type == "TXT" && r.name == dmarc_name)
    {
        let record = CfCreateRecord {
            record_type: "TXT".to_owned(),
            name: dmarc_name.clone(),
            content: format!(
                "v=DMARC1; p=quarantine; rua=mailto:postmaster@{domain_name}; ruf=mailto:postmaster@{domain_name}; fo=1"
            ),
            ttl: 3600,
            proxied: false,
            priority: None,
        };
        match cloudflare::create_or_adopt_dns_record(client, &creds.token, &creds.zone_id, &record).await.map(|(r, _)| r) {
            Ok(rec) => {
                crate::services::cloudflare_zones::record_written(
                    db,
                    domain_id,
                    domain_name,
                    &creds.zone_id,
                    &rec,
                    crate::services::cloudflare_zones::Origin::Created,
                )
                .await;
                tracing::info!(%dmarc_name, "DMARC record published to Cloudflare");
            }
            Err(e) => tracing::error!(error = %e, %dmarc_name, "Cloudflare DMARC publish failed"),
        }
    }
}

/// Get existing DKIM key for a domain.
pub async fn get_dkim(db: &PgPool, domain_id: Uuid) -> Result<Option<DkimKey>, AppError> {
    let key = sqlx::query_as::<_, DkimKey>(
        "SELECT id, domain_id, selector, public_key, dns_record, created_at FROM dkim_keys WHERE domain_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(domain_id)
    .fetch_optional(db)
    .await?;
    Ok(key)
}

// ---------------------------------------------------------------------------
// SPF helpers for IP pool integration
// ---------------------------------------------------------------------------

/// Build the SPF value string, including all pool IPs (active + warming)
/// if any exist, otherwise falling back to the config's server_ipv4/ipv6.
pub(crate) async fn build_spf_value(db: &PgPool, dns_cfg: &DnsConfig) -> String {
    // Query pool IPs that should be included in SPF
    let pool_ips: Vec<(String, i16)> = sqlx::query_as(
        "SELECT ip_address, ip_version FROM email_ip_pool WHERE status IN ('active', 'warming') ORDER BY priority ASC",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();

    if pool_ips.is_empty() {
        // No pool — use config IPs
        if let Some(ref ipv6) = dns_cfg.server_ipv6 {
            format!("v=spf1 a mx ip4:{} ip6:{} -all", crate::services::public_ip::record_ipv4(dns_cfg), ipv6)
        } else {
            format!("v=spf1 a mx ip4:{} -all", crate::services::public_ip::record_ipv4(dns_cfg))
        }
    } else {
        let mut parts = vec!["v=spf1 a mx".to_string()];
        for (ip, version) in &pool_ips {
            if *version == 6 {
                parts.push(format!("ip6:{ip}"));
            } else {
                parts.push(format!("ip4:{ip}"));
            }
        }
        parts.push("-all".to_string());
        parts.join(" ")
    }
}

/// Persist the SPF TXT record for a domain, then publish the apex TXT RRset.
///
/// The apex usually carries other TXT records (site verification, key
/// material); only the row whose content starts with `v=spf1` is replaced and
/// the RRset handed to PowerDNS is rebuilt from every remaining row, so the
/// unattended pool automation keeps them.
pub(crate) async fn upsert_spf_record(
    db: &PgPool,
    client: &reqwest::Client,
    dns_cfg: &DnsConfig,
    domain_id: Uuid,
    domain_name: &str,
    spf_value: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "DELETE FROM dns_records WHERE domain_id = $1 AND record_type = 'TXT' \
         AND name = '@' AND content LIKE 'v=spf1%'",
    )
    .bind(domain_id)
    .execute(db)
    .await?;

    sqlx::query(
        "INSERT INTO dns_records (domain_id, record_type, name, content, ttl) \
         VALUES ($1, 'TXT', '@', $2, 3600)",
    )
    .bind(domain_id)
    .bind(spf_value)
    .execute(db)
    .await?;

    crate::services::dns::sync_rrset(
        db,
        client,
        dns_cfg,
        domain_name,
        crate::services::dns::RrsetScope::Domain(domain_id),
        "@",
        "TXT",
        3600,
        Some((spf_value, None)),
    )
    .await
}

/// Persist the DMARC TXT record for a domain, then publish the `_dmarc` RRset.
///
/// Only the existing `v=DMARC1` row is replaced; anything else the user parked
/// at `_dmarc` survives.
async fn upsert_dmarc_record(
    db: &PgPool,
    client: &reqwest::Client,
    dns_cfg: &DnsConfig,
    domain_id: Uuid,
    domain_name: &str,
    dmarc_value: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "DELETE FROM dns_records WHERE domain_id = $1 AND record_type = 'TXT' \
         AND name = '_dmarc' AND content LIKE 'v=DMARC1%'",
    )
    .bind(domain_id)
    .execute(db)
    .await?;

    sqlx::query(
        "INSERT INTO dns_records (domain_id, record_type, name, content, ttl) \
         VALUES ($1, 'TXT', '_dmarc', $2, 3600)",
    )
    .bind(domain_id)
    .bind(dmarc_value)
    .execute(db)
    .await?;

    crate::services::dns::sync_rrset(
        db,
        client,
        dns_cfg,
        domain_name,
        crate::services::dns::RrsetScope::Domain(domain_id),
        "_dmarc",
        "TXT",
        3600,
        Some((dmarc_value, None)),
    )
    .await
}

/// Best-effort update of the apex SPF TXT record in a Cloudflare-managed zone.
///
/// Pool-driven SPF automation covers Cloudflare-managed zones too, so a
/// domain whose zone lives there publishes an SPF that lists the sending
/// pool IPs. A new record is
/// created only when the zone has none. An existing `v=spf1` record is never
/// replaced (it may authorise other senders, e.g. `include:_spf.google.com`):
/// this server's `ip4:`/`ip6:` mechanisms are merged into it, and mechanisms
/// the panel added earlier that are no longer wanted (a retired pool IP) are
/// taken out again — same rules as Pro's email DNS.
// Only the IP pool (Solo Full) republishes SPF across every domain.
#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub(crate) async fn publish_spf_cloudflare(
    db: &PgPool,
    domain_id: Uuid,
    client: &reqwest::Client,
    creds: &crate::models::cloudflare::ResolvedCfCredentials,
    domain_name: &str,
    spf_value: &str,
) {
    use crate::models::cloudflare::CfCreateRecord;
    use crate::services::{cloudflare, cloudflare_zones};

    let existing = match cloudflare::list_all_dns_records(client, &creds.token, &creds.zone_id).await {
        Ok(records) => records,
        Err(e) => {
            tracing::error!(error = %e, domain = domain_name, "Cloudflare: cannot list records for SPF publish");
            return;
        }
    };
    let txt = |content: &str| CfCreateRecord {
        record_type: "TXT".to_owned(),
        name: domain_name.to_owned(),
        content: content.to_owned(),
        ttl: 3600,
        proxied: false,
        priority: None,
    };
    let apex_spf = existing.iter().find(|r| {
        r.record_type == "TXT"
            && r.name.eq_ignore_ascii_case(domain_name)
            && cloudflare_zones::unquote_txt(&r.content).to_ascii_lowercase().starts_with("v=spf1")
    });

    let result = match apex_spf {
        None => match cloudflare::create_or_adopt_dns_record(client, &creds.token, &creds.zone_id, &txt(spf_value)).await.map(|(r, _)| r) {
            Ok(rec) => {
                cloudflare_zones::record_written(db, domain_id, domain_name, &creds.zone_id, &rec, cloudflare_zones::Origin::Created)
                    .await;
                Ok(())
            }
            Err(e) => Err(e),
        },
        Some(old) => {
            let current = cloudflare_zones::unquote_txt(&old.content);
            let wanted: Vec<String> = cloudflare_zones::spf_terms(spf_value)
                .into_iter()
                .filter(|t| {
                    let l = t.to_ascii_lowercase();
                    l.starts_with("ip4:") || l.starts_with("ip6:")
                })
                .collect();
            let previously_added: Vec<String> = sqlx::query_scalar(
                "SELECT spf_added FROM cf_record_ownership WHERE zone_id = $1 AND cf_record_id = $2",
            )
            .bind(&creds.zone_id)
            .bind(&old.id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
            let (merged, added) = merge_spf_mechanisms(&current, &wanted, &previously_added);
            if merged == current {
                return;
            }
            match cloudflare::update_dns_record(client, &creds.token, &creds.zone_id, &old.id, &txt(&merged)).await {
                Ok(rec) => {
                    cloudflare_zones::record_owned(
                        db,
                        cloudflare_zones::OwnedRecord {
                            domain_id,
                            zone_id: &creds.zone_id,
                            cf_record_id: &rec.id,
                            record_type: "TXT",
                            name: &rec.name,
                            content: &rec.content,
                            kind: "spf",
                            origin: cloudflare_zones::Origin::Merged,
                            spf_added: added,
                        },
                    )
                    .await;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
    };

    match result {
        Ok(()) => tracing::info!(domain = domain_name, "SPF record published to Cloudflare"),
        Err(e) => {
            tracing::error!(error = %e, domain = domain_name, "Cloudflare SPF publish failed")
        }
    }
}

/// Merge `wanted` mechanisms into an existing SPF record without removing
/// anyone else's: mechanisms in `previously_added` (the panel's own, from
/// the ownership ledger) that are no longer wanted are dropped, missing
/// wanted ones go before the final `all` / `redirect=`. Returns the new
/// content and the panel's mechanisms in it.
#[cfg_attr(not(feature = "full"), allow(dead_code))]
fn merge_spf_mechanisms(current: &str, wanted: &[String], previously_added: &[String]) -> (String, Vec<String>) {
    let has = |list: &[String], t: &str| list.iter().any(|x| x.eq_ignore_ascii_case(t));
    let mut terms: Vec<String> = current
        .split_whitespace()
        .filter(|t| !(has(previously_added, t) && !has(wanted, t)))
        .map(str::to_owned)
        .collect();
    if !terms.first().is_some_and(|t| t.eq_ignore_ascii_case("v=spf1")) {
        terms.insert(0, "v=spf1".to_owned());
    }
    let tail = terms.iter().position(|t| {
        let l = t.to_ascii_lowercase();
        l.trim_start_matches(['-', '~', '?', '+']) == "all" || l.starts_with("redirect=")
    });
    let missing: Vec<String> = wanted.iter().filter(|w| !has(&terms, w)).cloned().collect();
    let at = tail.unwrap_or(terms.len());
    for (i, m) in missing.iter().enumerate() {
        terms.insert(at + i, m.clone());
    }
    let mut ours: Vec<String> = previously_added.iter().filter(|p| has(wanted, p)).cloned().collect();
    for m in missing {
        if !has(&ours, &m) {
            ours.push(m);
        }
    }
    (terms.join(" "), ours)
}

#[cfg(test)]
mod spf_merge_tests {
    use super::merge_spf_mechanisms;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn merges_without_removing_others() {
        let (m, ours) = merge_spf_mechanisms("v=spf1 include:_spf.google.com ~all", &v(&["ip4:192.0.2.1", "ip6:2001:db8::1"]), &[]);
        assert_eq!(m, "v=spf1 include:_spf.google.com ip4:192.0.2.1 ip6:2001:db8::1 ~all");
        assert_eq!(ours, v(&["ip4:192.0.2.1", "ip6:2001:db8::1"]));
    }

    #[test]
    fn retired_panel_ip_is_removed_foreign_kept() {
        let (m, ours) = merge_spf_mechanisms(
            "v=spf1 include:_spf.google.com ip4:192.0.2.1 ip4:198.51.100.9 ip4:203.0.113.5 ~all",
            &v(&["ip4:192.0.2.1"]),
            &v(&["ip4:192.0.2.1", "ip4:198.51.100.9"]),
        );
        // 198.51.100.9 was the panel's (retired pool IP); 203.0.113.5 is someone else's.
        assert_eq!(m, "v=spf1 include:_spf.google.com ip4:192.0.2.1 ip4:203.0.113.5 ~all");
        assert_eq!(ours, v(&["ip4:192.0.2.1"]));
    }

    #[test]
    fn already_present_is_unchanged() {
        let cur = "v=spf1 IP4:192.0.2.1 -all";
        assert_eq!(merge_spf_mechanisms(cur, &v(&["ip4:192.0.2.1"]), &[]).0, cur);
    }
}


/// The mail settings, for code that runs without the app state (deleting a
/// domain). Set at startup when the mail stack is configured.
pub static RUNTIME_CONFIG: std::sync::OnceLock<EmailConfig> = std::sync::OnceLock::new();

/// After a domain row is gone (its mailboxes, forwarders and DKIM key rows
/// cascade with it): stop accepting its mail, drop its logins, and remove its
/// stored mail and DKIM key.
/// Never fails the delete; problems are logged.
pub async fn cleanup_deleted_domain(db: &PgPool, domain_name: &str) {
    // Webmail sessions, contacts and settings of the domain's mailboxes.
    crate::services::webmail::on_domain_deleted(db, domain_name).await;
    let Some(config) = RUNTIME_CONFIG.get() else {
        // No mail configuration, so no Dovecot rebuild to carry it: MiraMail
        // grants of the domain's mailboxes (ended by the delete) follow here.
        dovecot::mailbox_grants_follow(db);
        return;
    };
    if domain_name.is_empty() || domain_name.contains('/') || domain_name.starts_with('.') {
        return;
    }
    // The domain is already gone: a failed rebuild is logged loudly (the next
    // mail change rebuilds again) rather than failing a delete that happened.
    if let Err(e) = postfix::rebuild_all(db, config).await {
        tracing::error!(error = %e, "Could not rebuild Postfix maps after domain deletion");
    }
    if let Err(e) = dovecot::rebuild_and_reload(db, config).await {
        tracing::error!(error = %e, "Could not rebuild Dovecot users after domain deletion");
    }
    // /var/mail/vhosts is vmail-only (0700): no existence check, and
    // `rm -rf` of a missing path succeeds.
    for dir in [
        format!("{}/{domain_name}", config.mail_base_dir.trim_end_matches('/')),
        format!("{}/{domain_name}", config.dkim_key_dir.trim_end_matches('/')),
    ] {
        match crate::sudo::Sudo::new().args(["rm", "-rf", "--", &dir]).output().await {
            Ok(o) if !o.status.success() => tracing::warn!(
                path = %dir,
                error = %String::from_utf8_lossy(&o.stderr).trim(),
                "Could not remove the deleted domain's mail files"
            ),
            Err(e) => tracing::warn!(path = %dir, error = %e, "Could not remove the deleted domain's mail files"),
            _ => {}
        }
    }
}

/// Write content to a file via `sudo tee` (for paths not covered by
/// nginx::sudo_write_config's allow-list, e.g. /etc/opendkim/).
async fn sudo_write_file(path: &str, content: &str) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;

    let mut child = crate::sudo::Sudo::new()
        .args(["tee", "--", path])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(content.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        drop(stdin);
    }

    let status = child.wait().await.map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("sudo tee exited with {status}"));
    }
    Ok(())
}

#[cfg(test)]
mod mailbox_quota_tests {
    use super::{mailbox_quota, resolve_update_quota};

    #[test]
    fn zero_is_unlimited_and_bounds_hold() {
        assert_eq!(mailbox_quota(0).unwrap(), None);
        assert_eq!(mailbox_quota(1).unwrap(), Some(1));
        assert_eq!(mailbox_quota(250).unwrap(), Some(250));
        assert_eq!(mailbox_quota(102_400).unwrap(), Some(102_400));
        assert!(mailbox_quota(-1).is_err());
        assert!(mailbox_quota(102_401).is_err());
    }

    #[test]
    fn an_update_without_a_quota_keeps_the_current_one() {
        // Unlimited stays unlimited.
        assert_eq!(resolve_update_quota(None, None).unwrap(), None);
        assert_eq!(resolve_update_quota(None, Some(0)).unwrap(), None);
        assert_eq!(resolve_update_quota(None, Some(500)).unwrap(), Some(500));
        assert_eq!(resolve_update_quota(Some(0), Some(500)).unwrap(), None);
        assert_eq!(resolve_update_quota(Some(1024), None).unwrap(), Some(1024));
        assert!(resolve_update_quota(Some(-5), Some(500)).is_err());
    }
}
