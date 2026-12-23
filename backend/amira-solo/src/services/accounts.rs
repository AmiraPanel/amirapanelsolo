//! Account orchestration — simplified for Solo (single-user panel).
//!
//! The multi-tenant parent_id hierarchy and plan limit checks from Pro are
//! removed. The Solo user is always admin.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::config::{DnsConfig, PathsConfig, SslConfig};
use crate::error::AppError;
use crate::models::account::{
    Account, AccountSummary, CreateAccountRequest, PaginatedResponse, UpdateAccountRequest,
};
use crate::models::plan::Plan;
use crate::services::{domains, nginx, system_user};

/// Roles that can be persisted for panel accounts.
const ALLOWED_ROLES: &[&str] = &["user", "reseller", "admin"];

/// List accounts with pagination and search.
///
/// Solo simplification: no parent_id filtering (no reseller hierarchy).
pub async fn list_accounts(
    db: &PgPool,
    page: i64,
    per_page: i64,
    search: Option<&str>,
    status: Option<&str>,
    _parent_id: Option<Uuid>,
) -> Result<PaginatedResponse<AccountSummary>, AppError> {
    let page = page.max(1);
    let per_page = per_page.clamp(1, 100);
    let offset = (page - 1) * per_page;

    let search_pattern = search.map(|s| format!("%{s}%"));

    let total: (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*) FROM accounts a
        WHERE ($1::TEXT IS NULL OR a.username ILIKE $1 OR a.email ILIKE $1)
          AND ($2::TEXT IS NULL OR a.status = $2)
        "#,
    )
    .bind(&search_pattern)
    .bind(status)
    .fetch_one(db)
    .await?;

    let accounts = sqlx::query_as::<_, AccountSummary>(
        r#"
        SELECT
            a.id, a.email, a.username, a.role, a.plan_id, a.parent_id,
            p.name as plan_name,
            a.status, a.system_username,
            a.disk_usage_mb, a.bandwidth_usage_mb,
            (SELECT COUNT(*) FROM domains d WHERE d.account_id = a.id) as domain_count,
            a.created_at
        FROM accounts a
        LEFT JOIN plans p ON p.id = a.plan_id
        WHERE ($1::TEXT IS NULL OR a.username ILIKE $1 OR a.email ILIKE $1)
          AND ($2::TEXT IS NULL OR a.status = $2)
        ORDER BY a.created_at DESC
        LIMIT $3 OFFSET $4
        "#,
    )
    .bind(&search_pattern)
    .bind(status)
    .bind(per_page)
    .bind(offset)
    .fetch_all(db)
    .await?;

    let total_pages = (total.0 as f64 / per_page as f64).ceil() as i64;

    Ok(PaginatedResponse {
        data: accounts,
        total: total.0,
        page,
        per_page,
        total_pages,
    })
}

/// Get a single account by ID.
pub async fn get_account(db: &PgPool, id: Uuid) -> Result<Account, AppError> {
    sqlx::query_as::<_, Account>("SELECT * FROM accounts WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Create a new hosting account with full provisioning.
///
/// Solo simplification: no templates param (Nginx uses format! strings).
pub async fn create_account(
    db: &PgPool,
    req: CreateAccountRequest,
    plan: &Plan,
    paths: &PathsConfig,
) -> Result<Account, AppError> {
    let username = req.username.trim().to_lowercase();
    if username.is_empty() || username.len() > 32 {
        return Err(AppError::Validation(
            "Username must be 1-32 characters".to_owned(),
        ));
    }
    if req.password.len() < 8 {
        return Err(AppError::Validation(
            "Password must be at least 8 characters".to_owned(),
        ));
    }
    if req.password.len() > 72 {
        return Err(AppError::Validation(
            "Password must be at most 72 bytes (bcrypt limit)".to_owned(),
        ));
    }

    let sys_username = format!("usr_{username}");
    system_user::validate_username(&sys_username)?;

    let home_dir = format!("{}/{sys_username}", paths.home_base);

    let password = req.password.clone();
    let password_hash =
        tokio::task::spawn_blocking(move || bcrypt::hash(password, bcrypt::DEFAULT_COST))
            .await
            .map_err(|e| AppError::Internal(format!("bcrypt task failed: {e}")))?
            .map_err(|e| AppError::Internal(format!("bcrypt hash failed: {e}")))?;

    let role = req.role.as_deref().unwrap_or("user");
    if !ALLOWED_ROLES.contains(&role) {
        return Err(AppError::Validation(format!(
            "Invalid role '{role}'. Allowed roles: {}",
            ALLOWED_ROLES.join(", ")
        )));
    }

    // Security → PHP Hardening → "Harden new accounts" (on by default).
    let hardening_opt_out = !crate::services::php_hardening::harden_new_accounts(db).await;

    // Persist intent before touching the host. If a later step is interrupted,
    // the account remains unable to log in and provisioning can be retried.
    // The first eight characters of an account id name its containers,
    // images and builds: no two accounts share them. A
    // new id is drawn until its prefix is free, under one lock.
    let mut id_tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('amira.account-id-prefix'))").execute(&mut *id_tx).await?;
    let mut new_id = uuid::Uuid::new_v4();
    for _ in 0..16 {
        let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts WHERE left(id::text, 8) = left($1::text, 8))")
            .bind(new_id)
            .fetch_one(&mut *id_tx)
            .await?;
        if !taken {
            break;
        }
        new_id = uuid::Uuid::new_v4();
    }
    let account = sqlx::query_as::<_, Account>(
        r#"
        INSERT INTO accounts (email, password_hash, role, username, plan_id, status,
                              system_username, home_directory, parent_id, php_hardening_opt_out, id)
        VALUES ($1, $2, $3, $4, $5, 'provisioning', $6, $7, $8, $9, $10)
        RETURNING *
        "#,
    )
    .bind(&req.email)
    .bind(&password_hash)
    .bind(role)
    .bind(&username)
    .bind(plan.id)
    .bind(&sys_username)
    .bind(&home_dir)
    .bind(req.parent_id)
    .bind(hardening_opt_out)
    .bind(new_id)
    .fetch_one(&mut *id_tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) => {
            if dbe.constraint() == Some("accounts_email_key") {
                AppError::Conflict("An account with this email already exists".to_owned())
            } else if dbe.constraint() == Some("accounts_username_key") {
                AppError::Conflict("An account with this username already exists".to_owned())
            } else if dbe.constraint() == Some("accounts_system_username_key") {
                AppError::Conflict("System username conflict".to_owned())
            } else {
                AppError::Database(e)
            }
        }
        _ => AppError::Database(e),
    })?;
    id_tx.commit().await?;

    if account.role == "admin" {
        // Every caller (panel, MCP, the AI assistant) goes through here; the
        // AI Security Guard (PB-10, Solo Full) reads new administrators from
        // this entry and treats one without it as made outside the panel.
        crate::services::audit::log_action(db, None, "admin_created", Some("account"), Some(account.id), Some(serde_json::json!({ "username": account.username })), None, None).await;
    }

    resume_account_provisioning(db, account.id, plan, paths).await
}

/// Verify/recreate every idempotent host resource for a partially provisioned
/// Solo account. The advisory transaction lock serializes concurrent retries.
pub async fn resume_account_provisioning(
    db: &PgPool,
    account_id: Uuid,
    plan: &Plan,
    paths: &PathsConfig,
) -> Result<Account, AppError> {
    // In its own task, as the other status changes (see in_own_task): a
    // dropped request does not release the account while root commands
    // still set it up.
    let (db, plan, paths) = (db.clone(), plan.clone(), paths.clone());
    in_own_task(async move { resume_account_provisioning_owned(&db, account_id, &plan, &paths).await }).await
}

async fn resume_account_provisioning_owned(
    db: &PgPool,
    account_id: Uuid,
    plan: &Plan,
    paths: &PathsConfig,
) -> Result<Account, AppError> {
    // A status writer like the others: never at the same time as a
    // deletion of the account (which accepts a provisioning one).
    let _status = status_lock(account_id).await;
    let mut lock = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 7419))")
        .bind(format!("account-provisioning:{account_id}"))
        .execute(&mut *lock)
        .await?;

    // NO KEY UPDATE: kept while the host is set up (nothing changes the row
    // meanwhile) without making rows that refer to the account wait.
    let account = sqlx::query_as::<_, Account>("SELECT * FROM accounts WHERE id = $1 FOR NO KEY UPDATE")
        .bind(account_id)
        .fetch_optional(&mut *lock)
        .await?
        .ok_or(AppError::NotFound)?;
    if account.status != "provisioning" {
        lock.commit().await?;
        return Ok(account);
    }
    if account.plan_id != Some(plan.id) {
        lock.commit().await?;
        return Err(AppError::Conflict(
            "account provisioning plan does not match the requested plan".to_owned(),
        ));
    }

    sqlx::query("UPDATE accounts SET provisioning_error = NULL, updated_at = NOW() WHERE id = $1")
        .bind(account_id)
        .execute(&mut *lock)
        .await?;

    match provision_host_resources(&account, plan, paths).await {
        Ok(()) => {
            let ready = sqlx::query_as::<_, Account>(
                "UPDATE accounts SET status = 'active', provisioning_error = NULL, updated_at = NOW() WHERE id = $1 RETURNING *",
            )
            .bind(account_id)
            .fetch_one(&mut *lock)
            .await?;
            lock.commit().await?;
            Ok(ready)
        }
        Err(error) => {
            let message = error.to_string();
            if let Err(update_error) = sqlx::query(
                "UPDATE accounts SET provisioning_error = $2, updated_at = NOW() WHERE id = $1",
            )
            .bind(account_id)
            .bind(&message)
            .execute(&mut *lock)
            .await
            {
                tracing::error!(error = %update_error, account_id = %account_id, "failed to persist account provisioning error");
                lock.rollback().await.ok();
            } else {
                lock.commit().await?;
            }
            Err(error)
        }
    }
}

async fn provision_host_resources(
    account: &Account,
    plan: &Plan,
    paths: &PathsConfig,
) -> Result<(), AppError> {
    let sys_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Internal("account is missing its system username".to_owned()))?;
    system_user::create_system_user(sys_username, &paths.home_base).await?;

    if let Err(error) = system_user::set_disk_quota(
        sys_username,
        i64::from(plan.disk_mb),
        (f64::from(plan.disk_mb) * 1.1) as i64,
    )
    .await
    {
        tracing::warn!(error = %error, "failed to set disk quota (quota may not be enabled)");
    }

    // One pool per installed PHP version. `ensure_*` is idempotent, so a
    // provisioning retry neither rewrites existing pools nor reloads php-fpm.
    let (max_children, memory_limit_mb) = nginx::pool_limits_for_memory(plan.memory_limit_mb);
    let mut installed_count = 0_u8;
    for version in nginx::PHP_VERSIONS {
        if !nginx::is_php_version_installed(version) {
            continue;
        }
        installed_count += 1;
        // A new account runs hardened PHP (services::php_hardening).
        nginx::ensure_php_fpm_pool_with_limits(
            sys_username,
            version,
            max_children,
            memory_limit_mb,
            true,
        )
        .await?;
    }
    if installed_count == 0 {
        return Err(AppError::Conflict(
            "no supported PHP-FPM version is installed".to_owned(),
        ));
    }
    Ok(())
}

/// What [`revoke_account_credentials`] removed.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokedCredentials {
    pub sessions: u64,
    pub passkeys: u64,
}

/// Sign an account out everywhere and remove its passkeys: every refresh
/// token (browser sessions and OAuth/MCP grants) and every registered
/// passkey. Used when its password is reset, modelled on
/// `two_factor_reset` (which keeps OAuth grants: a lost phone is not a
/// leaked password). API keys are separate, named credentials and stay.
pub async fn revoke_account_credentials(
    conn: &mut PgConnection,
    account_id: Uuid,
) -> Result<RevokedCredentials, AppError> {
    let sessions = sqlx::query("DELETE FROM refresh_tokens WHERE account_id = $1")
        .bind(account_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    let passkeys = sqlx::query("DELETE FROM account_passkeys WHERE account_id = $1")
        .bind(account_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    Ok(RevokedCredentials { sessions, passkeys })
}

/// Update an account.
pub async fn update_account(
    db: &PgPool,
    id: Uuid,
    req: UpdateAccountRequest,
) -> Result<Account, AppError> {
    let existing = get_account(db, id).await?;

    let email = req.email.as_deref().unwrap_or(&existing.email);
    let email_changed = email != existing.email.as_str();

    let password_hash = if let Some(ref new_password) = req.password {
        if new_password.len() < 8 {
            return Err(AppError::Validation(
                "Password must be at least 8 characters".to_owned(),
            ));
        }
        if new_password.len() > 72 {
            return Err(AppError::Validation(
                "Password must be at most 72 bytes (bcrypt limit)".to_owned(),
            ));
        }
        let pw = new_password.clone();
        tokio::task::spawn_blocking(move || bcrypt::hash(pw, bcrypt::DEFAULT_COST))
            .await
            .map_err(|e| AppError::Internal(format!("bcrypt task failed: {e}")))?
            .map_err(|e| AppError::Internal(format!("bcrypt hash failed: {e}")))?
    } else {
        existing.password_hash.clone()
    };

    let plan_id = req.plan_id.or(existing.plan_id);
    let role = req.role.as_deref().unwrap_or(&existing.role);
    if !ALLOWED_ROLES.contains(&role) {
        return Err(AppError::Validation(format!(
            "Invalid role '{role}'. Allowed roles: {}",
            ALLOWED_ROLES.join(", ")
        )));
    }

    let mut tx = db.begin().await?;
    let account = sqlx::query_as::<_, Account>(
        r#"
        UPDATE accounts SET
            password_changed_at = CASE WHEN $6 OR email IS DISTINCT FROM $2 THEN NOW() ELSE password_changed_at END,
            email = $2,
            password_hash = $3,
            plan_id = $4,
            role = $5,
            updated_at = NOW()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(email)
    .bind(&password_hash)
    .bind(plan_id)
    .bind(role)
    .bind(req.password.is_some())
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) if dbe.constraint() == Some("accounts_email_key") => {
            AppError::Conflict("An account with this email already exists".to_owned())
        }
        _ => AppError::Database(e),
    })?;
    // A password set by the administrator is a reset: whoever held the old
    // one must not keep a way in through a session, an OAuth grant or a
    // passkey they registered. A changed sign-in email (the login name)
    // ends every session and OAuth grant too (both are refresh_tokens rows):
    // it advanced password_changed_at, but the refresh tokens brought the
    // sessions straight back (as Pro). Passkeys stay: they are not tied to
    // the address.
    let revoked = if req.password.is_some() {
        Some(revoke_account_credentials(&mut tx, id).await?)
    } else if email_changed {
        let sessions = sqlx::query("DELETE FROM refresh_tokens WHERE account_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        Some(RevokedCredentials { sessions, passkeys: 0 })
    } else {
        None
    };
    tx.commit().await?;
    if let Some(revoked) = revoked {
        crate::services::audit::log_action(
            db,
            None,
            "account_credentials_revoked",
            Some("account"),
            Some(id),
            Some(serde_json::json!({
                "reason": if req.password.is_some() { "password reset" } else { "sign-in email changed" },
                "sessions": revoked.sessions,
                "passkeys": revoked.passkeys,
            })),
            None,
            None,
        )
        .await;
    }

    if account.role == "admin" && existing.role != "admin" {
        // Promoted to administrator (AI Security Guard PB-10, Solo Full).
        crate::services::audit::log_action(db, None, "admin_created", Some("account"), Some(account.id), Some(serde_json::json!({ "username": account.username, "promoted": true })), None, None).await;
    }

    Ok(account)
}

async fn account_has_cleanup_blockers(
    connection: &mut PgConnection,
    account_id: Uuid,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        r#"
        SELECT EXISTS (SELECT 1 FROM databases WHERE account_id = $1)
            OR EXISTS (SELECT 1 FROM database_users WHERE account_id = $1)
            OR EXISTS (SELECT 1 FROM email_accounts WHERE account_id = $1)
            OR EXISTS (SELECT 1 FROM email_forwarders WHERE account_id = $1)
            OR EXISTS (SELECT 1 FROM ftp_accounts WHERE account_id = $1)
            OR EXISTS (SELECT 1 FROM cron_jobs WHERE account_id = $1)
            OR EXISTS (SELECT 1 FROM backups WHERE account_id = $1)
            OR EXISTS (SELECT 1 FROM backup_schedules WHERE account_id = $1)
            OR EXISTS (SELECT 1 FROM directory_privacy WHERE account_id = $1)
            OR EXISTS (SELECT 1 FROM terminal_sessions WHERE account_id = $1 AND status = 'active')
            OR EXISTS (SELECT 1 FROM apps WHERE account_id = $1 AND status != 'deleted')
            OR EXISTS (SELECT 1 FROM docker_containers WHERE account_id = $1 AND status != 'deleted')
            OR EXISTS (SELECT 1 FROM compose_stacks WHERE account_id = $1)
            OR EXISTS (SELECT 1 FROM load_balancers WHERE account_id = $1 AND status != 'deleted')
            OR EXISTS (
                SELECT 1 FROM email_marketing_campaigns
                WHERE account_id = $1 AND status IN ('scheduled', 'sending')
            )
        "#,
    )
    .bind(account_id)
    .fetch_one(connection)
    .await
    .map_err(AppError::Database)
}

/// How saving a new account status ended.
enum Saved {
    /// Committed (acknowledged).
    Done(Account),
    /// The statement failed: rolled back, the stored status is the old one.
    Refused(sqlx::Error),
    /// The COMMIT was sent but not acknowledged: it may or may not have
    /// happened (only a fresh read can tell).
    Unknown(sqlx::Error),
}

/// Tests: the next [`save_status`] commits but reports the COMMIT as failed
/// (an acknowledgement lost on the way back).
#[cfg(test)]
pub(crate) static TEST_LOSE_COMMIT_ACK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Tests: the next [`save_status`] fails its statement (as a refusing
/// trigger would).
#[cfg(test)]
pub(crate) static TEST_REFUSE_SAVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);



/// The lock every change of an account's status holds from before the host
/// is touched until the outcome is settled (host put back included): two
/// such changes of one account never interleave.
async fn status_lock(id: Uuid) -> crate::services::local_lock::LocalLock {
    crate::services::local_lock::hold("account-status", id).await
}

/// Write `status` in `tx` (which holds the account row) and commit.
async fn save_status(mut tx: sqlx::Transaction<'_, sqlx::Postgres>, id: Uuid, status: &str) -> Saved {
    let saved = sqlx::query_as::<_, Account>("UPDATE accounts SET status = $2, updated_at = NOW() WHERE id = $1 RETURNING *")
        .bind(id)
        .bind(status)
        .fetch_one(&mut *tx)
        .await;
    #[cfg(test)]
    let saved = if TEST_REFUSE_SAVE.swap(false, std::sync::atomic::Ordering::AcqRel) {
        Err(sqlx::Error::Protocol("test: the status change was refused".to_owned()))
    } else {
        saved
    };
    let updated = match saved {
        Ok(u) => u,
        Err(e) => {
            // Never committed; ended now (bounded) so its row lock goes.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), tx.rollback()).await;
            return Saved::Refused(e);
        }
    };
    match tx.commit().await {
        #[cfg(test)]
        Ok(()) if TEST_LOSE_COMMIT_ACK.swap(false, std::sync::atomic::Ordering::AcqRel) => {
            Saved::Unknown(sqlx::Error::Protocol("test: the commit acknowledgement was lost".to_owned()))
        }
        Ok(()) => Saved::Done(updated),
        Err(e) => Saved::Unknown(e),
    }
}

/// The account's stored status, read fresh with its row lock (so a COMMIT
/// still being finished is waited for), bounded. `None`: not known.
async fn stored_status(db: &PgPool, id: Uuid) -> Option<Account> {
    let read = async {
        let mut tx = db.begin().await?;
        let a = sqlx::query_as::<_, Account>("SELECT * FROM accounts WHERE id = $1 FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?;
        tx.rollback().await?;
        Ok::<_, sqlx::Error>(a)
    };
    match tokio::time::timeout(std::time::Duration::from_secs(30), read).await {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => {
            tracing::error!(account_id = %id, error = %e, "account status unknown after an unacknowledged commit");
            None
        }
        Err(_) => {
            tracing::error!(account_id = %id, "account status unknown after an unacknowledged commit (no answer in time)");
            None
        }
    }
}

/// What the host does after a status change whose COMMIT was not
/// acknowledged, from the status stored now (`None`: unknown).
#[derive(Debug, PartialEq, Eq)]
enum AfterUnknown {
    /// It committed: carry on as after a commit.
    Committed,
    /// It did not: the host goes back to `before`.
    Undo,
    /// Not known, but the status was already the target (an unsuspension
    /// of an active account): the host was not changed and stays as it is.
    Keep,
    /// Not known (or changed again by someone else): the host is left
    /// suspended (or made suspended again) — never open while unsure.
    Suspended,
}

fn after_unknown(target: &str, before: &str, stored: Option<&str>) -> AfterUnknown {
    match stored {
        Some(s) if s == target => AfterUnknown::Committed,
        Some(s) if s == before => AfterUnknown::Undo,
        None if target == "active" && before == "active" => AfterUnknown::Keep,
        _ => AfterUnknown::Suspended,
    }
}

/// Undo a host change after the database refused it: every step tried
/// (every domain, the user, the reload) whatever failed before; the first
/// error is returned.
async fn undo_host_change(
    paths: &PathsConfig,
    system_username: Option<&str>,
    domains: &[String],
    suspended: bool,
) -> Result<(), AppError> {
    let mut first: Option<AppError> = None;
    let mut keep = |r: Result<(), AppError>| {
        if let Err(e) = r {
            first.get_or_insert(e);
        }
    };
    if suspended {
        if let Some(username) = system_username {
            keep(system_user::suspend_user(username).await);
            crate::services::pm2::stop_for_suspension(username).await;
        }
        for domain in domains {
            keep(nginx::suspend_server_block(paths, domain).await);
        }
    } else {
        for domain in domains {
            keep(nginx::unsuspend_server_block(paths, domain).await);
        }
        if let Some(username) = system_username {
            keep(system_user::unsuspend_user(username).await);
            crate::services::pm2::resume_after_suspension(username).await;
        }
    }
    if !domains.is_empty() {
        match nginx::test_nginx_config().await {
            Ok(()) => keep(nginx::reload_nginx().await),
            Err(e) => keep(Err(e)),
        }
    }
    first.map_or(Ok(()), Err)
}

async fn set_host_suspended(
    paths: &PathsConfig,
    system_username: Option<&str>,
    domains: &[String],
    suspended: bool,
) -> Result<(), AppError> {
    if suspended {
        if let Some(username) = system_username {
            system_user::suspend_user(username).await?;
            // The account's PM2 service would keep its Node.js apps running
            // and start them at every boot: stopped while suspended.
            crate::services::pm2::stop_for_suspension(username).await;
        }
        for domain in domains {
            nginx::suspend_server_block(paths, domain).await?;
        }
    } else {
        for domain in domains {
            nginx::unsuspend_server_block(paths, domain).await?;
        }
        if let Some(username) = system_username {
            system_user::unsuspend_user(username).await?;
            crate::services::pm2::resume_after_suspension(username).await;
        }
    }

    if !domains.is_empty() {
        nginx::test_nginx_config().await?;
        nginx::reload_nginx().await?;
    }
    Ok(())
}

/// Run a status change of an account in its own task, the caller waiting
/// for it: a request dropped mid-way (browser gone, proxy timeout) cannot
/// cut it off between changing the host and settling the outcome (putting
/// the host back included), nor release the account's status lock early.
async fn in_own_task<T: Send + 'static>(
    work: impl std::future::Future<Output = Result<T, AppError>> + Send + 'static,
) -> Result<T, AppError> {
    tokio::spawn(work).await.map_err(|e| AppError::Internal(format!("account status task failed: {e}")))?
}

/// Suspend an account and all of its Nginx server blocks.
pub async fn suspend_account(db: &PgPool, id: Uuid, paths: &PathsConfig) -> Result<SuspendOutcome, AppError> {
    let (db, paths) = (db.clone(), paths.clone());
    in_own_task(async move { suspend_account_owned(&db, id, &paths).await }).await
}

async fn suspend_account_owned(
    db: &PgPool,
    id: Uuid,
    paths: &PathsConfig,
) -> Result<SuspendOutcome, AppError> {
    let _status = status_lock(id).await;
    let mut tx = db.begin().await?;
    let account = sqlx::query_as::<_, Account>("SELECT * FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
    if account.role == "admin" {
        return Err(AppError::Forbidden);
    }
    if !matches!(account.status.as_str(), "active" | "suspended") {
        return Err(AppError::Conflict(format!(
            "Account cannot be suspended while its status is '{}'",
            account.status
        )));
    }
    let domains = sqlx::query_scalar::<_, String>(
        "SELECT domain FROM domains WHERE account_id = $1 ORDER BY domain",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;

    if let Err(error) =
        set_host_suspended(paths, account.system_username.as_deref(), &domains, true).await
    {
        if account.status == "active" {
            // Every step tried (undo_host_change), not stopped at the first
            // that fails.
            if let Err(rollback_error) =
                undo_host_change(paths, account.system_username.as_deref(), &domains, false).await
            {
                tracing::error!(error = %rollback_error, account_id = %id, "Failed to roll back account suspension");
            }
        }
        return Err(error);
    }

    // The database step can fail now that the host is suspended (a
    // database trigger refusing, a deadlock): the host goes back as it was,
    // never suspended while the panel says active.
    // A COMMIT whose acknowledgement is lost is resolved from the status
    // stored now (fresh locked read): the host follows it, never the old
    // status blindly; unknown leaves the host suspended.
    let updated = match save_status(tx, id, "suspended").await {
        Saved::Done(u) => u,
        Saved::Refused(e) => {
            if account.status == "active" {
                if let Err(rollback_error) =
                    undo_host_change(paths, account.system_username.as_deref(), &domains, false).await
                {
                    tracing::error!(error = %rollback_error, account_id = %id, "Failed to undo the host suspension after the database refused it");
                }
            }
            return Err(e.into());
        }
        Saved::Unknown(e) => {
            // The commit may have happened: MiraMail grants follow either way.
            crate::services::dovecot::mailbox_grants_follow(db);
            let stored = stored_status(db, id).await;
            match after_unknown("suspended", &account.status, stored.as_ref().map(|a| a.status.as_str())) {
                AfterUnknown::Committed => stored.ok_or_else(|| AppError::from(e))?,
                AfterUnknown::Undo => {
                    if account.status == "active" {
                        if let Err(rollback_error) =
                            undo_host_change(paths, account.system_username.as_deref(), &domains, false).await
                        {
                            tracing::error!(error = %rollback_error, account_id = %id, "Failed to undo the host suspension (not committed)");
                        }
                    }
                    return Err(e.into());
                }
                AfterUnknown::Keep | AfterUnknown::Suspended => {
                    tracing::error!(account_id = %id, "account suspension outcome unknown: the host stays suspended");
                    return Err(e.into());
                }
            }
        }
    };
    // MiraMail grants (Solo Full) of the account's mailboxes ended in that
    // commit (database trigger): the grants file follows now (nothing on a
    // server never paired). No Dovecot users rebuild runs here to do it.
    crate::services::dovecot::mailbox_grants_follow(db);
    let still_running = apply_status_to_services(db, id, true, paths).await;
    // What could not be stopped is said, not retried.
    crate::services::audit::log_action(
        db,
        Some(id),
        "account.suspend",
        Some("account"),
        Some(id),
        Some(serde_json::json!({ "stacks_still_running": still_running })),
        None,
        None,
    )
    .await;
    if !still_running.is_empty() {
        let _ = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('docker', 'warning', $1, $2)")
            .bind(format!(
                "The account {} is suspended, but its Docker Compose stack(s) {} could not be stopped: stop them when Docker is available, or suspend the account again.",
                updated.username,
                still_running.join(", ")
            ))
            .bind(serde_json::json!({ "account_id": id, "projects": still_running }))
            .execute(db)
            .await;
    }
    Ok(SuspendOutcome { account: updated, stacks_still_running: still_running })
}

/// A suspension's result: the account, and the Compose stacks that could
/// not be stopped (Docker away, a deploy holding the stack, a helper error).
pub struct SuspendOutcome {
    pub account: Account,
    pub stacks_still_running: Vec<String>,
}

impl SuspendOutcome {
    /// The note for the answer, when stacks still run.
    #[must_use]
    pub fn note(&self) -> Option<String> {
        (!self.stacks_still_running.is_empty()).then(|| {
            format!("still running: {}; stop them when Docker is available, or suspend again", self.stacks_still_running.join(", "))
        })
    }
}

/// What suspension stops besides the websites and the login shell (the AI
/// Security Guard suspends a compromised account to contain it): the
/// account's cron jobs, its FTP logins, and its open terminal / code editor
/// sessions. Unsuspending restores cron and FTP from the panel's records.
/// Best effort: each failure is logged.
async fn apply_status_to_services(db: &PgPool, id: Uuid, suspended: bool, paths: &PathsConfig) -> Vec<String> {
    if let Err(e) = crate::services::cron::sync_crontab(db, id).await {
        tracing::warn!(account_id = %id, error = %e, "cron jobs not updated after a status change");
    }
    if let Err(e) = crate::services::ftp::sync_ftp_passwd(db).await {
        tracing::warn!(account_id = %id, error = %e, "FTP logins not updated after a status change");
    }
    // Docker containers and Compose stacks: stopped on suspension, exactly
    // those started again on unsuspend.
    // Apps (PM2, Python, binaries) too: the login shell is nologin, but a
    // systemd unit or PM2 runs the code directly and restarts it at boot.
    let mut not_stopped = Vec::new();
    if suspended {
        crate::services::docker::stop_for_suspension(db, id).await;
        not_stopped = crate::services::compose_stacks::stop_for_suspension(db, id).await;
        crate::services::apps::stop_for_suspension(db, id, paths).await;
    } else {
        crate::services::docker::start_after_suspension(db, id).await;
        crate::services::compose_stacks::start_after_suspension(db, id).await;
        crate::services::apps::start_after_suspension(db, id, paths).await;
    }
    // The account's PHP-FPM pools: stopped while it is suspended (its sites
    // answer 503 before PHP anyway, and no worker keeps running), made again
    // on unsuspend from the plan's limits, as the pool guard does for every
    // active account.
    let username: Option<String> = sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .flatten();
    if let Some(username) = username {
        // Under the pool lock, from the status the database has now, so the
        // pool guard's prune and this change cannot interleave.
        let _pools = PHP_POOL_STATE_LOCK.lock().await;
        match account_status_of(db, &username).await.as_deref() {
            Some("suspended") => php_pools_stop(&username).await,
            Some("active") => php_pools_start(db, id, &username).await,
            other => tracing::warn!(account_id = %id, status = ?other, suspended, "PHP-FPM pools left as they are (status changed again or unknown)"),
        }
    }
    if suspended {
        match crate::services::terminal::list_sessions(db, id).await {
            Ok(sessions) => {
                let mut ports = Vec::new();
                for s in sessions {
                    if crate::services::terminal::kill_session(db, s.id, id).await.is_ok() {
                        ports.push(s.port);
                    }
                }
                if let Err(e) = crate::services::terminal::teardown_session_proxies(&ports).await {
                    tracing::warn!(account_id = %id, error = %e, "terminal proxies not removed after suspension");
                }
            }
            Err(e) => tracing::warn!(account_id = %id, error = %e, "terminal sessions not stopped after suspension"),
        }
    }
    not_stopped
}

/// Held while an account's PHP-FPM pools are made or removed because of
/// its status (suspend, unsuspend, the pool guard's prune and repair), each
/// deciding from the status read under it.
pub(crate) static PHP_POOL_STATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The account status of a hosting user, from the database now.
pub(crate) async fn account_status_of(db: &PgPool, username: &str) -> Option<String> {
    sqlx::query_scalar("SELECT status FROM accounts WHERE system_username = $1")
        .bind(username)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
}

/// Every PHP-FPM pool of `username` removed, and that PHP version reloaded.
pub(crate) async fn php_pools_stop(username: &str) {
    for version in nginx::PHP_VERSIONS {
        if !std::path::Path::new(&nginx::php_fpm_pool_path(username, version)).exists() {
            continue;
        }
        match nginx::delete_php_fpm_pool(username, version).await {
            Ok(()) => {
                if let Err(e) = nginx::reload_php_fpm_or_queue(version).await {
                    tracing::warn!(username, php_version = version, error = %e, "PHP-FPM not reloaded after a suspended account's pool was removed (the pool guard retries)");
                }
            }
            Err(e) => tracing::warn!(username, php_version = version, error = %e, "the suspended account's PHP-FPM pool was not removed"),
        }
    }
}

/// The pools of the account's domains' PHP versions (and the panel's
/// default one) made again; what the pool guard would do within minutes.
async fn php_pools_start(db: &PgPool, id: Uuid, username: &str) {
    let mut versions: Vec<String> = sqlx::query_scalar("SELECT DISTINCT php_version FROM domains WHERE account_id = $1 AND php_version IS NOT NULL")
        .bind(id)
        .fetch_all(db)
        .await
        .unwrap_or_default();
    let default: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'default_php_version'").fetch_optional(db).await.ok().flatten();
    if let Some(d) = default.map(|d| d.trim().to_owned()).filter(|d| nginx::PHP_VERSIONS.contains(&d.as_str())) {
        if !versions.contains(&d) {
            versions.push(d);
        }
    }
    for version in versions.iter().filter(|v| nginx::is_php_version_installed(v)) {
        if let Err(e) = nginx::ensure_php_fpm_pool(db, username, version).await {
            tracing::warn!(username, php_version = %version, error = %e, "PHP-FPM pool not made again after unsuspension (the pool guard retries)");
        }
    }
}

/// Unsuspend an account (in its own task, as [`suspend_account`]).
pub async fn unsuspend_account(db: &PgPool, id: Uuid, paths: &PathsConfig) -> Result<Account, AppError> {
    let (db, paths) = (db.clone(), paths.clone());
    in_own_task(async move { unsuspend_account_owned(&db, id, &paths).await }).await
}

async fn unsuspend_account_owned(
    db: &PgPool,
    id: Uuid,
    paths: &PathsConfig,
) -> Result<Account, AppError> {
    let _status = status_lock(id).await;
    let mut tx = db.begin().await?;
    let account = sqlx::query_as::<_, Account>("SELECT * FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
    if !matches!(account.status.as_str(), "active" | "suspended") {
        return Err(AppError::Conflict(format!(
            "Account cannot be unsuspended while its status is '{}'",
            account.status
        )));
    }
    let domains = sqlx::query_scalar::<_, String>(
        "SELECT domain FROM domains WHERE account_id = $1 ORDER BY domain",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;

    if let Err(error) =
        set_host_suspended(paths, account.system_username.as_deref(), &domains, false).await
    {
        if account.status == "suspended" {
            if let Err(rollback_error) =
                undo_host_change(paths, account.system_username.as_deref(), &domains, true).await
            {
                tracing::error!(error = %rollback_error, account_id = %id, "Failed to roll back account unsuspension");
            }
        }
        return Err(error);
    }

    // As in suspend_account: a database step that fails puts the host
    // back; an unacknowledged COMMIT is resolved from the stored status
    // (unknown: suspended again — never open while unsure).
    let updated = match save_status(tx, id, "active").await {
        Saved::Done(u) => u,
        Saved::Refused(e) => {
            if account.status == "suspended" {
                if let Err(rollback_error) =
                    undo_host_change(paths, account.system_username.as_deref(), &domains, true).await
                {
                    tracing::error!(error = %rollback_error, account_id = %id, "Failed to undo the host unsuspension after the database refused it");
                }
            }
            return Err(e.into());
        }
        Saved::Unknown(e) => {
            let stored = stored_status(db, id).await;
            match after_unknown("active", &account.status, stored.as_ref().map(|a| a.status.as_str())) {
                AfterUnknown::Committed => stored.ok_or_else(|| AppError::from(e))?,
                AfterUnknown::Keep => {
                    tracing::error!(account_id = %id, "account unsuspension outcome unknown: the account was active, the host is left as it is");
                    return Err(e.into());
                }
                AfterUnknown::Undo | AfterUnknown::Suspended => {
                    if let Err(rollback_error) =
                        undo_host_change(paths, account.system_username.as_deref(), &domains, true).await
                    {
                        tracing::error!(error = %rollback_error, account_id = %id, "Failed to suspend the host again (unsuspension not committed or unknown)");
                    }
                    return Err(e.into());
                }
            }
        }
    };
    let _ = apply_status_to_services(db, id, false, paths).await;
    Ok(updated)
}

/// Refuse when the account is not active now. Read right before the
/// container or stack is started, so a deploy begun before a suspension
/// does not start anything after it.
pub async fn ensure_active(db: &PgPool, account_id: Uuid) -> Result<(), AppError> {
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM accounts WHERE id = $1").bind(account_id).fetch_optional(db).await?;
    match status.as_deref() {
        Some("active") => Ok(()),
        Some(other) => Err(AppError::Conflict(format!("The account is {other}: nothing was started."))),
        None => Err(AppError::NotFound),
    }
}

/// At the panel's start (so after every upgrade): accounts whose ids share
/// their first eight characters would count each other's containers, images
/// and builds as their own. New ids never do; existing
/// ones are reported with one alert.
pub async fn check_id_prefixes(db: PgPool) {
    let clashes: Vec<String> = sqlx::query_scalar("SELECT left(id::text, 8) FROM accounts GROUP BY 1 HAVING count(*) > 1")
        .fetch_all(&db)
        .await
        .unwrap_or_default();
    if clashes.is_empty() {
        return;
    }
    tracing::error!(prefixes = ?clashes, "accounts share the first eight characters of their ids: their Docker images and containers are not told apart");
    let message = format!(
        "Accounts share the first eight characters of their ids ({}): the panel cannot tell their Docker images and containers apart. Move one account's sites to a new account and delete the old one.",
        clashes.join(", ")
    );
    let _ = sqlx::query("INSERT INTO alerts (alert_type, severity, message) SELECT 'account_id_prefix', 'critical', $1 WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE alert_type = 'account_id_prefix' AND message = $1 AND NOT COALESCE(acknowledged, FALSE))")
        .bind(&message)
        .execute(&db)
        .await;
}

/// Delete an account and all associated resources (in its own task, as
/// [`suspend_account`]).
pub async fn delete_account(
    db: &PgPool,
    id: Uuid,
    paths: &PathsConfig,
    ssl_config: Option<&SslConfig>,
    dns_config: Option<&DnsConfig>,
    http_client: Option<&reqwest::Client>,
    encryption_key: Option<&[u8; 32]>,
) -> Result<(), AppError> {
    let (db, paths) = (db.clone(), paths.clone());
    let (ssl, dns, http, key) = (ssl_config.cloned(), dns_config.cloned(), http_client.cloned(), encryption_key.copied());
    in_own_task(async move {
        delete_account_owned(&db, id, &paths, ssl.as_ref(), dns.as_ref(), http.as_ref(), key.as_ref()).await
    })
    .await
}

async fn delete_account_owned(
    db: &PgPool,
    id: Uuid,
    paths: &PathsConfig,
    ssl_config: Option<&SslConfig>,
    dns_config: Option<&DnsConfig>,
    http_client: Option<&reqwest::Client>,
    encryption_key: Option<&[u8; 32]>,
) -> Result<(), AppError> {
    let _status = status_lock(id).await;
    let mut transition = db.begin().await?;
    let account = sqlx::query_as::<_, Account>("SELECT * FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *transition)
        .await?
        .ok_or(AppError::NotFound)?;
    if account.role == "admin" {
        return Err(AppError::Forbidden);
    }
    if account_has_cleanup_blockers(&mut transition, id).await? {
        return Err(AppError::Conflict(
            "Delete the account's databases, email/FTP accounts, cron jobs, backups and schedules, directory privacy rules, active sessions, apps, containers, Docker Compose stacks and load balancers; cancel active marketing campaigns first".to_owned(),
        ));
    }
    sqlx::query("UPDATE accounts SET status = 'deleting', updated_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(&mut *transition)
        .await?;
    let committed = transition.commit().await;
    // MiraMail grants (Solo Full) of the account's mailboxes ended in that
    // commit (database trigger), or may have when the commit's outcome is
    // unknown: the grants file follows now (nothing on a server never
    // paired). No Dovecot users rebuild runs here to do it.
    crate::services::dovecot::mailbox_grants_follow(db);
    committed?;

    let mut tx = db.begin().await?;
    // NO KEY UPDATE, not UPDATE: this transaction stays open while the
    // domains are deleted on other connections; a row inserted meanwhile
    // that refers to the account (its foreign key takes KEY SHARE) must not
    // wait for it, or that insert, holding a domain row, and the domain's
    // deletion would wait for each other where PostgreSQL cannot see it.
    // What appears meanwhile is found again once the domains are gone.
    let account = sqlx::query_as::<_, Account>("SELECT * FROM accounts WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
    if account_has_cleanup_blockers(&mut tx, id).await? {
        return Err(AppError::Conflict(
            "New account resources appeared while deletion was starting; remove them and retry"
                .to_owned(),
        ));
    }
    let account_domains = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, domain FROM domains WHERE account_id = $1 ORDER BY domain",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;

    for (domain_id, _) in &account_domains {
        // Account deletion is admin-only (RequireAdmin, the admin-only AI
        // assistant): the caller acts with admin privilege.
        domains::delete_domain(
            db,
            *domain_id,
            paths,
            ssl_config,
            dns_config,
            http_client,
            encryption_key,
            true,
        )
        .await?;
    }
    // No more work on other connections: the row is taken for real now
    // (UPDATE), which waits for any insert still referring to the account
    // and keeps new ones out. What came meanwhile — a domain included —
    // refuses the deletion BEFORE anything of the host is removed.
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE").bind(id).execute(&mut *tx).await?;
    let domains_left: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM domains WHERE account_id = $1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if domains_left || account_has_cleanup_blockers(&mut tx, id).await? {
        return Err(AppError::Conflict(
            "New account resources appeared while the account was being deleted; remove them and retry".to_owned(),
        ));
    }
    if let Some(username) = account.system_username.as_deref() {
        for version in nginx::PHP_VERSIONS {
            if nginx::is_php_version_installed(version) {
                nginx::delete_php_fpm_pool(username, version).await?;
                nginx::reload_php_fpm(version).await?;
            }
        }
        // The PM2 daemon outlives the account's last app; `userdel` refuses
        // a user with processes, and the unit would stay behind.
        crate::services::pm2::remove_unit(username).await;
        system_user::delete_system_user(username).await?;
    }
    // The account's backup folder (`<BACKUP_ROOT>/<id>/`, its incremental
    // `snapshots/` included) outlived it: no backup rows may remain at this
    // point (cleanup blockers), so whatever is left is orphaned.
    crate::services::backups::remove_account_backup_dir(id).await;
    // Images the account built (docker_build_image `amira_<id8>/…`,
    // MCP deploys `amira-mcp-<id8>-…`) are removed with it. Its containers
    // are gone (cleanup blockers); an image still in use elsewhere stays.
    let id8 = &id.simple().to_string()[..8];
    match crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "rmi-account", id8])
        .output()
        .await
    {
        Ok(out) if !out.status.success() => tracing::warn!(
            account = %id,
            error = %String::from_utf8_lossy(&out.stderr).trim(),
            "could not remove the deleted account's Docker images"
        ),
        Err(e) => tracing::warn!(account = %id, error = %e, "could not remove the deleted account's Docker images"),
        Ok(_) => {}
    }

    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod status_outcome_tests {
    use super::{after_unknown, AfterUnknown};

    #[test]
    fn an_unacknowledged_commit_follows_the_stored_status() {
        // Suspending.
        assert_eq!(after_unknown("suspended", "active", Some("suspended")), AfterUnknown::Committed);
        assert_eq!(after_unknown("suspended", "active", Some("active")), AfterUnknown::Undo);
        assert_eq!(after_unknown("suspended", "active", None), AfterUnknown::Suspended);
        assert_eq!(after_unknown("suspended", "active", Some("deleting")), AfterUnknown::Suspended);
        // Unsuspending.
        assert_eq!(after_unknown("active", "suspended", Some("active")), AfterUnknown::Committed);
        assert_eq!(after_unknown("active", "suspended", Some("suspended")), AfterUnknown::Undo);
        assert_eq!(after_unknown("active", "suspended", None), AfterUnknown::Suspended);
        // Unsuspending an account already active (a retry, an undo): the
        // host was not changed; unknown leaves it as it is.
        assert_eq!(after_unknown("active", "active", None), AfterUnknown::Keep);
        assert_eq!(after_unknown("active", "active", Some("active")), AfterUnknown::Committed);
        assert_eq!(after_unknown("active", "active", Some("deleting")), AfterUnknown::Suspended);
        assert_eq!(after_unknown("suspended", "suspended", None), AfterUnknown::Suspended);
    }
}
