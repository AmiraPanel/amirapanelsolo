//! PHP Hardening (Security → PHP Hardening, MCP `php_hardening`), every
//! edition. A hacked site is usually a web shell: a PHP file that runs
//! system commands. With hardening on, the account's PHP-FPM pools disable
//! `exec`, `passthru`, `shell_exec`, `system`, `proc_open`, `popen` and
//! `pcntl_exec` (php_admin_value, so neither the site nor a per-domain PHP
//! setting can turn them back on); `open_basedir` (the account's home) is
//! set on every pool regardless.
//!
//! On by default for every account. Switching it off is the admin's explicit
//! choice (`accounts.php_hardening_opt_out`) and is kept; the boot sweep
//! ([`sync_all`], run by tasks::php_fpm_pool_guard) rewrites any pool whose
//! state differs from that — which is how existing installs become hardened
//! after the upgrade.
//!
//! Only the website's PHP is affected: WP-CLI, Composer, Artisan and cron
//! jobs started by the panel or the account run the PHP command line, which
//! does not read the FPM pool.
//!
//! Granularity: Solo runs one PHP-FPM pool per account and PHP version, which
//! every website of the account shares, so the switch is per account (Pro's
//! per-website switch rides on OLS's per-vhost PHP). The overview lists the
//! websites each switch covers. "Harden new accounts"
//! (`panel_settings.php_harden_new_accounts`, on by default) decides whether
//! an account created later starts hardened.

use serde::Serialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::services::{audit, nginx};

/// Whether the account owning `username` runs hardened PHP (on unless the
/// admin opted it out; on when the column is missing on a not yet migrated
/// database).
pub async fn is_hardened(db: &PgPool, username: &str) -> bool {
    let opt_out: Result<Option<bool>, sqlx::Error> =
        sqlx::query_scalar("SELECT php_hardening_opt_out FROM accounts WHERE system_username = $1")
            .bind(username)
            .fetch_optional(db)
            .await;
    !matches!(opt_out, Ok(Some(true)))
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct AccountHardening {
    pub account_id: Uuid,
    pub username: String,
    pub system_username: String,
    pub php_hardened: bool,
    /// The websites (domains) whose PHP this switch covers.
    #[sqlx(default)]
    pub sites: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Overview {
    pub disabled_functions: &'static [&'static str],
    pub accounts: Vec<AccountHardening>,
    /// Settings: an account created later starts hardened.
    pub harden_new_accounts: bool,
}

/// `panel_settings` key of "Harden new accounts".
const NEW_ACCOUNTS_KEY: &str = "php_harden_new_accounts";

/// The stored value of "Harden new accounts": on unless explicitly off.
#[must_use]
pub fn parse_new_accounts(value: Option<&str>) -> bool {
    !matches!(value.map(str::trim), Some("false" | "off" | "0"))
}

/// Whether an account created now starts hardened.
pub async fn harden_new_accounts(db: &PgPool) -> bool {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
        .bind(NEW_ACCOUNTS_KEY)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
    parse_new_accounts(value.as_deref())
}

/// Switch "Harden new accounts" (existing accounts keep their setting).
pub async fn set_harden_new_accounts(db: &PgPool, on: bool, actor: Option<Uuid>) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category) VALUES ($1, $2, 'php') \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(NEW_ACCOUNTS_KEY)
    .bind(if on { "true" } else { "false" })
    .execute(db)
    .await?;
    audit::log_action(db, actor, "php_hardening_new_accounts", Some("server"), None, Some(json!({ "on": on })), None, None)
        .await;
    Ok(())
}

pub async fn overview(db: &PgPool) -> Result<Overview, AppError> {
    let mut accounts = sqlx::query_as::<_, AccountHardening>(
        "SELECT id AS account_id, username::text AS username, system_username::text AS system_username, \
                NOT php_hardening_opt_out AS php_hardened \
         FROM accounts WHERE system_username IS NOT NULL AND status <> 'deleted' ORDER BY created_at",
    )
    .fetch_all(db)
    .await?;
    let sites: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT account_id, domain::text FROM domains ORDER BY domain")
            .fetch_all(db)
            .await
            .unwrap_or_default();
    for a in &mut accounts {
        a.sites = sites.iter().filter(|(id, _)| *id == a.account_id).map(|(_, d)| d.clone()).collect();
    }
    Ok(Overview {
        disabled_functions: nginx::PHP_HARDENED_FUNCTIONS,
        accounts,
        harden_new_accounts: harden_new_accounts(db).await,
    })
}

/// What reading a pool file as the panel's user gave.
#[derive(Debug, PartialEq, Eq)]
enum PoolRead {
    Text(String),
    /// No pool of this account for this PHP version: nothing to do — and
    /// nothing to ask root for.
    Missing,
    /// The file is there and the panel may not read it: root reads it.
    Unreadable,
}

fn read_pool(path: &str) -> PoolRead {
    match std::fs::read_to_string(path) {
        Ok(text) => PoolRead::Text(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => PoolRead::Missing,
        Err(_) => PoolRead::Unreadable,
    }
}

/// A pool file only root can read, through the root helper (`rootfs cat`,
/// which accepts exactly /etc/php/X.Y/fpm/pool.d/usr_<name>.conf).
async fn read_pool_as_root(username: &str, version: &str) -> Option<String> {
    crate::services::system_user::validate_username(username).ok()?;
    let path = nginx::php_fpm_pool_path(username, version);
    let out = crate::sudo::Sudo::new()
        .args(["cat", "--", &path])
        .output()
        .await
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned()).filter(|t| !t.trim().is_empty())
}

/// Rewrite `username`'s pools whose hardening differs from `on`; reloads
/// each PHP version whose pool changed. Returns the versions rewritten.
async fn apply(db: &PgPool, username: &str, on: bool) -> Result<Vec<String>, AppError> {
    // Read and rewritten under the pool lock, only while the account is
    // active, so a suspension between the read and the write does not get
    // its pool back. A suspended account has no pools;
    // its setting applies when they are made again at unsuspend.
    let _pools = crate::services::accounts::PHP_POOL_STATE_LOCK.lock().await;
    if crate::services::accounts::account_status_of(db, username).await.as_deref() != Some("active") {
        return Ok(Vec::new());
    }
    let (max_children, memory_limit_mb) = nginx::pool_limits_for_user(db, username).await?;
    let mut changed = Vec::new();
    for version in nginx::PHP_VERSIONS {
        if !nginx::is_php_version_installed(version) {
            continue;
        }
        let path = nginx::php_fpm_pool_path(username, version);
        let current = match read_pool(&path) {
            PoolRead::Text(c) => c,
            PoolRead::Missing => continue, // no pool for this version: created hardened-or-not when needed
            PoolRead::Unreadable => match read_pool_as_root(username, version).await {
                Some(c) => c,
                None => continue,
            },
        };
        // Only pools the panel writes (an admin's hand-written pool is left
        // alone). Rewritten when the hardening differs, or when the pool
        // does not keep PHP's temporary files in the account's own folder.
        // (The size is not a reason: see shrink_default_sizes.)
        if !current.starts_with("; Managed by Amira Solo")
            || (nginx::pool_is_hardened(&current) == on && nginx::pool_temp_is_private(&current, username))
        {
            continue;
        }
        // The pool keeps the size written in it (an admin may have set it;
        // see shrink_default_sizes); the computed one only where the
        // file names none.
        let (cur_children, cur_memory) = nginx::pool_size_of(&current);
        nginx::ensure_tenant_php_dirs(username).await?;
        nginx::create_php_fpm_pool(username, version, cur_children.unwrap_or(max_children), cur_memory.unwrap_or(memory_limit_mb), on).await?;
        nginx::reload_php_fpm(version).await?;
        changed.push((*version).to_owned());
    }
    Ok(changed)
}

/// The boot sweep's sizing (1.29): pools still on the plan-only default of
/// 1.28 are lowered IN PLACE to the size this server gets
/// (nginx::shrink_default_pool_size: only the sizing lines, only exact old
/// defaults, only downwards; every other line kept). Each PHP version whose
/// pool changed is reloaded (queued for the pool guard when that fails).
/// Returns how many pool files changed.
pub async fn shrink_default_sizes(db: &PgPool) -> usize {
    let accounts: Vec<(String, Option<i32>)> = match sqlx::query_as(
        "SELECT a.system_username::text, p.memory_limit_mb FROM accounts a LEFT JOIN plans p ON p.id = a.plan_id \
         WHERE a.status = 'active' AND a.system_username IS NOT NULL",
    )
    .fetch_all(db)
    .await
    {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(error = %e, "PHP-FPM pool sizing skipped (accounts cannot be listed)");
            return 0;
        }
    };
    let mut changed = 0;
    for (username, plan_memory) in accounts {
        let Some(plan_memory) = plan_memory else { continue };
        let (new_children, new_memory) = nginx::pool_limits_for_memory(plan_memory);
        // Read and written under the pool lock, only while the account is
        // active, so a suspension between the read and the write does not
        // get its pool back.
        let _pools = crate::services::accounts::PHP_POOL_STATE_LOCK.lock().await;
        if crate::services::accounts::account_status_of(db, &username).await.as_deref() != Some("active") {
            continue;
        }
        for version in nginx::PHP_VERSIONS {
            if !nginx::is_php_version_installed(version) {
                continue;
            }
            let path = nginx::php_fpm_pool_path(&username, version);
            let current = match read_pool(&path) {
                PoolRead::Text(c) => c,
                PoolRead::Missing => continue,
                PoolRead::Unreadable => match read_pool_as_root(&username, version).await {
                    Some(c) => c,
                    None => continue,
                },
            };
            let Some(resized) = nginx::shrink_default_pool_size(&current, plan_memory, new_children, new_memory) else { continue };
            if let Err(e) = nginx::write_pool_file(&username, version, &resized).await {
                tracing::warn!(username = %username, php_version = version, error = %e, "PHP-FPM pool not resized");
                continue;
            }
            changed += 1;
            tracing::info!(username = %username, php_version = version, max_children = new_children, memory_limit_mb = new_memory, "PHP-FPM pool lowered from the plan-only default to this server's size");
            if let Err(e) = nginx::reload_php_fpm_or_queue(version).await {
                tracing::warn!(php_version = version, error = %e, "PHP-FPM not reloaded after a resize (the pool guard retries)");
            }
        }
    }
    changed
}

/// Switch hardening for one account (admin), applied at once.
pub async fn set(db: &PgPool, account_id: Uuid, on: bool, actor: Option<Uuid>) -> Result<Value, AppError> {
    let (username, sys): (String, Option<String>) =
        sqlx::query_as("SELECT username::text, system_username::text FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;
    let sys = sys.filter(|s| !s.is_empty()).ok_or_else(|| AppError::Validation(format!("{username} has no Linux user")))?;
    sqlx::query("UPDATE accounts SET php_hardening_opt_out = $2, updated_at = NOW() WHERE id = $1")
        .bind(account_id)
        .bind(!on)
        .execute(db)
        .await?;
    let applied = apply(db, &sys, on).await;
    audit::log_action(
        db,
        actor,
        "php_hardening",
        Some("account"),
        Some(account_id),
        Some(json!({ "username": username, "on": on, "applied": applied.as_ref().ok() })),
        None,
        None,
    )
    .await;
    let versions = applied?;
    Ok(json!({
        "account_id": account_id,
        "php_hardened": on,
        "php_versions_rewritten": versions,
        "message": if on {
            format!("{username}: the websites' PHP can no longer run system commands.")
        } else {
            format!("{username}: the websites' PHP may run system commands again (exec, shell_exec, ...).")
        },
    }))
}

/// Boot sweep: every active account's pools follow its setting. Returns how
/// many pool files were rewritten. Best-effort per account.
pub async fn sync_all(db: &PgPool) -> usize {
    let accounts: Vec<(String, bool)> = match sqlx::query_as(
        "SELECT system_username::text, NOT php_hardening_opt_out FROM accounts \
         WHERE status = 'active' AND system_username IS NOT NULL",
    )
    .fetch_all(db)
    .await
    {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(error = %e, "PHP hardening sweep skipped (database not migrated yet?)");
            return 0;
        }
    };
    let mut rewritten = 0;
    for (user, on) in accounts {
        match apply(db, &user, on).await {
            Ok(v) if !v.is_empty() => {
                tracing::info!(username = %user, hardened = on, versions = ?v, "PHP-FPM pools rewritten for PHP hardening");
                rewritten += v.len();
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(username = %user, error = %e, "PHP hardening not applied"),
        }
    }
    if rewritten > 0 {
        audit::log_action(db, None, "php_hardening_sync", Some("server"), None, Some(json!({ "pools_rewritten": rewritten })), None, None).await;
    }
    rewritten
}

#[cfg(test)]
mod tests {
    use super::nginx;

    /// A pool that is not there is "nothing to do", never a question for
    /// root (that was one refused `sudo cat` per account at every start).
    #[test]
    fn a_missing_pool_file_is_not_read_through_sudo() {
        use super::PoolRead;
        let dir = std::env::temp_dir().join(format!("amira-pool-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(super::read_pool(dir.join("usr_none.conf").to_str().unwrap()), PoolRead::Missing);
        let file = dir.join("usr_a.conf");
        std::fs::write(&file, "; Managed by Amira Solo\n[usr_a]\n").unwrap();
        assert_eq!(super::read_pool(file.to_str().unwrap()), PoolRead::Text("; Managed by Amira Solo\n[usr_a]\n".to_owned()));
        // A folder in its place cannot be read as a file: "unreadable", the helper's case.
        assert_eq!(super::read_pool(dir.to_str().unwrap()), PoolRead::Unreadable);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn harden_new_accounts_is_on_unless_switched_off() {
        assert!(super::parse_new_accounts(None));
        assert!(super::parse_new_accounts(Some("true")));
        assert!(super::parse_new_accounts(Some("garbage")));
        assert!(!super::parse_new_accounts(Some("false")));
        assert!(!super::parse_new_accounts(Some(" off ")));
    }

    #[test]
    fn pools_carry_the_hardening() {
        let on = nginx::php_fpm_pool_config("usr_web", "8.3", 4, 256, true);
        let off = nginx::php_fpm_pool_config("usr_web", "8.3", 4, 256, false);
        assert!(nginx::pool_is_hardened(&on));
        assert!(!nginx::pool_is_hardened(&off));
        assert!(on.contains("php_admin_value[disable_functions] = dl,exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec\n"));
        assert!(off.contains("php_admin_value[disable_functions] = dl\n"));
        // open_basedir is there either way.
        for p in [&on, &off] {
            assert!(p.contains("php_admin_value[open_basedir] = /home/usr_web/:/usr/share/php/\n"));
            assert!(p.starts_with("; Managed by Amira Solo"));
            assert!(nginx::pool_temp_is_private(p, "usr_web"));
        }
        // The pool from before hardening existed counts as not hardened.
        assert!(!nginx::pool_is_hardened("; Managed by Amira Solo\nphp_admin_value[disable_functions] = dl\n"));
    }

    /// 1.28.4 and older: every account on a PHP version shared /tmp (open_basedir
    /// reached it, uploads and tempnam() went there). Such pools are rewritten.
    #[test]
    fn pools_keep_temporary_files_private() {
        let p = nginx::php_fpm_pool_config("usr_web", "8.3", 4, 256, true);
        for key in ["session.save_path", "upload_tmp_dir", "sys_temp_dir", "soap.wsdl_cache_dir"] {
            assert!(p.contains(&format!("php_admin_value[{key}] = /home/usr_web/tmp\n")), "{key}");
        }
        assert!(!p.contains("/tmp/:"));
        // Another account's folder is not this account's.
        assert!(!nginx::pool_temp_is_private(&p, "usr_other"));
        // The 1.28.4 pool.
        let old = p
            .replace("/home/usr_web/:/usr/share/php/", "/home/usr_web/:/tmp/:/usr/share/php/")
            .replace("php_admin_value[upload_tmp_dir] = /home/usr_web/tmp\n", "")
            .replace("php_admin_value[sys_temp_dir] = /home/usr_web/tmp\n", "")
            .replace("php_admin_value[soap.wsdl_cache_dir] = /home/usr_web/tmp\n", "");
        assert!(!nginx::pool_temp_is_private(&old, "usr_web"));
        // Only the shared /tmp left in open_basedir is enough to rewrite.
        let tmp_only = p.replace("/home/usr_web/:/usr/share/php/", "/home/usr_web/:/tmp:/usr/share/php/");
        assert!(!nginx::pool_temp_is_private(&tmp_only, "usr_web"));
        let root = p.replace("/home/usr_web/:/usr/share/php/", "/");
        assert!(!nginx::pool_temp_is_private(&root, "usr_web"));
    }
}
