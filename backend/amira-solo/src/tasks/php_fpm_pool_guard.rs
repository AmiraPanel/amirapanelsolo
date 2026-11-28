//! Boot-time PHP-FPM pool self-heal.
//!
//! Every nginx vhost the panel writes hands PHP to
//! `/run/php/php{ver}-fpm-{user}.sock`, which only exists when
//! `/etc/php/{ver}/fpm/pool.d/{user}.conf` does. Pools used to be created
//! solely by `accounts::create_account`, so any account that did not go
//! through it -- the installer-seeded admin, accounts imported before per-user
//! pools existed -- served a permanent 502 on every PHP request.
//!
//! This task runs ONCE at API boot: for every active account it ensures a
//! pool for every PHP version its domains reference plus the panel default,
//! logging each pool it had to create. php-fpm is reloaded only for versions
//! whose pool set actually changed (`ensure_php_fpm_pool` reloads on write).
//!
//! Best-effort by design: every failure is logged and the sweep continues.

use sqlx::PgPool;

use crate::services::nginx;

/// Fallback when `panel_settings.default_php_version` is unset.
const FALLBACK_DEFAULT_VERSION: &str = "8.3";

/// Run the sweep at start, then keep suspended accounts without pools and
/// retry failed reloads every ten minutes. Spawned from
/// `tasks::spawn_all`.
pub async fn run(db: PgPool) {
    prune_suspended(&db).await;
    match sweep(&db).await {
        Ok(0) => tracing::info!("PHP-FPM pool self-heal: all pools present"),
        Ok(created) => tracing::info!(created, "PHP-FPM pool self-heal: created missing pools"),
        Err(e) => tracing::error!(error = %e, "PHP-FPM pool self-heal failed"),
    }
    // Existing pools follow PHP Hardening (on unless the admin opted the
    // account out) and the size this server gets (nginx::pool_limits_for:
    // plan, RAM and CPUs): how installs from before hardening become
    // hardened, and pools sized from the plan alone get a sane size.
    let rewritten = crate::services::php_hardening::sync_all(&db).await;
    if rewritten > 0 {
        tracing::info!(rewritten, "PHP-FPM pools rewritten (hardening, private temp folder or size)");
    }
    // Pools still on the plan-only default of 1.28 lowered in place to this
    // server's size (only exact old defaults, only downwards).
    let resized = crate::services::php_hardening::shrink_default_sizes(&db).await;
    if resized > 0 {
        tracing::info!(resized, "PHP-FPM pools lowered to this server's size");
    }
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        nginx::retry_pending_fpm_reloads().await;
        prune_suspended(&db).await;
        // Missing pools of active accounts made again.
        match sweep(&db).await {
            Ok(0) => {}
            Ok(created) => tracing::warn!(created, "PHP-FPM pool self-heal: made missing pools again"),
            Err(e) => tracing::warn!(error = %e, "PHP-FPM pool self-heal failed"),
        }
    }
}

/// The pools of suspended accounts removed (their sites answer 503 before
/// PHP; a pool left from before 1.29, or one a failed step left, would keep
/// its workers running).
async fn prune_suspended(db: &PgPool) {
    let users: Vec<String> = match sqlx::query_scalar(
        "SELECT system_username FROM accounts WHERE status = 'suspended' AND system_username IS NOT NULL",
    )
    .fetch_all(db)
    .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!(error = %e, "cannot list suspended accounts for their PHP-FPM pools");
            return;
        }
    };
    for user in users {
        // Under the pool lock, and only while the account IS suspended (an
        // unsuspend may have happened since the list was read).
        let _pools = crate::services::accounts::PHP_POOL_STATE_LOCK.lock().await;
        if crate::services::accounts::account_status_of(db, &user).await.as_deref() == Some("suspended") {
            crate::services::accounts::php_pools_stop(&user).await;
        }
    }
}

/// Ensure pools for every active account; returns how many were created.
async fn sweep(db: &PgPool) -> Result<usize, crate::error::AppError> {
    let default_version = default_php_version(db).await;

    let accounts: Vec<(uuid::Uuid, String)> = sqlx::query_as(
        "SELECT id, system_username FROM accounts \
         WHERE status = 'active' AND system_username IS NOT NULL ORDER BY created_at",
    )
    .fetch_all(db)
    .await?;

    let mut created = 0_usize;
    for (account_id, username) in &accounts {
        let mut versions: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT php_version FROM domains \
             WHERE account_id = $1 AND php_version IS NOT NULL",
        )
        .bind(account_id)
        .fetch_all(db)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, username, "cannot list domain PHP versions; using default only");
            Vec::new()
        });
        if !versions.iter().any(|v| v == &default_version) {
            versions.push(default_version.clone());
        }

        // Under the pool lock, only while the account still is active (a
        // suspension since the list was read keeps it without pools).
        let _pools = crate::services::accounts::PHP_POOL_STATE_LOCK.lock().await;
        if crate::services::accounts::account_status_of(db, username).await.as_deref() != Some("active") {
            continue;
        }
        for version in &versions {
            if !nginx::is_php_version_installed(version) {
                tracing::warn!(
                    username,
                    php_version = %version,
                    "domain references a PHP version that is not installed; no pool can be created"
                );
                continue;
            }
            match nginx::ensure_php_fpm_pool(db, username, version).await {
                Ok(true) => created += 1,
                Ok(false) => {}
                Err(e) => tracing::error!(
                    error = %e,
                    username,
                    php_version = %version,
                    "failed to ensure PHP-FPM pool"
                ),
            }
        }
    }
    Ok(created)
}

/// Panel-wide default PHP version (`panel_settings.default_php_version`).
async fn default_php_version(db: &PgPool) -> String {
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'default_php_version'")
            .fetch_optional(db)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "cannot read default_php_version setting");
                None
            });
    match value {
        Some(v) if nginx::PHP_VERSIONS.contains(&v.trim()) => v.trim().to_owned(),
        _ => FALLBACK_DEFAULT_VERSION.to_owned(),
    }
}
