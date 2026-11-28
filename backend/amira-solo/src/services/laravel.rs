//! Laravel installation orchestration.
//!
//! Coordinates Composer, Artisan, MySQL database provisioning, file system
//! setup, and Nginx server block management for one-click Laravel deployments.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{MysqlConfig, PathsConfig};
use crate::error::AppError;
use crate::models::cron::CreateCronJobRequest;
use crate::models::laravel::{ArtisanCommandResponse, LaravelInstall};
use crate::services::{composer, cron, mysql_db, nginx};

/// Maximum Laravel installations per account.
const MAX_LARAVEL_INSTALLS: i64 = 10;

/// Artisan commands that are safe to execute from the panel.
const ALLOWED_ARTISAN: &[&str] = &[
    "migrate",
    "migrate:status",
    "db:seed",
    "cache:clear",
    "config:cache",
    "config:clear",
    "route:cache",
    "route:clear",
    "route:list",
    "view:cache",
    "view:clear",
    "storage:link",
    "optimize",
    "optimize:clear",
    "key:generate",
    "queue:restart",
    "schedule:list",
];

// ── Helpers ─────────────────────────────────────────────────────────

/// Generate a unique database name and user based on account username.
fn generate_db_credentials(system_username: &str) -> (String, String, String) {
    let suffix: String = Uuid::new_v4()
        .to_string()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    let prefix = if system_username.len() > 48 {
        &system_username[..48]
    } else {
        system_username
    };
    let db_name = format!("{prefix}_lv_{suffix}");
    let db_user = format!("{prefix}_lv_{suffix}");
    let password: String = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
        .chars()
        .take(32)
        .collect();
    (db_name, db_user, password)
}

/// Write content to a file owned by the given system user with restricted permissions (600).
async fn write_file_as_user(
    system_user: &str,
    dir: &str,
    filename: &str,
    content: &str,
) -> Result<(), AppError> {
    let dest = format!("{dir}/{filename}");

    // Written AS the tenant straight from memory (sudo -u … tee), never
    // staged in a file other local users can read: it holds the .env secrets
    // (APP_KEY, DB password).
    crate::services::system_user::write_file_as_user(system_user, &dest, content.as_bytes()).await?;
    // Owner-only (files containing secrets); chmod runs as the tenant.
    let _ = crate::services::system_user::run_as_user(system_user, &["chmod", "600", "--", &dest]).await;

    Ok(())
}

// ── CRUD operations ─────────────────────────────────────────────────

/// List active Laravel installations for a domain.
pub async fn list_installs(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<LaravelInstall>, AppError> {
    let installs = sqlx::query_as::<_, LaravelInstall>(
        "SELECT * FROM laravel_installs WHERE domain_id = $1 AND account_id = $2 AND status != 'deleted' ORDER BY installed_at DESC",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(installs)
}

/// Get a single Laravel installation by ID, scoped to account.
pub async fn get_install(
    db: &PgPool,
    install_id: Uuid,
    account_id: Uuid,
) -> Result<LaravelInstall, AppError> {
    sqlx::query_as::<_, LaravelInstall>(
        "SELECT * FROM laravel_installs WHERE id = $1 AND account_id = $2",
    )
    .bind(install_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

// ── Install Laravel ─────────────────────────────────────────────────

/// Install Laravel on a domain.
///
/// Full flow:
/// 1. Validate inputs and permissions
/// 2. Create MySQL database + user
/// 3. Run `composer create-project laravel/laravel`
/// 4. Write `.env` with DB credentials
/// 5. Run `php artisan key:generate`
/// 6. Run `php artisan migrate --force`
/// 7. Run `php artisan storage:link`
/// 8. Update domain's document_root to {project}/public
/// 9. Regenerate Nginx server block + reload
/// 10. Record installation in panel DB
#[allow(clippy::too_many_arguments)]
pub async fn install_laravel(
    db: &PgPool,
    account_id: Uuid,
    domain_id: Uuid,
    mysql_config: &MysqlConfig,
    paths: &PathsConfig,
) -> Result<LaravelInstall, AppError> {
    // Validate account
    let account = crate::services::accounts::get_account(db, account_id).await?;
    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;

    // Validate domain ownership
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    if domain.account_id != account_id {
        return Err(AppError::NotFound);
    }

    // Enforce install limit
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM laravel_installs WHERE account_id = $1 AND status = 'active'",
    )
    .bind(account_id)
    .fetch_one(db)
    .await?;

    if count.0 >= MAX_LARAVEL_INSTALLS {
        return Err(AppError::Conflict(format!(
            "Laravel install limit reached ({} of {})",
            count.0, MAX_LARAVEL_INSTALLS
        )));
    }

    // Check for existing active Laravel install on same domain
    let existing: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM laravel_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
    )
    .bind(domain_id)
    .fetch_one(db)
    .await?;

    if existing.0 > 0 {
        return Err(AppError::Conflict(
            "Laravel is already installed on this domain".to_owned(),
        ));
    }
    crate::services::installer_guard::ensure_no_root_conflict(db, domain_id, "laravel").await?;

    // Check for existing active WordPress install on same domain at root
    let wp_existing: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM wordpress_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
    )
    .bind(domain_id)
    .fetch_one(db)
    .await?;

    if wp_existing.0 > 0 {
        return Err(AppError::Conflict(
            "A WordPress installation is active on this domain at '/'. Remove it before installing Laravel.".to_owned(),
        ));
    }

    // Check for existing active Drupal install on same domain at root
    let dr_existing: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM drupal_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
    )
    .bind(domain_id)
    .fetch_one(db)
    .await?;

    if dr_existing.0 > 0 {
        return Err(AppError::Conflict(
            "A Drupal installation is active on this domain at '/'. Remove it before installing Laravel.".to_owned(),
        ));
    }

    let configured_docroot = domain
        .document_root
        .as_deref()
        .ok_or_else(|| AppError::Internal("Domain has no document root".to_owned()))?;
    let project_dir = crate::services::domains::prepare_document_root(
        &paths.home_base,
        system_username,
        configured_docroot,
    )
    .await?;
    let home_dir = account
        .home_directory
        .as_deref()
        .ok_or_else(|| AppError::Internal("Account has no home directory".to_owned()))?;
    let php_version = domain.php_version.as_deref().unwrap_or("8.3");

    // composer create-project needs an empty folder: drop the placeholder
    // page every new domain gets, or say which files are in the way.
    crate::services::domains::clear_placeholder_for_install(
        system_username,
        &project_dir,
        &domain.domain,
        "Laravel",
    )
    .await?;

    // Step 1: Create MySQL database + user
    let (db_name, db_user, db_password) = generate_db_credentials(system_username);
    let max_connections = crate::services::databases::ensure_database_quota(db, account_id).await?;
    mysql_db::create_database(mysql_config, &db_name, &db_user, &db_password, max_connections).await?;

    // Track in panel databases table
    let pwd_for_hash = db_password.clone();
    let password_hash = tokio::task::spawn_blocking(move || bcrypt::hash(&pwd_for_hash, 10))
        .await
        .map_err(|e| AppError::Internal(format!("bcrypt task error: {e}")))?
        .map_err(|e| AppError::Internal(format!("bcrypt: {e}")))?;
    if let Err(e) = sqlx::query(
        "INSERT INTO databases (account_id, name, db_type, db_user, db_password_hash, remote_access) \
         VALUES ($1, $2, 'mysql', $3, $4, FALSE) ON CONFLICT (name, db_type) DO NOTHING",
    )
    .bind(account_id)
    .bind(&db_name)
    .bind(&db_user)
    .bind(&password_hash)
    .execute(db)
    .await
    {
        tracing::warn!(error = %e, db_name = %db_name, "Failed to track Laravel DB in databases table");
    }

    // Step 2: Run composer create-project
    if let Err(e) =
        composer::create_project(system_username, &project_dir, "laravel/laravel", home_dir).await
    {
        let _ = mysql_db::drop_database(mysql_config, &db_name, &db_user).await;
        let _ = sqlx::query("DELETE FROM databases WHERE name = $1 AND account_id = $2")
            .bind(&db_name)
            .bind(account_id)
            .execute(db)
            .await;
        return Err(e);
    }

    // Step 3: Write .env file with DB credentials
    let scheme = crate::services::domains::public_scheme(db, &domain).await;
    let env_content = format!(
        r#"APP_NAME=Laravel
APP_ENV=production
APP_KEY=
APP_DEBUG=false
APP_URL={scheme}://{domain_name}

LOG_CHANNEL=stack
LOG_LEVEL=error

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE={db_name}
DB_USERNAME={db_user}
DB_PASSWORD={db_password}

CACHE_STORE=file
SESSION_DRIVER=file
QUEUE_CONNECTION=sync
"#,
        domain_name = domain.domain,
    );
    if let Err(e) = write_file_as_user(system_username, &project_dir, ".env", &env_content).await {
        let _ = mysql_db::drop_database(mysql_config, &db_name, &db_user).await;
        let _ = sqlx::query("DELETE FROM databases WHERE name = $1 AND account_id = $2")
            .bind(&db_name)
            .bind(account_id)
            .execute(db)
            .await;
        return Err(AppError::SystemCommand(format!(
            "Failed to write Laravel .env file: {e}"
        )));
    }

    // Step 4: Generate APP_KEY
    if let Err(e) = composer::artisan_cmd(
        system_username,
        &project_dir,
        &["key:generate".into(), "--force".into()],
        php_version,
    )
    .await
    {
        tracing::warn!(error = %e, "Failed to generate APP_KEY, continuing");
    }

    // Step 5: Run migrations
    if let Err(e) = composer::artisan_cmd(
        system_username,
        &project_dir,
        &["migrate".into(), "--force".into()],
        php_version,
    )
    .await
    {
        tracing::warn!(error = %e, "Failed to run Laravel migrations, continuing");
    }

    // Step 6: Create storage link
    if let Err(e) = composer::artisan_cmd(
        system_username,
        &project_dir,
        &["storage:link".into()],
        php_version,
    )
    .await
    {
        tracing::warn!(error = %e, "Failed to create storage link, continuing");
    }

    // Step 7: Update domain's document_root to {project}/public
    let public_dir = format!("{project_dir}/public");
    sqlx::query("UPDATE domains SET document_root = $1, updated_at = NOW() WHERE id = $2")
        .bind(&public_dir)
        .bind(domain_id)
        .execute(db)
        .await?;

    // Step 8: Regenerate Nginx server block with new docroot
    if let Err(e) = nginx::regenerate_server_block(
        paths,
        &domain.domain,
        system_username,
        php_version,
        Some(&public_dir),
        None,
        None,
        None,
    )
    .await
    {
        tracing::error!(error = %e, "Failed to regenerate Nginx server block for Laravel");
    }

    // Reload Nginx
    let _ = nginx::reload_nginx().await;

    // Step 9: Get installed Laravel version
    let version = composer::artisan_cmd(
        system_username,
        &project_dir,
        &["--version".into()],
        php_version,
    )
    .await
    .ok()
    .and_then(|v| {
        // Output is like "Laravel Framework 11.x.x"
        v.split_whitespace().last().map(|s| s.to_owned())
    })
    .unwrap_or_else(|| "unknown".to_owned());

    // Step 10: Record in panel DB
    let install = sqlx::query_as::<_, LaravelInstall>(
        r#"
        INSERT INTO laravel_installs
            (account_id, domain_id, path, version, status, db_name, db_user)
        VALUES ($1, $2, '/', $3, 'active', $4, $5)
        RETURNING *
        "#,
    )
    .bind(account_id)
    .bind(domain_id)
    .bind(&version)
    .bind(&db_name)
    .bind(&db_user)
    .fetch_one(db)
    .await?;

    // Step 11: Configure artisan schedule:run cron job (best-effort)
    let php_bin = format!("/usr/bin/php{php_version}");
    if let Err(e) = cron::create_cron_job(
        db,
        account_id,
        CreateCronJobRequest {
            schedule: "* * * * *".to_owned(),
            command: format!(
                "cd {project_dir} && {php_bin} artisan schedule:run >> /dev/null 2>&1"
            ),
            source: Some("laravel".to_owned()),
        },
    )
    .await
    {
        tracing::warn!(error = %e, "Failed to create Laravel cron job");
    }

    Ok(install)
}

// ── Delete Laravel ──────────────────────────────────────────────────

/// Delete a Laravel installation.
///
/// Drops the MySQL database, reverts the domain's document_root, regenerates
/// the Nginx server block, and marks the install as deleted. Laravel files remain on disk.
pub async fn delete_laravel(
    db: &PgPool,
    install_id: Uuid,
    account_id: Uuid,
    mysql_config: &MysqlConfig,
    paths: &PathsConfig,
) -> Result<(), AppError> {
    let install = get_install(db, install_id, account_id).await?;

    // Drop MySQL database if we have the credentials
    if let (Some(db_name), Some(db_user)) = (&install.db_name, &install.db_user) {
        let _ = mysql_db::drop_database(mysql_config, db_name, db_user).await;
        let _ = sqlx::query("DELETE FROM databases WHERE name = $1 AND account_id = $2")
            .bind(db_name)
            .bind(account_id)
            .execute(db)
            .await;
        let _ = sqlx::query("DELETE FROM database_users WHERE username = $1 AND account_id = $2")
            .bind(db_user)
            .bind(account_id)
            .execute(db)
            .await;
    }

    // Revert domain's document_root by removing /public suffix
    let domain = crate::services::domains::get_domain(db, install.domain_id).await?;
    if let Some(ref doc_root) = domain.document_root {
        if doc_root.ends_with("/public") {
            let original = &doc_root[..doc_root.len() - "/public".len()];
            sqlx::query("UPDATE domains SET document_root = $1, updated_at = NOW() WHERE id = $2")
                .bind(original)
                .bind(install.domain_id)
                .execute(db)
                .await?;

            // Regenerate Nginx server block with reverted docroot
            let account = crate::services::accounts::get_account(db, account_id).await?;
            if let Some(ref sys_username) = account.system_username {
                let php_version = domain.php_version.as_deref().unwrap_or("8.3");
                if let Err(e) = nginx::regenerate_server_block(
                    paths,
                    &domain.domain,
                    sys_username,
                    php_version,
                    Some(original),
                    None,
                    None,
                    None,
                )
                .await
                {
                    tracing::error!(error = %e, "Failed to revert Nginx server block after Laravel deletion");
                }
                let _ = nginx::reload_nginx().await;
            }
        }
    }

    // Clean up auto-created Laravel scheduler cron job (best-effort)
    if let Some(ref doc_root) = domain.document_root {
        let project_dir = if doc_root.ends_with("/public") {
            &doc_root[..doc_root.len() - "/public".len()]
        } else {
            doc_root.as_str()
        };
        let _ = cron::delete_cron_jobs_by_command_pattern(
            db,
            account_id,
            &format!("cd {} && %artisan schedule:run%", project_dir),
        )
        .await;
    }

    // Mark as deleted
    sqlx::query(
        "UPDATE laravel_installs SET status = 'deleted', updated_at = NOW() WHERE id = $1 AND account_id = $2",
    )
    .bind(install_id)
    .bind(account_id)
    .execute(db)
    .await?;

    Ok(())
}

// ── Run Artisan ─────────────────────────────────────────────────────

/// Run an allowlisted artisan command on a Laravel installation.
///
/// Only exact command names from `ALLOWED_ARTISAN` are accepted — no additional
/// flags or arguments. This prevents users from passing dangerous flags like
/// `migrate --seed` or `key:generate --show`.
pub async fn run_artisan(
    db: &PgPool,
    install_id: Uuid,
    account_id: Uuid,
    command: &str,
) -> Result<ArtisanCommandResponse, AppError> {
    // Only accept exact allowlisted commands — no extra flags/arguments
    let trimmed = command.trim();
    if !ALLOWED_ARTISAN.contains(&trimmed) {
        return Err(AppError::Validation(format!(
            "Artisan command '{}' is not allowed. Allowed commands: {}",
            trimmed,
            ALLOWED_ARTISAN.join(", ")
        )));
    }

    let install = get_install(db, install_id, account_id).await?;
    if install.status.as_deref() != Some("active") {
        return Err(AppError::Conflict(
            "Laravel installation is not active".to_owned(),
        ));
    }

    let account = crate::services::accounts::get_account(db, account_id).await?;
    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;

    let domain = crate::services::domains::get_domain(db, install.domain_id).await?;
    let php_version = domain.php_version.as_deref().unwrap_or("8.3");

    // Resolve project directory: strip /public from document_root if present
    let doc_root = domain
        .document_root
        .as_deref()
        .ok_or_else(|| AppError::Internal("Domain has no document root".to_owned()))?;
    let project_dir = if doc_root.ends_with("/public") {
        &doc_root[..doc_root.len() - "/public".len()]
    } else {
        doc_root
    };

    let mut args: Vec<String> = vec![trimmed.to_owned()];
    // Commands that prompt for confirmation in production need --force
    if matches!(trimmed, "migrate" | "db:seed") {
        args.push("--force".to_owned());
    }
    let output = composer::artisan_cmd(system_username, project_dir, &args, php_version).await?;

    Ok(ArtisanCommandResponse { output })
}
