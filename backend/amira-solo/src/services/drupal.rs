//! Drupal installation orchestration.
//!
//! Coordinates Composer, MySQL database provisioning, file system setup,
//! and Nginx server block management for one-click Drupal deployments.
//! Mirrors the pattern established in `services/laravel.rs`.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{MysqlConfig, PathsConfig};
use crate::error::AppError;
use crate::models::cron::CreateCronJobRequest;
use crate::models::drupal::DrupalInstall;
use crate::services::{composer, cron, mysql_db, nginx};

/// Maximum Drupal installations per account.
const MAX_DRUPAL_INSTALLS: i64 = 10;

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
    let db_name = format!("{prefix}_dr_{suffix}");
    let db_user = format!("{prefix}_dr_{suffix}");
    let password: String = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
        .chars()
        .take(32)
        .collect();
    (db_name, db_user, password)
}

/// Write content to a file owned by the given system user with restricted permissions (600).
///
/// The write happens AS the tenant (`sudo -u <tenant> tee`), so it has the
/// tenant's own access wherever the path leads.
async fn write_file_as_user(
    system_user: &str,
    dir: &str,
    filename: &str,
    content: &str,
) -> Result<(), AppError> {
    let dest = format!("{dir}/{filename}");
    crate::services::system_user::write_file_as_user(system_user, &dest, content.as_bytes()).await?;
    // Owner-only (contains DB credentials); chmod runs as the tenant.
    let _ =
        crate::services::system_user::run_as_user(system_user, &["chmod", "600", "--", &dest]).await;
    Ok(())
}

// ── Install Drupal ──────────────────────────────────────────────────

/// Install Drupal on a domain.
///
/// Full flow:
/// 1. Validate inputs and permissions
/// 2. Create MySQL database + user
/// 3. Run `composer create-project drupal/recommended-project`
/// 4. Write `sites/default/settings.php` with DB credentials
/// 5. Set sites/default/files permissions
/// 6. Copy default.services.yml → services.yml
/// 7. Update domain's document_root to {project}/web
/// 8. Regenerate Nginx server block + reload
/// 9. Record installation in panel DB
#[allow(clippy::too_many_arguments)]
pub async fn install_drupal(
    db: &PgPool,
    account_id: Uuid,
    domain_id: Uuid,
    mysql_config: &MysqlConfig,
    paths: &PathsConfig,
) -> Result<DrupalInstall, AppError> {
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
        "SELECT COUNT(*) FROM drupal_installs WHERE account_id = $1 AND status = 'active'",
    )
    .bind(account_id)
    .fetch_one(db)
    .await?;

    if count.0 >= MAX_DRUPAL_INSTALLS {
        return Err(AppError::Conflict(format!(
            "Drupal install limit reached ({} of {})",
            count.0, MAX_DRUPAL_INSTALLS
        )));
    }

    // Check for existing active Drupal install on same domain
    let existing: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM drupal_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
    )
    .bind(domain_id)
    .fetch_one(db)
    .await?;

    if existing.0 > 0 {
        return Err(AppError::Conflict(
            "Drupal is already installed on this domain".to_owned(),
        ));
    }
    crate::services::installer_guard::ensure_no_root_conflict(db, domain_id, "drupal").await?;

    // Check for existing active WordPress install on same domain at root
    let wp_existing: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM wordpress_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
    )
    .bind(domain_id)
    .fetch_one(db)
    .await?;

    if wp_existing.0 > 0 {
        return Err(AppError::Conflict(
            "A WordPress installation is active on this domain at '/'. Remove it before installing Drupal.".to_owned(),
        ));
    }

    // Check for existing active Laravel install on same domain at root
    let lv_existing: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM laravel_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
    )
    .bind(domain_id)
    .fetch_one(db)
    .await?;

    if lv_existing.0 > 0 {
        return Err(AppError::Conflict(
            "A Laravel installation is active on this domain at '/'. Remove it before installing Drupal.".to_owned(),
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
        "Drupal",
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
        tracing::warn!(error = %e, db_name = %db_name, "Failed to track Drupal DB in databases table");
    }

    // Step 2: Run composer create-project
    if let Err(e) = composer::create_project(
        system_username,
        &project_dir,
        "drupal/recommended-project",
        &home_dir,
    )
    .await
    {
        let _ = mysql_db::drop_database(mysql_config, &db_name, &db_user).await;
        let _ = sqlx::query("DELETE FROM databases WHERE name = $1 AND account_id = $2")
            .bind(&db_name)
            .bind(account_id)
            .execute(db)
            .await;
        return Err(e);
    }

    // Step 3: Write sites/default/settings.php with DB credentials
    let settings_dir = format!("{project_dir}/web/sites/default");

    // Ensure the settings directory exists — created AS the tenant, so the
    // mkdir stays inside what the tenant may write.
    let _ = crate::services::system_user::run_as_user(
        system_username,
        &["mkdir", "-p", "--", &settings_dir],
    )
    .await;

    // Generate a random hash_salt
    let hash_salt: String = Uuid::new_v4().simple().to_string();

    let scheme = crate::services::domains::public_scheme(db, &domain).await;
    let domain_name = &domain.domain;

    let settings_content = format!(
        r#"<?php

/**
 * Drupal settings.php — auto-generated by Amira Panel.
 */

$databases['default']['default'] = [
  'database' => '{db_name}',
  'username' => '{db_user}',
  'password' => '{db_password}',
  'prefix' => '',
  'host' => '127.0.0.1',
  'port' => '3306',
  'isolation_level' => 'READ COMMITTED',
  'driver' => 'mysql',
  'namespace' => 'Drupal\\mysql\\Driver\\Database\\mysql',
  'autoload' => 'core/modules/mysql/src/Driver/Database/mysql/',
];

$settings['hash_salt'] = '{hash_salt}';

$settings['trusted_host_patterns'] = [
  '^' . preg_quote('{domain_name}') . '$',
];

$settings['config_sync_directory'] = '../config/sync';

$settings['file_private_path'] = '../private';

// Base URL
$base_url = '{scheme}://{domain_name}';
"#,
    );

    if let Err(e) = write_file_as_user(
        system_username,
        &settings_dir,
        "settings.php",
        &settings_content,
    )
    .await
    {
        let _ = mysql_db::drop_database(mysql_config, &db_name, &db_user).await;
        let _ = sqlx::query("DELETE FROM databases WHERE name = $1 AND account_id = $2")
            .bind(&db_name)
            .bind(account_id)
            .execute(db)
            .await;
        return Err(AppError::SystemCommand(format!(
            "Failed to write Drupal settings.php: {e}"
        )));
    }

    // Step 4: Set sites/default/files permissions (writable by web server).
    // Every mkdir/chmod below runs AS the tenant: the directories live under
    // /home/<tenant>, and nothing there is created or permissioned as root.
    // Files created by the tenant are already owned by them, so no chown.
    let files_dir = format!("{settings_dir}/files");
    let _ = crate::services::system_user::run_as_user(
        system_username,
        &["mkdir", "-p", "--", &files_dir],
    )
    .await;
    let _ = crate::services::system_user::run_as_user(
        system_username,
        &["chmod", "755", "--", &files_dir],
    )
    .await;

    // Create private files directory
    let private_dir = format!("{project_dir}/private");
    let _ = crate::services::system_user::run_as_user(
        system_username,
        &["mkdir", "-p", "--", &private_dir],
    )
    .await;
    let _ = crate::services::system_user::run_as_user(
        system_username,
        &["chmod", "750", "--", &private_dir],
    )
    .await;

    // Create config/sync directory
    let config_dir = format!("{project_dir}/config/sync");
    let _ = crate::services::system_user::run_as_user(
        system_username,
        &["mkdir", "-p", "--", &config_dir],
    )
    .await;

    // Step 5: Copy default.services.yml → services.yml if it exists.
    // Both source and destination are tenant-owned, so copy as the tenant.
    let default_services = format!("{settings_dir}/default.services.yml");
    let services_dest = format!("{settings_dir}/services.yml");
    let _ = crate::services::system_user::run_as_user(
        system_username,
        &["cp", "--", &default_services, &services_dest],
    )
    .await;

    // Step 6: Update domain's document_root to {project}/web
    let web_dir = format!("{project_dir}/web");
    sqlx::query("UPDATE domains SET document_root = $1, updated_at = NOW() WHERE id = $2")
        .bind(&web_dir)
        .bind(domain_id)
        .execute(db)
        .await?;

    // Step 7: Regenerate Nginx server block with new docroot
    if let Err(e) = nginx::regenerate_server_block(
        paths,
        &domain.domain,
        system_username,
        php_version,
        Some(&web_dir),
        None,
        None,
        None,
    )
    .await
    {
        tracing::error!(error = %e, "Failed to regenerate Nginx server block for Drupal");
    }

    // Reload Nginx
    let _ = nginx::reload_nginx().await;

    // Step 8: Detect installed Drupal version from composer.json
    let version = detect_drupal_version(system_username, &project_dir).await;

    // Step 9: Record in panel DB
    let install = sqlx::query_as::<_, DrupalInstall>(
        r#"
        INSERT INTO drupal_installs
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

    // Step 10: Configure drush cron job (best-effort)
    let php_bin = format!("/usr/bin/php{php_version}");
    if let Err(e) = cron::create_cron_job(
        db,
        account_id,
        CreateCronJobRequest {
            schedule: "0 */3 * * *".to_owned(),
            command: format!(
                "cd {project_dir} && {php_bin} vendor/bin/drush cron >> /dev/null 2>&1"
            ),
            source: Some("drupal".to_owned()),
        },
    )
    .await
    {
        tracing::warn!(error = %e, "Failed to create Drupal cron job");
    }

    Ok(install)
}

/// Detect Drupal core version from composer.lock or composer.json.
async fn detect_drupal_version(system_user: &str, project_dir: &str) -> String {
    let output = crate::sudo::Sudo::new()
        .args([
            "-u",
            system_user,
            "/usr/local/bin/composer",
            "show",
            "drupal/core",
            "--format=json",
        ])
        .current_dir(project_dir)
        .env("COMPOSER_HOME", &format!("/home/{system_user}/.composer"))
        .env("HOME", &format!("/home/{system_user}"))
        .output()
        .await;

    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&stdout) {
                if let Some(ver) = parsed
                    .get("versions")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
                {
                    return ver.to_owned();
                }
            }
            "unknown".to_owned()
        }
        _ => "unknown".to_owned(),
    }
}

// ── Delete Drupal ───────────────────────────────────────────────────

/// Delete a Drupal installation.
///
/// Drops the MySQL database, reverts the domain's document_root, regenerates
/// the Nginx server block, and marks the install as deleted. Drupal files remain on disk.
pub async fn delete_drupal(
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

    // Revert domain's document_root by removing /web suffix
    let domain = crate::services::domains::get_domain(db, install.domain_id).await?;
    if let Some(ref doc_root) = domain.document_root {
        if doc_root.ends_with("/web") {
            let original = &doc_root[..doc_root.len() - "/web".len()];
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
                    tracing::error!(error = %e, "Failed to revert Nginx server block after Drupal deletion");
                }
                let _ = nginx::reload_nginx().await;
            }
        }
    }

    // Clean up auto-created Drupal cron job (best-effort)
    if let Some(ref doc_root) = domain.document_root {
        let project_dir = if doc_root.ends_with("/web") {
            &doc_root[..doc_root.len() - "/web".len()]
        } else {
            doc_root.as_str()
        };
        let _ = cron::delete_cron_jobs_by_command_pattern(
            db,
            account_id,
            &format!("cd {} && %drush cron%", project_dir),
        )
        .await;
    }

    // Mark as deleted
    sqlx::query(
        "UPDATE drupal_installs SET status = 'deleted', updated_at = NOW() WHERE id = $1 AND account_id = $2",
    )
    .bind(install_id)
    .bind(account_id)
    .execute(db)
    .await?;

    Ok(())
}

// ── CRUD operations ─────────────────────────────────────────────────

/// List active Drupal installations for a domain.
pub async fn list_installs(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<DrupalInstall>, AppError> {
    let installs = sqlx::query_as::<_, DrupalInstall>(
        "SELECT * FROM drupal_installs WHERE domain_id = $1 AND account_id = $2 AND status != 'deleted' ORDER BY installed_at DESC",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(installs)
}

/// Get a single Drupal installation by ID, scoped to account.
pub async fn get_install(
    db: &PgPool,
    install_id: Uuid,
    account_id: Uuid,
) -> Result<DrupalInstall, AppError> {
    sqlx::query_as::<_, DrupalInstall>(
        "SELECT * FROM drupal_installs WHERE id = $1 AND account_id = $2",
    )
    .bind(install_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}
