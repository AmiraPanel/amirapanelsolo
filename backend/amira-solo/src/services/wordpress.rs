//! WordPress installation orchestration.
//!
//! Coordinates WP-CLI, MySQL database provisioning, file system setup,
//! and security hardening for one-click WordPress deployments.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{MysqlConfig, PathsConfig};
use crate::error::AppError;
use crate::models::cron::CreateCronJobRequest;
use crate::models::wordpress::{InstallWordPressRequest, WordPressInstall};
use crate::services::{cron, mysql_db, wpcli};

/// Maximum WordPress installations per account (hard cap). Solo's owner
/// often runs many sites (Pro's per-customer cap of 10 does not fit a
/// single-owner server).
const MAX_WORDPRESS_INSTALLS: i64 = 1000;

/// Refuse a new WordPress site (install, clone/copy) once the account has
/// [`MAX_WORDPRESS_INSTALLS`] active ones.
pub(crate) async fn ensure_install_quota(db: &PgPool, account_id: Uuid) -> Result<(), AppError> {
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM wordpress_installs WHERE account_id = $1 AND status = 'active'",
    )
    .bind(account_id)
    .fetch_one(db)
    .await?;
    if count.0 >= MAX_WORDPRESS_INSTALLS {
        return Err(AppError::Conflict(format!(
            "WordPress install limit reached ({} of {})",
            count.0, MAX_WORDPRESS_INSTALLS
        )));
    }
    Ok(())
}

// ── Input validation ────────────────────────────────────────────────

/// Validate the install path — no traversal, safe characters only.
fn validate_path(path: &str) -> Result<(), AppError> {
    if path == "/" {
        return Ok(());
    }

    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(());
    }

    // Check for path traversal
    if trimmed.contains("..") {
        return Err(AppError::Validation(
            "Path must not contain '..'".to_owned(),
        ));
    }

    // Only allow safe characters
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '/')
    {
        return Err(AppError::Validation(
            "Path may only contain letters, digits, hyphens, underscores, and slashes".to_owned(),
        ));
    }

    // Validate each segment
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." {
            return Err(AppError::Validation(
                "Path contains empty or invalid segments".to_owned(),
            ));
        }
    }

    Ok(())
}

/// Validate the install request fields.
fn validate_install_request(req: &InstallWordPressRequest) -> Result<(), AppError> {
    // Path
    validate_path(&req.path)?;

    // Table prefix — alphanumeric + underscore, 1-20 chars
    if req.table_prefix.is_empty() || req.table_prefix.len() > 20 {
        return Err(AppError::Validation(
            "Table prefix must be 1-20 characters".to_owned(),
        ));
    }
    if !req
        .table_prefix
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(AppError::Validation(
            "Table prefix must contain only letters, digits, and underscores".to_owned(),
        ));
    }

    // Admin user — 1-60 chars, must not start with '-'
    let admin_user = req.admin_user.trim();
    if admin_user.is_empty() || admin_user.len() > 60 {
        return Err(AppError::Validation(
            "Admin username must be 1-60 characters".to_owned(),
        ));
    }
    if admin_user.starts_with('-') {
        return Err(AppError::Validation(
            "Admin username must not start with '-'".to_owned(),
        ));
    }

    // Admin password — min 8 chars
    if req.admin_password.len() < 8 {
        return Err(AppError::Validation(
            "Admin password must be at least 8 characters".to_owned(),
        ));
    }

    // Admin email — basic format check
    if !req.admin_email.contains('@') || req.admin_email.len() > 255 {
        return Err(AppError::Validation(
            "Invalid admin email address".to_owned(),
        ));
    }

    // Title — must not start with '-'
    if req.title.trim().is_empty() {
        return Err(AppError::Validation(
            "Site title must not be empty".to_owned(),
        ));
    }
    if req.title.starts_with('-') {
        return Err(AppError::Validation(
            "Site title must not start with '-'".to_owned(),
        ));
    }

    Ok(())
}

// ── Helpers ─────────────────────────────────────────────────────────

/// Resolve the WP root directory from domain + install path.
pub(crate) fn resolve_wp_root(domain: &crate::models::domain::Domain, path: &str) -> Result<String, AppError> {
    let base = domain
        .document_root
        .as_deref()
        .ok_or_else(|| AppError::Internal("Domain has no document root".to_owned()))?;

    Ok(if path == "/" {
        base.to_owned()
    } else {
        let sub = path.trim_matches('/');
        if sub.is_empty() {
            base.to_owned()
        } else {
            format!("{base}/{sub}")
        }
    })
}

/// Record `version` (as read from the site) on the domain's install whose
/// folder is `wp_root`, when it changed. WordPress updates itself, so the
/// version stored at install time goes stale.
pub async fn note_version(db: &PgPool, domain: &crate::models::domain::Domain, wp_root: &str, version: &str) {
    let version = version.trim();
    if version.is_empty() || version.len() >= 32 || !version.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)) {
        return; // "unknown", or wp-cli printed something else
    }
    let Ok(installs) = list_installs(db, domain.id, domain.account_id).await else { return };
    let root = wp_root.trim_end_matches('/');
    for install in installs {
        if resolve_wp_root(domain, install.path.as_deref().unwrap_or("/")).is_ok_and(|r| r.trim_end_matches('/') == root) {
            crate::services::wp_toolkit::store_version(db, install.id, version).await;
        }
    }
}

/// Generate a unique database name and user based on account username.
pub(crate) fn generate_db_credentials(system_username: &str) -> (String, String, String) {
    let suffix: String = uuid::Uuid::new_v4()
        .to_string()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    // MySQL identifiers limited to 64 chars; truncate username to fit
    let prefix = if system_username.len() > 48 {
        &system_username[..48]
    } else {
        system_username
    };
    let db_name = format!("{prefix}_wp_{suffix}");
    let db_user = format!("{prefix}_wp_{suffix}");
    // Generate a strong password from two UUIDs (alphanumeric only, 32 chars)
    let password: String = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
    .chars()
    .take(32)
    .collect();
    (db_name, db_user, password)
}

// ── CRUD operations ─────────────────────────────────────────────────

/// List active WordPress installations for a domain (excludes deleted).
pub async fn list_installs(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<WordPressInstall>, AppError> {
    let installs = sqlx::query_as::<_, WordPressInstall>(
        "SELECT * FROM wordpress_installs WHERE domain_id = $1 AND account_id = $2 AND status != 'deleted' ORDER BY installed_at DESC",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(installs)
}

/// Get a single WordPress installation by ID, scoped to account.
pub async fn get_install(
    db: &PgPool,
    install_id: Uuid,
    account_id: Uuid,
) -> Result<WordPressInstall, AppError> {
    sqlx::query_as::<_, WordPressInstall>(
        "SELECT * FROM wordpress_installs WHERE id = $1 AND account_id = $2",
    )
    .bind(install_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

// ── Install WordPress ───────────────────────────────────────────────

/// Install WordPress on a domain.
///
/// Full flow:
/// 1. Validate inputs and permissions (account active, domain owned, limits)
/// 2. Create MySQL database + user
/// 3. Download WordPress core via WP-CLI
/// 4. Create wp-config.php
/// 5. Run WP install (creates tables, admin user)
/// 6. Apply security hardening
/// 7. Install nginx-cache helper plugin (best-effort)
/// 8. Record installation in panel DB
pub async fn install_wordpress(
    db: &PgPool,
    account_id: Uuid,
    domain_id: Uuid,
    req: InstallWordPressRequest,
    mysql_config: &MysqlConfig,
    paths: &PathsConfig,
) -> Result<WordPressInstall, AppError> {
    // Validate all input fields
    validate_install_request(&req)?;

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

    // Enforce install limit per account
    ensure_install_quota(db, account_id).await?;

    // Check for existing WP install on same domain+path
    let existing: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM wordpress_installs WHERE domain_id = $1 AND path = $2 AND status = 'active'",
    )
    .bind(domain_id)
    .bind(&req.path)
    .fetch_one(db)
    .await?;

    if existing.0 > 0 {
        return Err(AppError::Conflict(
            "WordPress is already installed at this path".to_owned(),
        ));
    }
    if req.path == "/" {
        crate::services::installer_guard::ensure_no_root_conflict(db, domain_id, "wordpress")
            .await?;
    }

    let configured_docroot = domain
        .document_root
        .as_deref()
        .ok_or_else(|| AppError::Internal("Domain has no document root".to_owned()))?;
    let requested_root = std::path::Path::new(configured_docroot)
        .join(req.path.trim_matches('/'))
        .to_string_lossy()
        .into_owned();
    let wp_root = crate::services::domains::prepare_document_root(
        &paths.home_base,
        system_username,
        &requested_root,
    )
    .await?;

    // Generate MySQL credentials with strong password
    let (db_name, db_user, db_password) = generate_db_credentials(system_username);

    // Step 1: Create MySQL database
    let max_connections = crate::services::databases::ensure_database_quota(db, account_id).await?;
    mysql_db::create_database(mysql_config, &db_name, &db_user, &db_password, max_connections).await?;

    // Step 1b: Track in panel databases table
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
        tracing::warn!(error = %e, db_name = %db_name, "Failed to track WordPress DB in databases table");
    }

    // What is in the folder before the install: a failed install removes
    // only what it added (a retry then starts clean), never the owner's own
    // files.
    let before = folder_entries(system_username, &wp_root).await;

    // Step 2: Download WordPress core
    if let Err(e) = wpcli::download_core(system_username, &wp_root, None).await {
        remove_new_entries(system_username, &wp_root, before.as_ref()).await;
        let _ = mysql_db::drop_database(mysql_config, &db_name, &db_user).await;
        let _ = sqlx::query("DELETE FROM databases WHERE name = $1 AND account_id = $2")
            .bind(&db_name)
            .bind(account_id)
            .execute(db)
            .await;
        return Err(e);
    }

    // Step 3: Create wp-config.php
    if let Err(e) = wpcli::create_config(
        system_username,
        &wp_root,
        &db_name,
        &db_user,
        &db_password,
        &req.table_prefix,
    )
    .await
    {
        remove_new_entries(system_username, &wp_root, before.as_ref()).await;
        let _ = mysql_db::drop_database(mysql_config, &db_name, &db_user).await;
        let _ = sqlx::query("DELETE FROM databases WHERE name = $1 AND account_id = $2")
            .bind(&db_name)
            .bind(account_id)
            .execute(db)
            .await;
        return Err(e);
    }

    // Step 4: Install WordPress core
    let scheme = crate::services::domains::public_scheme(db, &domain).await;
    let path_suffix = if req.path == "/" {
        String::new()
    } else {
        format!("/{}", req.path.trim_matches('/'))
    };
    let site_url = format!("{scheme}://{}{path_suffix}", domain.domain);

    if let Err(e) = wpcli::install_core(
        system_username,
        &wp_root,
        &site_url,
        &req.title,
        &req.admin_user,
        &req.admin_password,
        &req.admin_email,
    )
    .await
    {
        remove_new_entries(system_username, &wp_root, before.as_ref()).await;
        let _ = mysql_db::drop_database(mysql_config, &db_name, &db_user).await;
        let _ = sqlx::query("DELETE FROM databases WHERE name = $1 AND account_id = $2")
            .bind(&db_name)
            .bind(account_id)
            .execute(db)
            .await;
        return Err(e);
    }

    // Step 5: Get installed version
    let version = wpcli::get_version(system_username, &wp_root)
        .await
        .unwrap_or_else(|_| "unknown".to_owned());

    // Step 6: Apply security hardening (best-effort, don't fail install)
    apply_security_hardening(system_username, &wp_root).await;

    // Step 7: Install nginx-cache plugin (best-effort)
    // Nginx Cache plugin helps WordPress integrate with Nginx FastCGI cache.
    let nginx_cache_ok = wpcli::install_plugin(system_username, &wp_root, "nginx-cache", true)
        .await
        .is_ok();

    // Step 8: Record in panel DB
    let install = sqlx::query_as::<_, WordPressInstall>(
        r#"
        INSERT INTO wordpress_installs
            (account_id, domain_id, path, version, admin_user, admin_email,
             table_prefix, auto_update, nginx_cache_enabled, status, db_name, db_user)
        VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, $8, 'active', $9, $10)
        RETURNING *
        "#,
    )
    .bind(account_id)
    .bind(domain_id)
    .bind(&req.path)
    .bind(&version)
    .bind(&req.admin_user)
    .bind(&req.admin_email)
    .bind(&req.table_prefix)
    .bind(nginx_cache_ok)
    .bind(&db_name)
    .bind(&db_user)
    .fetch_one(db)
    .await?;

    // MiraServe variant: pretty URLs and the front page work from this
    // request on (index.php rule, placeholder index.html out of the way).
    crate::services::front_controller::reconcile_now(db).await;

    // Step 9: Configure WP-Cron via system crontab (best-effort)
    if let Err(e) =
        wpcli::config_set(system_username, &wp_root, "DISABLE_WP_CRON", "true", true).await
    {
        tracing::warn!(error = %e, "Failed to set DISABLE_WP_CRON");
    }
    let wp_php_bin = format!(
        "/usr/bin/php{}",
        domain.php_version.as_deref().unwrap_or("8.3")
    );
    if let Err(e) = cron::create_cron_job(
        db,
        account_id,
        CreateCronJobRequest {
            schedule: "*/5 * * * *".to_owned(),
            command: format!(
                "{wp_php_bin} /usr/local/bin/wp cron event run --due-now --path={wp_root} >> /dev/null 2>&1"
            ),
            source: Some("wordpress".to_owned()),
        },
    )
    .await
    {
        tracing::warn!(error = %e, "Failed to create WP cron job");
    }

    // Step 10: safe defaults (the WordPress Security fixes that never break
    // a fresh site, like Pro): no PHP in uploads, no file editor, xmlrpc.php
    // denied by an Nginx snippet (Jetpack and the mobile app need it: the
    // site's Security tab shows the check), WP_DEBUG off, wp-config.php 640.
    // Best-effort: the site is installed either way.
    match crate::services::wp_toolkit::site_with_paths(db, paths, "", install.clone()).await {
        Ok(site) => {
            let ids = crate::services::wp_toolkit::SAFE_DEFAULTS.map(str::to_owned);
            for (id, why) in crate::services::wp_toolkit::apply_fixes(db, &site, &ids, false).await {
                tracing::warn!(install = %install.id, check = %id, error = %why, "WordPress safe default not applied");
            }
        }
        Err(e) => tracing::warn!(install = %install.id, error = %e, "WordPress safe defaults skipped"),
    }

    Ok(install)
}

// ── Detect existing installs ────────────────────────────────────────

/// Find WordPress sites under the domain's document root (the root and up to
/// two folders below it) that the panel does not know yet — imported or
/// copied by hand — and register them. Everything is read as the site's
/// user. Returns the newly registered installs.
pub async fn detect_installs(db: &PgPool, domain_id: Uuid, account_id: Uuid) -> Result<Vec<WordPressInstall>, AppError> {
    let account = crate::services::accounts::get_account(db, account_id).await?;
    let user = account
        .system_username
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;
    crate::services::system_user::validate_username(&user)?;
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    if domain.account_id != account_id {
        return Err(AppError::NotFound);
    }
    let doc_root = domain
        .document_root
        .as_deref()
        .ok_or_else(|| AppError::Internal("Domain has no document root".to_owned()))?
        .trim_end_matches('/')
        .to_owned();
    // find exits 1 when a folder is unreadable; what it printed is still right.
    let out = crate::sudo::Sudo::new()
        .args([
            "-n", "-u", &user, "--", "/usr/bin/find", &doc_root, "-maxdepth", "3", "-name", "wp-config.php", "-type", "f", "-not", "-path",
            "*/wp-content/*", "-print0",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("find failed: {e}")))?;
    let mut registered = Vec::new();
    for config_path in out.stdout.split(|b| *b == 0).filter_map(|p| std::str::from_utf8(p).ok()).filter(|p| !p.is_empty()) {
        let Some(wp_root) = config_path.strip_suffix("/wp-config.php") else { continue };
        let Some(relative) = detected_path(&doc_root, wp_root) else { continue };
        let config = crate::services::wp_toolkit::run_as(&user, "/usr/bin/head", &["-c", "65536", "--", config_path]).await.unwrap_or_default();
        let (db_name, db_user, prefix) = (define_value(&config, "DB_NAME"), define_value(&config, "DB_USER"), table_prefix(&config));
        // wp-config.php is the customer's file: keep its database only when
        // the panel records it as this account's (see delete_wordpress).
        let (db_name, db_user) = match (db_name, db_user) {
            (Some(n), Some(u)) if account_owns_mysql_db(db, account_id, &n, &u).await? => (Some(n), Some(u)),
            _ => (None, None),
        };
        let version = crate::services::wp_toolkit::file_version_at(&user, wp_root).await;
        let admin = wpcli::run(&user, wp_root, &["user", "list", "--role=administrator", "--fields=user_login,user_email", "--format=csv"]).await.ok();
        let (admin_user, admin_email) = admin
            .as_deref()
            .and_then(|csv| csv.lines().nth(1))
            .and_then(|l| l.split_once(','))
            .map_or((None, None), |(u, e)| (Some(u.trim().to_owned()), Some(e.trim().to_owned())));
        let row = sqlx::query_as::<_, WordPressInstall>(
            "INSERT INTO wordpress_installs \
                (account_id, domain_id, path, version, admin_user, admin_email, table_prefix, auto_update, nginx_cache_enabled, status, db_name, db_user) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, FALSE, 'active', $8, $9) \
             ON CONFLICT (domain_id, path) WHERE status = 'active' DO NOTHING RETURNING *",
        )
        .bind(account_id)
        .bind(domain_id)
        .bind(&relative)
        .bind(version)
        .bind(admin_user)
        .bind(admin_email)
        .bind(prefix.unwrap_or_else(|| "wp_".to_owned()))
        .bind(db_name)
        .bind(db_user)
        .fetch_optional(db)
        .await?;
        registered.extend(row);
    }
    Ok(registered)
}

/// The install path ("/" or "/blog") of a WordPress folder below the
/// document root; `None` for folder names the panel does not handle.
fn detected_path(doc_root: &str, wp_root: &str) -> Option<String> {
    let rest = wp_root.strip_prefix(doc_root)?;
    if !rest.is_empty() && !rest.starts_with('/') {
        return None; // a sibling folder that only shares the prefix
    }
    let rest = rest.trim_matches('/');
    if rest.is_empty() {
        return Some("/".to_owned());
    }
    let ok = rest.len() <= 100
        && rest.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
        && rest.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'));
    ok.then(|| format!("/{rest}"))
}

/// `define( 'KEY', 'value' );` from wp-config.php (comments skipped).
fn define_value(content: &str, key: &str) -> Option<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//") && !l.starts_with('#') && !l.starts_with('*'))
        .find_map(|line| {
            let rest = line.strip_prefix("define")?.trim_start().strip_prefix('(')?.trim_start();
            let quote = rest.chars().next().filter(|c| *c == '\'' || *c == '"')?;
            let rest = rest[1..].strip_prefix(key)?.strip_prefix(quote)?.trim_start().strip_prefix(',')?.trim_start();
            let q = rest.chars().next().filter(|c| *c == '\'' || *c == '"')?;
            let value: String = rest[1..].chars().take_while(|c| *c != q).collect();
            (!value.is_empty()).then_some(value)
        })
}

/// `$table_prefix = 'wp_';` from wp-config.php.
fn table_prefix(content: &str) -> Option<String> {
    content.lines().map(str::trim).find_map(|line| {
        let rest = line.strip_prefix("$table_prefix")?.trim_start().strip_prefix('=')?.trim_start();
        let q = rest.chars().next().filter(|c| *c == '\'' || *c == '"')?;
        let value: String = rest[1..].chars().take_while(|c| *c != q).collect();
        (!value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then_some(value)
    })
}

/// Every domain (of `account_id`, or all): [`detect_installs`] on each.
pub async fn detect_all(db: &PgPool, account_id: Option<Uuid>) -> Result<Vec<WordPressInstall>, AppError> {
    let domains: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT id, account_id FROM domains WHERE document_root IS NOT NULL AND ($1::uuid IS NULL OR account_id = $1) ORDER BY domain",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    let mut found = Vec::new();
    for (domain_id, owner) in domains {
        match detect_installs(db, domain_id, owner).await {
            Ok(list) => found.extend(list),
            Err(e) => tracing::warn!(domain = %domain_id, error = %e, "WordPress detection skipped a domain"),
        }
    }
    Ok(found)
}

#[cfg(test)]
mod detect_tests {
    use super::*;

    #[test]
    fn wp_config_values_are_read() {
        let cfg = "<?php\n// define( 'DB_NAME', 'old' );\ndefine( 'DB_NAME', 'usr_x_wp_ab12' );\ndefine('DB_USER',\"usr_x_wp_ab12\");\n$table_prefix = 'wp7_';\n";
        assert_eq!(define_value(cfg, "DB_NAME").as_deref(), Some("usr_x_wp_ab12"));
        assert_eq!(define_value(cfg, "DB_USER").as_deref(), Some("usr_x_wp_ab12"));
        assert_eq!(define_value(cfg, "DB_PASSWORD"), None);
        assert_eq!(table_prefix(cfg).as_deref(), Some("wp7_"));
        assert_eq!(table_prefix("$table_prefix = 'x; DROP';"), None);
    }

    #[test]
    fn detected_paths_stay_below_the_document_root() {
        let root = "/home/usr_x/public_html/a.com";
        assert_eq!(detected_path(root, root).as_deref(), Some("/"));
        assert_eq!(detected_path(root, "/home/usr_x/public_html/a.com/blog").as_deref(), Some("/blog"));
        assert_eq!(detected_path(root, "/home/usr_x/public_html/a.com.old"), None);
        assert_eq!(detected_path(root, "/home/usr_x/public_html/a.com/my blog"), None);
        assert_eq!(detected_path(root, "/home/usr_x/other"), None);
    }
}


// ── Security hardening ──────────────────────────────────────────────

/// Apply WordPress security hardening.
async fn apply_security_hardening(system_user: &str, wp_root: &str) {
    // Disable file editor in WP admin
    let _ = wpcli::config_set(system_user, wp_root, "DISALLOW_FILE_EDIT", "true", true).await;

    // Force SSL admin (panel is HTTPS)
    let _ = wpcli::config_set(system_user, wp_root, "FORCE_SSL_ADMIN", "true", true).await;

    // Limit post revisions
    let _ = wpcli::config_set(system_user, wp_root, "WP_POST_REVISIONS", "5", true).await;

    // Set autosave interval to 5 minutes
    let _ = wpcli::config_set(system_user, wp_root, "AUTOSAVE_INTERVAL", "300", true).await;

    // Block external HTTP requests to internal IPs (SSRF mitigation)
    let _ = wpcli::config_set(system_user, wp_root, "WP_HTTP_BLOCK_EXTERNAL", "true", true).await;

    // Set pretty permalinks (/%postname%/) — must happen before rewrite rules are generated
    let _ = wpcli::update_option(system_user, wp_root, "permalink_structure", "/%postname%/").await;

    // Regenerate salts for unique installation keys
    let _ = wpcli::shuffle_salts(system_user, wp_root).await;

    // Delete default plugins
    let _ = wpcli::delete_plugin(system_user, wp_root, "hello").await;
    let _ = wpcli::delete_plugin(system_user, wp_root, "akismet").await;

    // Write Nginx-compatible try_files config to wp-config.php constant
    // (Nginx handles rewrite rules natively; no .htaccess needed)
    // Block xmlrpc.php access via WP config
    let _ = wpcli::config_set(system_user, wp_root, "XMLRPC_ENABLED", "false", true).await;

    // Ensure uploads directory exists with proper ownership
    let uploads_dir = format!("{wp_root}/wp-content/uploads");
    // Create as the tenant: the path is in the tenant's tree, where root
    // does not mkdir or chown.
    let _ = crate::services::system_user::run_as_user(system_user, &["mkdir", "-p", "--", &uploads_dir]).await;
}


/// Whether the panel records MySQL database `db_name` with user `db_user` as
/// belonging to `account_id`.
async fn account_owns_mysql_db(db: &PgPool, account_id: Uuid, db_name: &str, db_user: &str) -> Result<bool, AppError> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM databases WHERE account_id = $1 AND name = $2 AND db_user = $3 AND db_type = 'mysql')",
    )
    .bind(account_id)
    .bind(db_name)
    .bind(db_user)
    .fetch_one(db)
    .await?)
}

// ── Delete WordPress ────────────────────────────────────────────────

/// Delete a WordPress installation.
///
/// Removes the MySQL database and marks the install as deleted in the panel DB.
/// WordPress files remain on disk (preserving user data).
pub async fn delete_wordpress(
    db: &PgPool,
    install_id: Uuid,
    account_id: Uuid,
    mysql_config: &MysqlConfig,
) -> Result<(), AppError> {
    let install = get_install(db, install_id, account_id).await?;

    // Drop the MySQL database: only one the panel records as THIS account's,
    // with that user. db_name/db_user of a detected install come from the
    // site's own wp-config.php: the site's data, not proof of ownership.
    let owned = match (&install.db_name, &install.db_user) {
        (Some(n), Some(u)) => account_owns_mysql_db(db, account_id, n, u).await?,
        _ => false,
    };
    if !owned && install.db_name.is_some() {
        tracing::warn!(%install_id, db_name = ?install.db_name, db_user = ?install.db_user, "WordPress delete: database not owned by the account; left in place");
    }
    if let (true, Some(db_name), Some(db_user)) = (owned, &install.db_name, &install.db_user) {
        let _ = mysql_db::drop_database(mysql_config, db_name, db_user).await;
        // Also remove from panel databases tracking table
        let _ = sqlx::query("DELETE FROM databases WHERE name = $1 AND account_id = $2")
            .bind(db_name)
            .bind(account_id)
            .execute(db)
            .await;
        // Clean up database_users tracking table (grants cascade automatically)
        let _ = sqlx::query("DELETE FROM database_users WHERE username = $1 AND account_id = $2")
            .bind(db_user)
            .bind(account_id)
            .execute(db)
            .await;
    }

    // Clean up auto-created WP cron job (best-effort)
    if let Ok(domain) = crate::services::domains::get_domain(db, install.domain_id).await {
        if let Ok(wp_root) = resolve_wp_root(&domain, install.path.as_deref().unwrap_or("/")) {
            let _ = cron::delete_cron_jobs_by_command_pattern(
                db,
                account_id,
                &format!("%--path={} %", wp_root),
            )
            .await;
        }
    }

    // Mark as deleted in panel DB
    sqlx::query(
        "UPDATE wordpress_installs SET status = 'deleted', updated_at = NOW() WHERE id = $1 AND account_id = $2",
    )
    .bind(install_id)
    .bind(account_id)
    .execute(db)
    .await?;

    Ok(())
}

// ── Update WordPress ────────────────────────────────────────────────

/// Update WordPress core via WP-CLI.
pub async fn update_wordpress_core(
    db: &PgPool,
    install_id: Uuid,
    account_id: Uuid,
) -> Result<WordPressInstall, AppError> {
    let install = get_install(db, install_id, account_id).await?;

    // Check install status
    if install.status.as_deref() != Some("active") {
        return Err(AppError::Conflict(
            "WordPress installation is not active".to_owned(),
        ));
    }

    // Check account status
    let account = crate::services::accounts::get_account(db, account_id).await?;
    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;

    let domain = crate::services::domains::get_domain(db, install.domain_id).await?;
    let wp_root = resolve_wp_root(&domain, install.path.as_deref().unwrap_or("/"))?;

    // Update core
    wpcli::update_core(system_username, &wp_root).await?;
    wpcli::update_db(system_username, &wp_root).await?;

    // Get new version
    let version = wpcli::get_version(system_username, &wp_root)
        .await
        .unwrap_or_else(|_| "unknown".to_owned());

    // Update DB record
    let updated = sqlx::query_as::<_, WordPressInstall>(
        "UPDATE wordpress_installs SET version = $2, updated_at = NOW() WHERE id = $1 RETURNING *",
    )
    .bind(install_id)
    .bind(&version)
    .fetch_one(db)
    .await?;

    Ok(updated)
}

// ── Plugins ─────────────────────────────────────────────────────────

/// List plugins for a WordPress installation (returns JSON string from WP-CLI).
pub async fn list_plugins(
    db: &PgPool,
    install_id: Uuid,
    account_id: Uuid,
) -> Result<String, AppError> {
    let install = get_install(db, install_id, account_id).await?;
    let account = crate::services::accounts::get_account(db, account_id).await?;

    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;

    let domain = crate::services::domains::get_domain(db, install.domain_id).await?;
    let wp_root = resolve_wp_root(&domain, install.path.as_deref().unwrap_or("/"))?;

    wpcli::list_plugins(system_username, &wp_root).await
}

/// Names of the entries directly inside `dir`, listed as the site's user;
/// `None` when the folder cannot be listed (then nothing is removed later).
async fn folder_entries(system_user: &str, dir: &str) -> Option<std::collections::HashSet<String>> {
    let out = crate::sudo::Sudo::new()
        .args(["-n", "-u", system_user, "--", "find", dir, "-mindepth", "1", "-maxdepth", "1", "-printf", "%f\n"])
        .output()
        .await
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).lines().map(str::to_owned).collect())
}

/// Remove, as the site's user, every entry of `dir` that was not there
/// before the install (`before`). Without a "before" list nothing goes.
async fn remove_new_entries(system_user: &str, dir: &str, before: Option<&std::collections::HashSet<String>>) {
    let Some(before) = before else { return };
    let Some(now) = folder_entries(system_user, dir).await else { return };
    for name in now.difference(before) {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            continue;
        }
        let path = format!("{}/{name}", dir.trim_end_matches('/'));
        let _ = crate::sudo::Sudo::new()
            .args(["-n", "-u", system_user, "--", "rm", "-rf", "--", &path])
            .output()
            .await;
    }
}
