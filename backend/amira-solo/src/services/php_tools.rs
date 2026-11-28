//! PHP tools service — domain-scoped Composer, Artisan & document root management.
//!
//! Provides check/run capabilities for any PHP framework (Laravel, Drupal,
//! Symfony, etc.) that users deploy via file upload.

use std::sync::LazyLock;

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::php::{PhpToolCommandResponse, PhpToolsCheckResponse};
use crate::services::{composer, nginx};

/// Composer subcommands allowed from the panel.
const ALLOWED_COMPOSER: &[&str] = &["install", "update", "dump-autoload", "require", "remove"];

/// Artisan commands that are safe to execute from the panel (matches laravel.rs).
const ALLOWED_ARTISAN: &[&str] = &[
    "migrate",
    "migrate:status",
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

/// Common framework subdirectories that serve as web roots.
const COMMON_DOCROOTS: &[&str] = &["public", "web", "html"];

/// Compiled regex for validating Composer package names (vendor/package).
static PACKAGE_RE: LazyLock<regex_lite::Regex> =
    LazyLock::new(|| regex_lite::Regex::new(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$").unwrap());

fn is_valid_package_name(name: &str) -> bool {
    PACKAGE_RE.is_match(name)
}

/// Check whether a file or directory exists as the given system user.
async fn path_exists_as_user(system_user: &str, path: &str) -> bool {
    crate::sudo::Sudo::new()
        .args(["-u", system_user, "test", "-e", path])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// A document root must resolve to itself below the (resolved) home: every
/// component under the home a real directory, and inside `public_html`.
async fn ensure_canonical_docroot(home: &str, docroot: &str) -> Result<(), AppError> {
    let rel = docroot
        .strip_prefix(home)
        .and_then(|r| r.strip_prefix('/'))
        .ok_or_else(|| AppError::Validation("The document root must be inside the account's home".to_owned()))?;
    let home_real = crate::services::domains::sudo_realpath(std::path::Path::new(home), false).await?;
    let real = crate::services::domains::sudo_realpath(std::path::Path::new(docroot), false).await?;
    if !docroot_is_canonical(&home_real, rel, &real) {
        return Err(AppError::Validation(
            "The document root must be a real folder inside public_html, not a symbolic link or a folder reached through one".to_owned(),
        ));
    }
    Ok(())
}

/// Pure half of [`ensure_canonical_docroot`].
fn docroot_is_canonical(home_real: &std::path::Path, rel: &str, real: &std::path::Path) -> bool {
    let expected = home_real.join(rel.trim_end_matches('/'));
    real == expected && real.starts_with(home_real.join("public_html"))
}

/// Check whether a directory exists as the given system user.
async fn dir_exists_as_user(system_user: &str, path: &str) -> bool {
    crate::sudo::Sudo::new()
        .args(["-u", system_user, "test", "-d", path])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// The folder a new document root is relative to: the site folder when the
/// current root is inside it, else the current root's project folder.
fn docroot_base<'a>(doc_root: &'a str, site_folder: &'a str) -> &'a str {
    let root = doc_root.trim_end_matches('/');
    if root == site_folder || root.starts_with(&format!("{site_folder}/")) {
        site_folder
    } else {
        resolve_project_dir(doc_root)
    }
}

/// Resolve the project directory for a domain.
///
/// The project dir is the domain's base directory (document_root with any
/// framework subdir like `/public` or `/web` stripped off). For example
/// `/home/user/public_html/example.com/public` → `/home/user/public_html/example.com`.
///
/// Returns the original document_root if stripping would leave an empty string.
fn resolve_project_dir(document_root: &str) -> &str {
    for subdir in COMMON_DOCROOTS {
        let suffix = format!("/{subdir}");
        if document_root.ends_with(&suffix) {
            let stripped = &document_root[..document_root.len() - suffix.len()];
            if stripped.is_empty() {
                return document_root;
            }
            return stripped;
        }
    }
    document_root
}

// ── Check tools ─────────────────────────────────────────────────────

/// Detect available PHP tools (composer.json, artisan, vendor/) and suggest
/// document root subdirectories for the given domain.
pub async fn check_tools(db: &PgPool, domain_id: Uuid) -> Result<PhpToolsCheckResponse, AppError> {
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    let account = crate::services::accounts::get_account(db, domain.account_id).await?;
    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;

    let doc_root = domain
        .document_root
        .as_deref()
        .ok_or_else(|| AppError::Internal("Domain has no document root".to_owned()))?;

    let project_dir = resolve_project_dir(doc_root);

    // Pre-compute paths so tokio::join! borrows owned strings.
    let p_composer_json = format!("{project_dir}/composer.json");
    let p_composer_lock = format!("{project_dir}/composer.lock");
    let p_artisan = format!("{project_dir}/artisan");
    let p_vendor = format!("{project_dir}/vendor");
    let p_public = format!("{project_dir}/public");
    let p_web = format!("{project_dir}/web");
    let p_html = format!("{project_dir}/html");

    // Run all file-existence checks concurrently.
    let (
        has_composer_json,
        has_composer_lock,
        has_artisan,
        has_vendor,
        has_public,
        has_web,
        has_html,
    ) = tokio::join!(
        path_exists_as_user(system_username, &p_composer_json),
        path_exists_as_user(system_username, &p_composer_lock),
        path_exists_as_user(system_username, &p_artisan),
        path_exists_as_user(system_username, &p_vendor),
        path_exists_as_user(system_username, &p_public),
        path_exists_as_user(system_username, &p_web),
        path_exists_as_user(system_username, &p_html),
    );

    let mut suggested_docroots = Vec::new();
    if has_public {
        suggested_docroots.push("public/".to_owned());
    }
    if has_web {
        suggested_docroots.push("web/".to_owned());
    }
    if has_html {
        suggested_docroots.push("html/".to_owned());
    }

    Ok(PhpToolsCheckResponse {
        has_composer_json,
        has_composer_lock,
        has_artisan,
        has_vendor,
        document_root: domain.document_root.clone(),
        suggested_docroots,
    })
}

// ── Run Composer ────────────────────────────────────────────────────

/// Run an allowlisted Composer command in the domain's project directory.
pub async fn run_composer(
    db: &PgPool,
    domain_id: Uuid,
    command: &str,
) -> Result<PhpToolCommandResponse, AppError> {
    let trimmed = command.trim();

    // Parse the command into subcommand + optional package argument.
    let parts: Vec<&str> = trimmed.splitn(2, ' ').collect();
    let subcommand = parts[0];
    let package_arg = parts.get(1).map(|s| s.trim());

    if !ALLOWED_COMPOSER.contains(&subcommand) {
        return Err(AppError::Validation(format!(
            "Composer subcommand '{}' is not allowed. Allowed: {}",
            subcommand,
            ALLOWED_COMPOSER.join(", ")
        )));
    }

    // For require/remove, validate the package name.
    if subcommand == "require" || subcommand == "remove" {
        let pkg = package_arg.ok_or_else(|| {
            AppError::Validation(format!(
                "Composer '{subcommand}' requires a package name (vendor/package)"
            ))
        })?;
        if !is_valid_package_name(pkg) {
            return Err(AppError::Validation(format!(
                "Invalid package name '{}'. Expected format: vendor/package",
                pkg
            )));
        }
    }

    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    let account = crate::services::accounts::get_account(db, domain.account_id).await?;
    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;

    let doc_root = domain
        .document_root
        .as_deref()
        .ok_or_else(|| AppError::Internal("Domain has no document root".to_owned()))?;
    let project_dir = resolve_project_dir(doc_root);
    let home_dir = format!("/home/{system_username}");

    // Build args based on subcommand.
    let args: Vec<String> = match subcommand {
        "install" => vec![
            "install".into(),
            "--no-interaction".into(),
            "--optimize-autoloader".into(),
            "--no-dev".into(),
        ],
        "update" => vec![
            "update".into(),
            "--no-interaction".into(),
            "--no-dev".into(),
        ],
        "dump-autoload" => vec!["dump-autoload".into(), "--optimize".into()],
        "require" => vec![
            "require".into(),
            package_arg.unwrap().into(),
            "--no-interaction".into(),
        ],
        "remove" => vec![
            "remove".into(),
            package_arg.unwrap().into(),
            "--no-interaction".into(),
        ],
        _ => unreachable!(),
    };

    let output = match composer::composer_cmd(system_username, project_dir, &args, &home_dir).await
    {
        Ok(stdout) => stdout,
        Err(AppError::SystemCommand(msg)) => {
            // Return the command's stderr to the user so they can debug failures.
            return Ok(PhpToolCommandResponse {
                output: format!("Error: {msg}"),
            });
        }
        Err(e) => return Err(e),
    };
    Ok(PhpToolCommandResponse { output })
}

// ── Run Artisan ─────────────────────────────────────────────────────

/// Run an allowlisted Artisan command in the domain's project directory.
///
/// Only works when an `artisan` file exists in the project root.
pub async fn run_artisan(
    db: &PgPool,
    domain_id: Uuid,
    command: &str,
) -> Result<PhpToolCommandResponse, AppError> {
    let trimmed = command.trim();

    if !ALLOWED_ARTISAN.contains(&trimmed) {
        return Err(AppError::Validation(format!(
            "Artisan command '{}' is not allowed. Allowed commands: {}",
            trimmed,
            ALLOWED_ARTISAN.join(", ")
        )));
    }

    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    let account = crate::services::accounts::get_account(db, domain.account_id).await?;
    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;

    let doc_root = domain
        .document_root
        .as_deref()
        .ok_or_else(|| AppError::Internal("Domain has no document root".to_owned()))?;
    let project_dir = resolve_project_dir(doc_root);
    let php_version = domain.php_version.as_deref().unwrap_or("8.3");

    // Verify artisan file exists.
    if !path_exists_as_user(system_username, &format!("{project_dir}/artisan")).await {
        return Err(AppError::Validation(
            "No artisan file found in the project directory".to_owned(),
        ));
    }

    let args: Vec<String> = vec![trimmed.to_owned()];
    let output = match composer::artisan_cmd(system_username, project_dir, &args, php_version).await
    {
        Ok(stdout) => stdout,
        Err(AppError::SystemCommand(msg)) => {
            // Return the command's stderr to the user so they can debug failures.
            return Ok(PhpToolCommandResponse {
                output: format!("Error: {msg}"),
            });
        }
        Err(e) => return Err(e),
    };
    Ok(PhpToolCommandResponse { output })
}

// ── Update document root ────────────────────────────────────────────

/// Update the domain's document root to a subdirectory of the project base.
///
/// Validates the subdirectory exists, updates the DB, regenerates the Nginx
/// server block, and reloads Nginx.
pub async fn update_docroot(
    db: &PgPool,
    domain_id: Uuid,
    subdirectory: &str,
    paths: &PathsConfig,
) -> Result<PhpToolCommandResponse, AppError> {
    // Sanitize: strip leading/trailing slashes, reject path traversal.
    let subdir = subdirectory.trim().trim_matches('/');
    if subdir.contains('\0') || subdir.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(AppError::Validation(
            "Invalid subdirectory — path traversal not allowed".to_owned(),
        ));
    }

    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    let account = crate::services::accounts::get_account(db, domain.account_id).await?;
    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;

    let doc_root = domain
        .document_root
        .as_deref()
        .ok_or_else(|| AppError::Internal("Domain has no document root".to_owned()))?;
    // The subfolder is relative to the SITE folder, not to whatever root is
    // set now: switching to "public" twice used to give .../public/public.
    let site_folder = format!(
        "{}/{system_username}/public_html/{}",
        paths.home_base.trim_end_matches('/'),
        domain.domain
    );
    let base_dir = docroot_base(doc_root, &site_folder);

    // Compute the new document root.
    let new_docroot = if subdir.is_empty() {
        base_dir.to_owned()
    } else {
        format!("{base_dir}/{subdir}")
    };

    // The new root goes into the Nginx server block: same character rule as
    // every other document root, checked before anything is stored.
    nginx::validate_docroot_safe(&new_docroot)?;

    // Verify the target is a directory (as the site user, so a symlink the
    // tenant cannot follow is not followed for them either).
    if !dir_exists_as_user(system_username, &new_docroot).await {
        return Err(AppError::Validation(format!(
            "Directory '{}' does not exist",
            new_docroot
        )));
    }
    // ...and is a real folder of the site: no symbolic link anywhere below
    // the home (a `public -> /var/log` link would otherwise become the
    // Nginx root), inside the account's public_html.
    let home = format!("{}/{system_username}", paths.home_base.trim_end_matches('/'));
    ensure_canonical_docroot(&home, &new_docroot).await?;

    // Update DB.
    sqlx::query("UPDATE domains SET document_root = $1, updated_at = NOW() WHERE id = $2")
        .bind(&new_docroot)
        .bind(domain_id)
        .execute(db)
        .await?;

    // Regenerate Nginx server block with updated docroot.
    let php_version = domain.php_version.as_deref().unwrap_or("8.3");

    if let Err(e) = nginx::regenerate_server_block(
        paths,
        &domain.domain,
        system_username,
        php_version,
        Some(&new_docroot),
        None,
        None,
        None,
    )
    .await
    {
        tracing::error!(error = %e, "Failed to regenerate server block on docroot change");
        return Err(AppError::Internal(
            "Failed to update web server configuration".to_owned(),
        ));
    }

    let _ = nginx::reload_nginx().await;

    Ok(PhpToolCommandResponse {
        output: format!("Document root updated to {new_docroot}"),
    })
}

#[cfg(test)]
mod docroot_base_tests {
    use super::docroot_base;

    #[test]
    fn new_roots_are_relative_to_the_site_folder() {
        let site = "/home/usr_a/public_html/example.com";
        assert_eq!(docroot_base("/home/usr_a/public_html/example.com/public", site), site);
        assert_eq!(docroot_base("/home/usr_a/public_html/example.com/app/dist", site), site);
        assert_eq!(docroot_base("/home/usr_a/public_html/example.com", site), site);
        // A root elsewhere (custom or imported): its project folder.
        assert_eq!(docroot_base("/home/usr_a/apps/shop/public", site), "/home/usr_a/apps/shop");
    }
}

#[cfg(test)]
mod canonical_docroot_tests {
    use super::docroot_is_canonical;
    use std::path::Path;

    #[test]
    fn a_docroot_reached_through_a_link_is_refused() {
        let home = Path::new("/home/usr_a");
        assert!(docroot_is_canonical(home, "public_html/a.com/public", Path::new("/home/usr_a/public_html/a.com/public")));
        // public -> /var/log
        assert!(!docroot_is_canonical(home, "public_html/a.com/public", Path::new("/var/log")));
        // a link to another folder of the same home is still a link
        assert!(!docroot_is_canonical(home, "public_html/a.com/public", Path::new("/home/usr_a/public_html/b.com")));
        // outside public_html
        assert!(!docroot_is_canonical(home, ".ssh", Path::new("/home/usr_a/.ssh")));
        // /home itself a link (storage volume): the resolved home is the base
        assert!(docroot_is_canonical(Path::new("/data/home/usr_a"), "public_html/a.com", Path::new("/data/home/usr_a/public_html/a.com")));
    }
}
