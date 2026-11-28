//! WP Toolkit (ported from Amira Pro `services::wp_toolkit`): what owners of
//! many WordPress sites expect for each one — one-click admin login, plugin
//! and theme management, hide from search engines, and a security check with
//! fixes. Clone, copy data and per-site backups are Solo Full
//! (services::wp_toolkit_copy); the daily scan of every site, the
//! vulnerability feed and the break-in checks too (services::wp_fleet,
//! wp_vulns, wp_compromise).
//!
//! Everything touching the site runs as the account's system user (wp-cli,
//! cat, head, chmod, ... through the `(%amira-hosting)` sudo grant), so files
//! stay owned by the site's user. Long operations are background jobs
//! recorded on the install (`job_*` columns, polled by the page); one job per
//! install at a time.
//!
//! Differences from Pro: Solo serves sites with Nginx, so the rules Pro
//! writes to `.htaccess` are Nginx here — xmlrpc.php is denied by a per-site
//! snippet (`/etc/nginx/amira.d/<domain>/wp-xmlrpc*.conf`), PHP in uploads by
//! the location every PHP site block carries (services::nginx), and
//! directory listing is off unless a site block turns `autoindex` on.

use std::process::Stdio;

use chrono::Utc;
use serde::Serialize;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::Config;
use crate::error::AppError;
use crate::models::domain::Domain;
use crate::models::wordpress::WordPressInstall;
use crate::models::AuthUser;
use crate::services::{nginx, wordpress};

/// A job "running" for longer than this was cut off by a restart.
const STALE_JOB_HOURS: i32 = 6;
const WP_CLI: &str = "/usr/local/bin/wp";

// ── Types ───────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct Job {
    pub kind: String,
    pub status: String,
    pub message: Option<String>,
    pub started_at: chrono::DateTime<Utc>,
    pub finished_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct Overview {
    pub install: WordPressInstall,
    pub domain: String,
    pub url: String,
    pub site_title: Option<String>,
    pub version: Option<String>,
    pub core_update: Option<String>,
    pub plugins_total: usize,
    pub plugins_updates: usize,
    pub themes_total: usize,
    pub themes_updates: usize,
    pub active_theme: Option<String>,
    pub search_engines_blocked: bool,
    pub job: Option<Job>,
    /// Solo Full unlocks clone, copy data, per-site backups and the break-in
    /// and vulnerability checks (the page shows or hides them).
    pub full: bool,
}

#[derive(Debug, Serialize, Clone)]
pub struct Extension {
    pub name: String,
    pub title: String,
    pub status: String,
    pub version: String,
    pub update: String,
    pub update_version: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ActionResult {
    pub name: String,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
pub struct SecurityCheck {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub status: &'static str,
    pub detail: Option<String>,
    pub fixable: bool,
}

/// One WordPress site, resolved and checked against the caller.
#[derive(Debug, Clone)]
pub struct Site {
    pub install: WordPressInstall,
    pub domain: Domain,
    pub user: String,
    #[cfg_attr(not(feature = "full"), allow(dead_code))]
    pub home: String,
    pub root: String,
    /// The domain's Nginx site block.
    pub site_conf: String,
    /// The domain's Nginx snippet folder (included by its server blocks).
    pub snippets_dir: String,
    /// The root-only quarantine store (Security → Quarantine).
    #[cfg_attr(not(feature = "full"), allow(dead_code))]
    pub quarantine_dir: String,
}

/// Fixes that never break a fresh site (applied after an install, like Pro).
pub const SAFE_DEFAULTS: [&str; 5] = ["uploads_php", "file_edit", "xmlrpc", "debug", "wp_config_perms"];

// ── Edition ─────────────────────────────────────────────────────────

/// Whether this panel has the Solo Full WordPress extras (clone, copy data,
/// per-site backups, break-in and vulnerability checks, daily scan).
pub async fn full_allowed(state: &crate::state::AppState) -> bool {
    {
        let _ = state;
        false
    }
}

// ── Loading / access ────────────────────────────────────────────────

/// The install `wp_id` if `caller` may manage it.
pub async fn load(db: &PgPool, config: &Config, caller: &AuthUser, wp_id: Uuid) -> Result<Site, AppError> {
    let install: WordPressInstall = sqlx::query_as(
        "SELECT * FROM wordpress_installs WHERE id = $1 AND status IS DISTINCT FROM 'deleted'",
    )
    .bind(wp_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;
    if caller.role != "admin" && install.account_id != caller.id {
        return Err(AppError::NotFound);
    }
    site_for(db, config, install).await
}

pub async fn site_for(db: &PgPool, config: &Config, install: WordPressInstall) -> Result<Site, AppError> {
    site_with_paths(db, &config.paths, &config.security.quarantine_dir, install).await
}

pub async fn site_with_paths(
    db: &PgPool,
    paths: &crate::config::PathsConfig,
    quarantine_dir: &str,
    install: WordPressInstall,
) -> Result<Site, AppError> {
    let domain = crate::services::domains::get_domain(db, install.domain_id).await?;
    let account = crate::services::accounts::get_account(db, install.account_id).await?;
    let user = account
        .system_username
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;
    crate::services::system_user::validate_username(&user)?;
    let root = wordpress::resolve_wp_root(&domain, install.path.as_deref().unwrap_or("/"))?;
    let home = format!("{}/{user}", paths.home_base.trim_end_matches('/'));
    let site_conf = format!("{}/{}.conf", paths.nginx_sites_available.trim_end_matches('/'), domain.domain);
    let snippets_dir = format!("{}/{}", paths.nginx_snippets_dir.trim_end_matches('/'), domain.domain);
    Ok(Site {
        install,
        domain,
        user,
        home,
        root,
        site_conf,
        snippets_dir,
        quarantine_dir: quarantine_dir.to_owned(),
    })
}

/// "domain" or "domain/path".
#[must_use]
#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub fn label(site: &Site) -> String {
    let path = site.install.path.as_deref().unwrap_or("/").trim_matches('/');
    if path.is_empty() { site.domain.domain.clone() } else { format!("{}/{path}", site.domain.domain) }
}

// ── Running things as the site's user ───────────────────────────────

pub(crate) async fn run_as(user: &str, program: &str, args: &[&str]) -> Result<String, AppError> {
    crate::services::system_user::validate_username(user)?;
    let out = crate::sudo::Sudo::new()
        .args(["-n", "-u", user, "--", program])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("{program}: {e}")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(AppError::SystemCommand(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim().lines().last().unwrap_or("")
        )))
    }
}

/// wp-cli as the site's user (arguments as an array, never a shell).
pub(crate) async fn wp(site: &Site, args: &[&str]) -> Result<String, AppError> {
    let path = format!("--path={}", site.root);
    let mut all = vec![path.as_str()];
    all.extend_from_slice(args);
    run_as(&site.user, WP_CLI, &all).await.map(|s| s.trim().to_owned())
}

/// wp-cli as the site's user, with everything it printed (stdout + stderr)
/// whether or not it succeeded.
async fn wp_report(site: &Site, args: &[&str]) -> (bool, String) {
    let path = format!("--path={}", site.root);
    let out = crate::sudo::Sudo::new()
        .args(["-n", "-u", &site.user, "--", WP_CLI, &path])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await;
    match out {
        Ok(o) => (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))),
        Err(e) => (false, e.to_string()),
    }
}

/// Write `content` to `path` as `user` (sudo tee).
pub(crate) async fn write_as(user: &str, path: &str, content: &str) -> Result<(), AppError> {
    use tokio::io::AsyncWriteExt;
    crate::services::system_user::validate_username(user)?;
    let mut child = crate::sudo::Sudo::new()
        .args(["-n", "-u", user, "--", "/usr/bin/tee", "--", path])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("tee: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(content.as_bytes()).await.map_err(|e| AppError::SystemCommand(format!("tee: {e}")))?;
    }
    let out = child.wait_with_output().await.map_err(|e| AppError::SystemCommand(format!("tee: {e}")))?;
    if !out.status.success() {
        return Err(AppError::SystemCommand(format!("writing {path} failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(())
}

/// Clear the site's Nginx FastCGI cache after a change (best-effort).
pub(crate) async fn purge_cache(site: &Site) {
    if let Err(e) = nginx::purge_cache(&site.domain.domain).await {
        tracing::debug!(domain = %site.domain.domain, error = %e, "Nginx cache not purged");
    }
}

// ── Core version from the files ─────────────────────────────────────

/// The core version a `wp-includes/version.php` declares
/// (`$wp_version = '7.1.4';`), or `None`.
#[must_use]
pub fn version_from_files(version_php: &str) -> Option<String> {
    amira_waf::wp_version::version_from_version_php(version_php)
}

/// The site's core version, read from `wp-includes/version.php` as the
/// site's user: cheap, and no WordPress bootstrap.
pub async fn file_version(site: &Site) -> Option<String> {
    file_version_at(&site.user, &site.root).await
}

pub async fn file_version_at(user: &str, root: &str) -> Option<String> {
    let path = format!("{}/wp-includes/version.php", root.trim_end_matches('/'));
    let text = run_as(user, "/usr/bin/head", &["-c", "65536", "--", &path]).await.ok()?;
    version_from_files(&text)
}

/// Bring `wordpress_installs.version` in line with the files (WordPress
/// updates itself, so the version stored at install time goes stale).
/// Returns the version on disk and updates `site.install.version`.
pub async fn refresh_version(db: &PgPool, site: &mut Site) -> Option<String> {
    let Some(version) = file_version(site).await else {
        mark_missing_if_gone(db, site).await;
        return None;
    };
    store_version(db, site.install.id, &version).await;
    site.install.version = Some(version.clone());
    Some(version)
}

/// When the install's folder no longer holds WordPress (neither
/// `wp-includes/version.php` nor `wp-load.php`), mark the record `missing`
/// so the list says so instead of showing the last known version forever
/// (panel.example-hosting.net 2026-11-01: example.la/api and example.gov.la had
/// been removed by hand but were still listed as active 7.1.3). An
/// unreadable file alone never does this: both must be gone.
async fn mark_missing_if_gone(db: &PgPool, site: &Site) {
    let root = site.root.trim_end_matches('/');
    for f in ["wp-includes/version.php", "wp-load.php"] {
        if run_as(&site.user, "/usr/bin/head", &["-c", "1", "--", &format!("{root}/{f}")]).await.is_ok() {
            return;
        }
    }
    if let Err(e) = sqlx::query("UPDATE wordpress_installs SET status = 'missing', updated_at = NOW() WHERE id = $1 AND status = 'active'")
        .bind(site.install.id)
        .execute(db)
        .await
    {
        tracing::warn!(install = %site.install.id, error = %e, "could not mark a WordPress install missing");
    }
}

/// Store `version` on the install when it changed.
pub async fn store_version(db: &PgPool, install_id: Uuid, version: &str) {
    if let Err(e) = sqlx::query(
        "UPDATE wordpress_installs SET version = $2, updated_at = NOW() WHERE id = $1 AND version IS DISTINCT FROM $2",
    )
    .bind(install_id)
    .bind(version)
    .execute(db)
    .await
    {
        tracing::warn!(install = %install_id, error = %e, "could not store the WordPress version");
    }
}

// ── Jobs ────────────────────────────────────────────────────────────

/// Mark a job as running on `id`; refused while another one runs.
#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub(crate) async fn start_job(db: &PgPool, id: Uuid, kind: &str) -> Result<(), AppError> {
    let started: Option<Uuid> = sqlx::query_scalar(
        "UPDATE wordpress_installs SET job_kind = $2, job_status = 'running', job_message = NULL, \
                job_started_at = NOW(), job_finished_at = NULL, updated_at = NOW() \
         WHERE id = $1 AND (job_status IS DISTINCT FROM 'running' \
                            OR job_started_at < NOW() - make_interval(hours => $3)) RETURNING id",
    )
    .bind(id)
    .bind(kind)
    .bind(STALE_JOB_HOURS)
    .fetch_optional(db)
    .await?;
    started
        .map(|_| ())
        .ok_or_else(|| AppError::Conflict("Another task is still running on this site; wait for it to finish".to_owned()))
}

#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub(crate) async fn progress(db: &PgPool, id: Uuid, message: &str) {
    let _ = sqlx::query("UPDATE wordpress_installs SET job_message = $2 WHERE id = $1")
        .bind(id)
        .bind(message)
        .execute(db)
        .await;
}

#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub(crate) async fn finish(db: &PgPool, id: Uuid, result: &Result<String, AppError>) {
    let (status, message) = match result {
        Ok(m) => ("done", m.clone()),
        Err(e) => ("failed", e.to_string()),
    };
    if let Err(e) = result {
        tracing::warn!(install = %id, error = %e, "WP Toolkit job failed");
    }
    let _ = sqlx::query(
        "UPDATE wordpress_installs SET job_status = $2, job_message = $3, job_finished_at = NOW(), updated_at = NOW() WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(message)
    .execute(db)
    .await;
}

#[must_use]
pub fn job_of(install: &WordPressInstall) -> Option<Job> {
    Some(Job {
        kind: install.job_kind.clone()?,
        status: install.job_status.clone().unwrap_or_else(|| "done".to_owned()),
        message: install.job_message.clone(),
        started_at: install.job_started_at?,
        finished_at: install.job_finished_at,
    })
}

pub async fn current_job(db: &PgPool, id: Uuid) -> Result<Option<Job>, AppError> {
    let install: WordPressInstall = sqlx::query_as("SELECT * FROM wordpress_installs WHERE id = $1")
        .bind(id)
        .fetch_one(db)
        .await?;
    Ok(job_of(&install))
}

// ── Overview ────────────────────────────────────────────────────────

pub async fn overview(site: &Site, full: bool) -> Overview {
    let (url, title, version, core, plugins, themes, public) = tokio::join!(
        wp(site, &["option", "get", "home"]),
        wp(site, &["option", "get", "blogname"]),
        wp(site, &["core", "version"]),
        wp(site, &["core", "check-update", "--format=json", "--fields=version"]),
        list_extensions(site, "plugin"),
        list_extensions(site, "theme"),
        wp(site, &["option", "get", "blog_public"]),
    );
    let plugins = plugins.unwrap_or_default();
    let themes = themes.unwrap_or_default();
    Overview {
        url: url.unwrap_or_else(|_| format!("https://{}", site.domain.domain)),
        domain: site.domain.domain.clone(),
        site_title: title.ok(),
        version: version.ok().or_else(|| site.install.version.clone()),
        core_update: newer_core(core.ok().as_deref()),
        plugins_total: plugins.iter().filter(|p| p.status != "dropin").count(),
        plugins_updates: plugins.iter().filter(|p| p.update == "available").count(),
        themes_total: themes.len(),
        themes_updates: themes.iter().filter(|t| t.update == "available").count(),
        active_theme: themes.iter().find(|t| t.status == "active").map(|t| t.title.clone()),
        search_engines_blocked: public.is_ok_and(|v| v.trim() == "0"),
        job: job_of(&site.install),
        install: site.install.clone(),
        full,
    }
}

/// The newest version `wp core check-update --format=json` offers.
fn newer_core(json: Option<&str>) -> Option<String> {
    json.and_then(|j| serde_json::from_str::<Vec<Value>>(j).ok())
        .and_then(|v| v.first().and_then(|e| e["version"].as_str().map(str::to_owned)))
}

// ── Plugins and themes ──────────────────────────────────────────────

/// `kind` is "plugin" or "theme".
pub async fn list_extensions(site: &Site, kind: &str) -> Result<Vec<Extension>, AppError> {
    let json = wp(site, &[kind, "list", "--format=json", "--fields=name,title,status,version,update,update_version"]).await?;
    parse_extensions(&json, kind)
}

/// wp-cli's types vary by row (a must-use plugin has `"update": false`), so
/// the list is read loosely.
fn parse_extensions(json: &str, kind: &str) -> Result<Vec<Extension>, AppError> {
    let rows: Vec<Value> = serde_json::from_str(json).map_err(|e| AppError::Internal(format!("wp {kind} list: {e}")))?;
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    Ok(rows
        .iter()
        .filter_map(|r| {
            let name = text(&r["name"]);
            // The panel's own one-click-login helper is not the owner's plugin.
            if name.is_empty() || (kind == "plugin" && name == "amira-login") {
                return None;
            }
            let available = text(&r["update"]) == "available";
            let update_version = Some(text(&r["update_version"])).filter(|v| available && !v.is_empty());
            Some(Extension {
                title: Some(text(&r["title"])).filter(|t| !t.is_empty()).unwrap_or_else(|| name.clone()),
                name,
                status: text(&r["status"]),
                version: text(&r["version"]),
                update: if available { "available" } else { "none" }.to_owned(),
                update_version,
            })
        })
        .collect())
}

pub(crate) fn valid_slug(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
        && !name.contains("..")
}

pub async fn extension_action(site: &Site, kind: &str, action: &str, names: &[String]) -> Result<Vec<ActionResult>, AppError> {
    let allowed: &[&str] = if kind == "plugin" {
        &["activate", "deactivate", "update", "delete"]
    } else {
        &["activate", "update", "delete"]
    };
    if !allowed.contains(&action) {
        return Err(AppError::Validation(format!("unknown {kind} action '{action}'")));
    }
    if names.is_empty() || names.len() > 200 {
        return Err(AppError::Validation(format!("choose 1 to 200 {kind}s")));
    }
    if kind == "theme" && action == "delete" {
        let active = wp(site, &["theme", "list", "--status=active", "--field=name"]).await.unwrap_or_default();
        if names.iter().any(|n| active.lines().any(|a| a.trim() == n)) {
            return Err(AppError::Validation("The active theme cannot be deleted; activate another theme first".to_owned()));
        }
    }
    let mut results = Vec::new();
    for name in names {
        if !valid_slug(name) {
            results.push(ActionResult { name: name.clone(), ok: false, error: Some("invalid name".to_owned()) });
            continue;
        }
        if kind == "plugin" && action == "delete" {
            // A plugin is deactivated before it is deleted.
            let _ = wp(site, &["plugin", "deactivate", name]).await;
        }
        let r = wp(site, &[kind, action, name]).await;
        results.push(ActionResult { name: name.clone(), ok: r.is_ok(), error: r.err().map(|e| e.to_string()) });
    }
    if results.iter().any(|r| r.ok) {
        purge_cache(site).await;
    }
    Ok(results)
}

pub async fn update_all(site: &Site, kind: &str) -> Result<Vec<ActionResult>, AppError> {
    let pending: Vec<String> = list_extensions(site, kind)
        .await?
        .into_iter()
        .filter(|e| e.update == "available")
        .map(|e| e.name)
        .collect();
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    extension_action(site, kind, "update", &pending).await
}

pub async fn set_search_engines(site: &Site, blocked: bool) -> Result<bool, AppError> {
    wp(site, &["option", "update", "blog_public", if blocked { "0" } else { "1" }]).await?;
    Ok(blocked)
}

// ── One-click login ─────────────────────────────────────────────────

pub(crate) const LOGIN_PLUGIN: &str = r#"<?php
/*
 * Plugin Name: Amira Panel one-click login
 * Description: Lets the hosting panel open wp-admin without a password, through single-use links that expire after 60 seconds. Managed by Amira Panel.
 */
if (isset($_GET['amira_login']) && is_string($_GET['amira_login']) && preg_match('/^[a-f0-9]{64}$/', $_GET['amira_login'])) {
    add_action('init', function () {
        $key = 'amira_login_' . hash('sha256', $_GET['amira_login']);
        $uid = (int) get_transient($key);
        delete_transient($key);
        nocache_headers();
        if ($uid > 0 && get_userdata($uid)) {
            wp_set_current_user($uid);
            wp_set_auth_cookie($uid, false, is_ssl());
            wp_safe_redirect(admin_url());
            exit;
        }
        wp_die('This login link has expired or was already used. Open WordPress from the panel again.', 'Login link expired', array('response' => 403));
    }, 1);
}
"#;

/// A single-use link that signs the site's administrator in (60 s).
pub async fn login_link(site: &Site) -> Result<String, AppError> {
    let mu_dir = format!("{}/wp-content/mu-plugins", site.root);
    run_as(&site.user, "/usr/bin/mkdir", &["-p", "--", &mu_dir]).await?;
    let plugin_path = format!("{mu_dir}/amira-login.php");
    let current = run_as(&site.user, "/usr/bin/timeout", &["10", "/usr/bin/head", "-c", "1048576", "--", &plugin_path]).await.unwrap_or_default();
    if current != LOGIN_PLUGIN {
        write_as(&site.user, &plugin_path, LOGIN_PLUGIN).await?;
    }

    // The install's admin if it still exists, else the first administrator.
    let mut uid = String::new();
    if let Some(login) = site.install.admin_user.as_deref().filter(|l| valid_slug(l)) {
        if let Ok(id) = wp(site, &["user", "get", login, "--field=ID"]).await {
            if wp(site, &["user", "get", &id, "--field=roles"]).await.is_ok_and(|r| r.contains("administrator")) {
                uid = id;
            }
        }
    }
    if uid.is_empty() {
        uid = wp(site, &["user", "list", "--role=administrator", "--field=ID", "--orderby=ID", "--order=asc", "--number=1"])
            .await?
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_owned();
    }
    if uid.parse::<u64>().is_err() {
        return Err(AppError::Validation("This site has no administrator account".to_owned()));
    }

    let mut bytes = [0u8; 32];
    rand::Rng::fill(&mut rand::thread_rng(), &mut bytes[..]);
    let token = hex::encode(bytes);
    let key = format!("amira_login_{}", sha256_hex(token.as_bytes()));
    wp(site, &["transient", "set", &key, &uid, "60"]).await?;
    let base = wp(site, &["option", "get", "siteurl"]).await?;
    Ok(format!("{}/?amira_login={token}", base.trim_end_matches('/')))
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(data))
}

// ── Security check ──────────────────────────────────────────────────

fn truthy(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true")
}

/// The snippet that denies this install's xmlrpc.php (one per install, so a
/// site in a subfolder gets its own).
#[must_use]
pub fn xmlrpc_snippet_path(site: &Site) -> String {
    let suffix = xmlrpc_suffix(site.install.path.as_deref().unwrap_or("/"));
    format!("{}/wp-xmlrpc{suffix}.conf", site.snippets_dir)
}

/// `""` for an install at the root, `-<folder>` for one in a folder. Pure.
fn xmlrpc_suffix(install_path: &str) -> String {
    let path = install_path.trim_matches('/');
    if path.is_empty() { String::new() } else { format!("-{}", path.replace('/', "-")) }
}

/// The snippet name (`wp-xmlrpc`, `wp-xmlrpc-<folder>`) of the install in
/// `install_path`, as [`xmlrpc_snippet_path`] names its file. Pure.
#[must_use]
pub fn xmlrpc_stem(install_path: &str) -> String {
    format!("wp-xmlrpc{}", xmlrpc_suffix(install_path))
}

/// Whether an install folder may go into an Nginx rule (`block_xmlrpc`). Pure.
#[must_use]
pub fn xmlrpc_folder_ok(folder: &str) -> bool {
    folder.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')) && !folder.contains("..")
}

/// The snippet content: an exact-match location wins over the PHP regex
/// location wherever it is in the server block.
#[must_use]
pub fn xmlrpc_snippet(install_path: &str) -> String {
    let path = install_path.trim_matches('/');
    let url = if path.is_empty() { "/xmlrpc.php".to_owned() } else { format!("/{path}/xmlrpc.php") };
    format!(
        "# Managed by Amira Solo — WordPress Security: block xmlrpc.php (brute-force target)\n\
         location = {url} {{\n    deny all;\n}}\n"
    )
}

fn xmlrpc_blocked(snippet: &str) -> bool {
    snippet.contains("xmlrpc.php") && snippet.contains("deny all")
}

/// `autoindex on` in a site block (comments ignored).
fn autoindex_on(conf: &str) -> bool {
    conf.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .any(|l| l.starts_with("autoindex") && l.split_whitespace().nth(1).is_some_and(|v| v.trim_end_matches(';') == "on"))
}

/// `wp core verify-checksums`: a changed or missing core file is danger;
/// only extra files ("should not exist") is a warning — WordPress's own
/// checksum list lags behind some releases (7.1's php-ai-client files).
fn checksum_verdict(result: &(bool, String)) -> (&'static str, Option<String>) {
    let (ok, output) = result;
    if *ok {
        return ("ok", None);
    }
    let changed: Vec<&str> = output
        .lines()
        .filter(|l| l.contains("File doesn't verify against checksum") || l.contains("File is missing"))
        .collect();
    let extra: Vec<&str> = output.lines().filter_map(|l| l.split_once("File should not exist: ").map(|(_, path)| path.trim())).collect();
    if !changed.is_empty() {
        let list: Vec<String> = changed.iter().take(5).map(|l| l.trim_start_matches("Warning: ").to_owned()).collect();
        return ("danger", Some(format!("{} core file(s) changed or missing: {}", changed.len(), list.join("; "))));
    }
    if !extra.is_empty() {
        let paths = extra.iter().take(10).copied().collect::<Vec<_>>().join("; ");
        let more = if extra.len() > 10 { format!("; and {} more", extra.len() - 10) } else { String::new() };
        return ("warning", Some(format!("{} extra file(s) not listed in the WordPress core checksums: {paths}{more}. Extra files alone do not prove an infection; review unfamiliar files.", extra.len())));
    }
    ("warning", Some(output.lines().last().unwrap_or("could not verify").chars().take(200).collect()))
}

/// Whether a file name is PHP code the web server would run (`.php`,
/// `.phtml`, `.phar`, `.php7`): what the file-change watch lists and the
/// plugin checksum check reports.
#[must_use]
pub fn watched_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".php") || n.ends_with(".phtml") || n.ends_with(".phar") || n.rsplit_once(".php").is_some_and(|(_, d)| d.len() == 1 && d.bytes().all(|b| b.is_ascii_digit()))
}

/// `wp plugin verify-checksums --all --format=json` (stdout only), `None`
/// when it gave no list (WordPress did not answer, no network, timeout).
async fn plugin_checksums(site: &Site) -> Option<String> {
    let path = format!("--path={}", site.root);
    let run = crate::sudo::Sudo::new()
        .args(["-n", "-u", &site.user, "--", WP_CLI, &path, "plugin", "verify-checksums", "--all", "--format=json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(std::time::Duration::from_secs(90), run).await.ok()?.ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    // Nothing differs: wp-cli prints no list and exits 0.
    if text.is_empty() {
        return out.status.success().then(|| "[]".to_owned());
    }
    text.starts_with('[').then_some(text)
}

/// The verdict for a plugin checksum list: a changed PHP file is a
/// warning (never danger: authors do re-release a version), an added PHP
/// file too; other differences (a readme, a missing file) are not reported.
fn plugin_checksum_verdict(list: &str) -> (&'static str, Option<String>) {
    let rows: Vec<Value> = serde_json::from_str(list).unwrap_or_default();
    let php = |r: &&Value| r["file"].as_str().is_some_and(watched_name);
    let name = |r: &Value| format!("{}/{}", r["plugin_name"].as_str().unwrap_or("?"), r["file"].as_str().unwrap_or("?")).chars().filter(|c| !c.is_control()).take(160).collect::<String>();
    let changed: Vec<String> = rows.iter().filter(php).filter(|r| r["message"].as_str().is_some_and(|m| m.contains("does not match"))).map(name).collect();
    let added: Vec<String> = rows.iter().filter(php).filter(|r| r["message"].as_str().is_some_and(|m| m.contains("was added"))).map(name).collect();
    if changed.is_empty() && added.is_empty() {
        return ("ok", None);
    }
    let part = |label: &str, v: &[String]| {
        (!v.is_empty()).then(|| format!("{} PHP file(s) {label}: {}{}", v.len(), v.iter().take(5).cloned().collect::<Vec<_>>().join("; "), if v.len() > 5 { "; …" } else { "" }))
    };
    let detail = [part("differ from the official release", &changed), part("are not part of the official release", &added)].into_iter().flatten().collect::<Vec<_>>().join(". ");
    ("warning", Some(detail))
}

/// The basic checks of one site (every edition).
pub async fn security_checks(site: &Site) -> Vec<SecurityCheck> {
    let wp_config = format!("{}/wp-config.php", site.root);
    let stat_args = ["-c", "%a", "--", wp_config.as_str()];
    let xmlrpc_path = xmlrpc_snippet_path(site);
    let (file_edit, debug, perms, admins, checksums, core, prefix, conf, xmlrpc, plugin_sums) = tokio::join!(
        wp(site, &["config", "get", "DISALLOW_FILE_EDIT"]),
        wp(site, &["config", "get", "WP_DEBUG"]),
        run_as(&site.user, "/usr/bin/stat", &stat_args),
        wp(site, &["user", "list", "--role=administrator", "--field=user_login"]),
        wp_report(site, &["core", "verify-checksums"]),
        wp(site, &["core", "check-update", "--format=json", "--fields=version"]),
        wp(site, &["config", "get", "table_prefix"]),
        nginx::sudo_read_config(&site.site_conf),
        nginx::sudo_read_config(&xmlrpc_path),
        plugin_checksums(site),
    );
    let mut checks = Vec::new();

    let ok = file_edit.as_deref().is_ok_and(truthy);
    checks.push(SecurityCheck {
        id: "file_edit",
        title: "File editor in wp-admin is disabled",
        description: "An attacker who gets into wp-admin could otherwise edit PHP files and take over the site.",
        status: if ok { "ok" } else { "warning" },
        detail: (!ok).then(|| "DISALLOW_FILE_EDIT is not set".to_owned()),
        fixable: !ok,
    });

    let on = debug.as_deref().is_ok_and(truthy);
    checks.push(SecurityCheck {
        id: "debug",
        title: "Debug mode is off",
        description: "Debug output shows file paths and errors to every visitor.",
        status: if on { "danger" } else { "ok" },
        detail: on.then(|| "WP_DEBUG is on".to_owned()),
        fixable: on,
    });

    // MiraServe variant: the `wordpress-hardened` preset blocks xmlrpc.php
    // and PHP in uploads for the whole site; there is no Nginx file to read.
    let preset = crate::services::webserver::is_miraserve() && crate::services::webserver::miraserve::has_wordpress_preset(&site.domain.domain).await;
    let blocked = preset || xmlrpc.as_deref().is_ok_and(xmlrpc_blocked);
    checks.push(SecurityCheck {
        id: "xmlrpc",
        title: "xmlrpc.php is blocked",
        description: "xmlrpc.php is the favourite target of password-guessing bots; few sites need it (Jetpack and the WordPress mobile app do).",
        status: if blocked { "ok" } else { "warning" },
        detail: (!blocked).then(|| "xmlrpc.php is reachable".to_owned()),
        fixable: !blocked,
    });

    let mode = perms.as_deref().map(str::trim).unwrap_or("");
    let world = mode.chars().last().is_some_and(|c| c != '0');
    checks.push(SecurityCheck {
        id: "wp_config_perms",
        title: "wp-config.php is private",
        description: "wp-config.php holds the database password; nobody but the site should be able to read it.",
        status: if mode.is_empty() { "warning" } else if world { "danger" } else { "ok" },
        detail: (mode.is_empty() || world).then(|| {
            if mode.is_empty() { "could not read its permissions".to_owned() } else { format!("permissions {mode} (readable by others)") }
        }),
        fixable: world,
    });

    let (uploads_status, uploads_detail, uploads_fix) = match &conf {
        _ if preset => ("ok", None, false),
        Ok(c) if c.contains(nginx::UPLOADS_PHP_DENY_MARKER) => ("ok", None, false),
        Ok(_) => ("danger", Some("PHP files in wp-content/uploads would run".to_owned()), true),
        Err(_) => ("warning", Some("the site's Nginx configuration could not be read".to_owned()), false),
    };
    checks.push(SecurityCheck {
        id: "uploads_php",
        title: "PHP cannot run in the uploads folder",
        description: "Malware uploaded through a vulnerable plugin usually lands in wp-content/uploads.",
        status: uploads_status,
        detail: uploads_detail,
        fixable: uploads_fix,
    });

    let listing = conf.as_deref().is_ok_and(autoindex_on);
    checks.push(SecurityCheck {
        id: "directory_listing",
        title: "Directory listing is off",
        description: "Folder listings show visitors every file, including backups left behind.",
        status: if listing { "warning" } else { "ok" },
        detail: listing.then(|| "autoindex is on in the site's Nginx configuration (Nginx config page)".to_owned()),
        fixable: false,
    });

    let admin_names = admins.unwrap_or_default();
    let has_admin = admin_names.lines().any(|l| l.trim().eq_ignore_ascii_case("admin"));
    checks.push(SecurityCheck {
        id: "admin_username",
        title: "No administrator is called \"admin\"",
        description: "Bots try the username \"admin\" first; a different name makes guessing much harder.",
        status: if has_admin { "warning" } else { "ok" },
        detail: has_admin.then(|| "an administrator named \"admin\" exists — create a new administrator and delete it".to_owned()),
        fixable: false,
    });

    let (cs_status, cs_detail) = checksum_verdict(&checksums);
    checks.push(SecurityCheck {
        id: "core_checksums",
        title: "WordPress core files are unmodified",
        description: "Changed core files are a common sign of an infection.",
        status: cs_status,
        detail: cs_detail,
        fixable: cs_status == "danger",
    });

    if let Some((status, detail)) = plugin_sums.as_deref().map(plugin_checksum_verdict) {
        checks.push(SecurityCheck {
            id: "plugin_checksums",
            title: "Plugin files match the official releases",
            description: "Each plugin from wordpress.org is compared with the official files of its version. A changed PHP file can be injected code; it can also mean the author re-released the same version. Reinstalling the plugin (same version) settles it.",
            status,
            detail,
            fixable: false,
        });
    }

    let newer = newer_core(core.ok().as_deref());
    checks.push(SecurityCheck {
        id: "core_update",
        title: "WordPress is up to date",
        description: "Updates fix security holes that attackers scan for.",
        status: if newer.is_some() { "warning" } else { "ok" },
        detail: newer.as_ref().map(|v| format!("version {v} is available")),
        fixable: newer.is_some(),
    });

    let default_prefix = prefix.as_deref().is_ok_and(|p| p.trim() == "wp_");
    checks.push(SecurityCheck {
        id: "table_prefix",
        title: "Database tables use a custom prefix",
        description: "A non-default prefix stops some automated SQL-injection attacks; changing it on a live site is risky, so it is only reported.",
        status: if default_prefix { "warning" } else { "ok" },
        detail: default_prefix.then(|| "tables start with wp_".to_owned()),
        fixable: false,
    });
    checks
}

/// Fix ids of the break-in checks (Solo Full).
pub const COMPROMISE_FIXES: &[&str] = &["planted_admins", "backdoor_files", "wp2shell_core"];

/// Deny xmlrpc.php for this install through its Nginx snippet.
async fn block_xmlrpc(site: &Site) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        // Already blocked by the web server's WordPress preset; without the
        // preset there is no per-path rule to write.
        return if crate::services::webserver::miraserve::has_wordpress_preset(&site.domain.domain).await { Ok(()) } else { Err(crate::services::webserver::unsupported("xmlrpc_toggle")) };
    }
    let folder = site.install.path.as_deref().unwrap_or("/");
    // A folder registered by "Find existing sites" comes from the disk: only
    // plain names go into an Nginx config.
    if !xmlrpc_folder_ok(folder) {
        return Err(AppError::Validation("the site's folder name cannot be used in an Nginx rule".to_owned()));
    }
    // The site lock rewrite-snippets holds.
    let _site_lock = crate::services::web_apply::domain_lock_db(site.domain.id).await?;
    let path = xmlrpc_snippet_path(site);
    let previous = nginx::sudo_read_config(&path).await.ok();
    // (Rewritten also when its mode is not the panel's 0644: 1.28.x wrote 0600.)
    if previous.as_deref().is_some_and(xmlrpc_blocked) && crate::services::deploy_upload::panel_mode_ok(&path) {
        return Ok(());
    }
    nginx::sudo_mkdir(&site.snippets_dir).await?;
    nginx::sudo_write_config(&path, &xmlrpc_snippet(site.install.path.as_deref().unwrap_or("/"))).await?;
    if let Err(e) = nginx::reload_nginx().await {
        undo_xmlrpc(&path, previous.as_deref()).await;
        let _ = nginx::reload_nginx().await;
        return Err(e);
    }
    Ok(())
}

/// After a failed reload: the block as it was — written back when there was
/// one, removed when there was none.
async fn undo_xmlrpc(path: &str, previous: Option<&str>) {
    let undone = match previous {
        Some(text) => nginx::sudo_write_config(path, text).await,
        None => nginx::sudo_rm(path).await,
    };
    if let Err(e) = undone {
        tracing::error!(path, error = %e, "the xmlrpc.php block could not be put back as it was");
    }
}

/// Add the "no PHP from WordPress uploads" location to the site block (the
/// sites written before 1.15 get it at boot too, services::nginx).
async fn block_uploads_php(site: &Site) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return if crate::services::webserver::miraserve::has_wordpress_preset(&site.domain.domain).await { Ok(()) } else { Err(crate::services::webserver::unsupported("xmlrpc_toggle")) };
    }
    let current = nginx::sudo_read_config(&site.site_conf).await?;
    let Some(guarded) = nginx::with_uploads_php_deny(&current) else {
        return Ok(());
    };
    nginx::sudo_write_config(&site.site_conf, &guarded).await?;
    if let Err(e) = nginx::reload_nginx().await {
        let _ = nginx::sudo_write_config(&site.site_conf, &current).await;
        return Err(e);
    }
    Ok(())
}

/// Apply the fixes `ids` (without checking again); the ids that failed, with
/// why. `full`: the break-in fixes are allowed (Solo Full); they look again
/// themselves and act only on what they find now.
pub(crate) async fn apply_fixes(db: &PgPool, site: &Site, ids: &[String], full: bool) -> Vec<(String, String)> {
    let _ = (db, full);
    let mut failed = Vec::new();
    for id in ids {
        let r: Result<(), AppError> = match id.as_str() {
            "file_edit" => wp(site, &["config", "set", "DISALLOW_FILE_EDIT", "true", "--raw"]).await.map(|_| ()),
            "debug" => wp(site, &["config", "set", "WP_DEBUG", "false", "--raw"]).await.map(|_| ()),
            "xmlrpc" => block_xmlrpc(site).await,
            "uploads_php" => block_uploads_php(site).await,
            "wp_config_perms" => run_as(&site.user, "/usr/bin/chmod", &["640", "--", &format!("{}/wp-config.php", site.root)]).await.map(|_| ()),
            "core_checksums" => {
                // Fresh core files of the installed version (content and
                // wp-config.php are not touched).
                match wp(site, &["core", "version"]).await {
                    Ok(version) => wp(site, &["core", "download", &format!("--version={version}"), "--force", "--skip-content"]).await.map(|_| ()),
                    Err(e) => Err(e),
                }
            }
            "core_update" => match wp(site, &["core", "update"]).await {
                Ok(_) => wp(site, &["core", "update-db"]).await.map(|_| ()),
                Err(e) => Err(e),
            },
            c if COMPROMISE_FIXES.contains(&c) => Err(AppError::Validation(format!("'{c}' is fixed by WordPress Security in Solo Full"))),
            other => Err(AppError::Validation(format!("'{other}' cannot be fixed automatically"))),
        };
        if let Err(e) = r {
            tracing::warn!(install = %site.install.id, check = %id, error = %e, "WP security fix failed");
            failed.push((id.clone(), e.to_string()));
        }
    }
    if ids.iter().any(|id| matches!(id.as_str(), "core_update" | "core_checksums" | "wp2shell_core")) {
        purge_cache(site).await;
    }
    failed
}

// ── Scanning one site ───────────────────────────────────────────────

/// What one scan found.
pub struct ScanResult {
    pub checks: Vec<SecurityCheck>,
    /// Danger-level check ids the previous scan did not have.
    pub new_danger: Vec<String>,
}

/// Run the checks of one site and store them (`wp_security_scans`), so the
/// WordPress list and WordPress Security open instantly. `full` adds the
/// Solo Full checks: known vulnerabilities and the three break-in checks.
/// Also brings the stored core version in line with the files.
pub async fn scan_site(db: &PgPool, site: &Site, full: bool) -> ScanResult {
    let previous: Option<Value> = sqlx::query_scalar("SELECT checks FROM wp_security_scans WHERE install_id = $1")
        .bind(site.install.id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
    #[cfg_attr(not(feature = "full"), allow(unused_mut))]
    let (mut checks, plugins, themes, version, on_disk) = tokio::join!(
        security_checks(site),
        list_extensions(site, "plugin"),
        list_extensions(site, "theme"),
        wp(site, &["core", "version"]),
        file_version(site),
    );
    let error = version.as_ref().err().map(|e| format!("WordPress did not respond: {e}"));
    let version: Option<String> = version.ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()).or(on_disk);
    if let Some(v) = &version {
        store_version(db, site.install.id, v).await;
    }
    let _ = full;
    let danger: Vec<String> = checks.iter().filter(|c| c.status == "danger").map(|c| c.id.to_owned()).collect();
    let warning = checks.iter().filter(|c| c.status == "warning").count();
    let updates = |r: &Result<Vec<Extension>, AppError>| r.as_ref().map(|v| v.iter().filter(|e| e.update == "available").count()).unwrap_or(0) as i32;
    let checks_json = serde_json::to_value(&checks).unwrap_or_else(|_| json!([]));
    if let Err(e) = sqlx::query(
        "INSERT INTO wp_security_scans (install_id, scanned_at, checks, danger, warning, version, plugin_updates, theme_updates, error) \
         VALUES ($1, NOW(), $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (install_id) DO UPDATE SET scanned_at = NOW(), checks = $2, danger = $3, warning = $4, \
             version = $5, plugin_updates = $6, theme_updates = $7, error = $8",
    )
    .bind(site.install.id)
    .bind(&checks_json)
    .bind(danger.len() as i32)
    .bind(warning as i32)
    .bind(&version)
    .bind(updates(&plugins))
    .bind(updates(&themes))
    .bind(error)
    .execute(db)
    .await
    {
        tracing::warn!(install = %site.install.id, error = %e, "could not store a WordPress security scan");
    }
    let new_danger = new_dangers(previous.as_ref(), &danger);
    ScanResult { checks, new_danger }
}

/// The check id of the file-change watch (Solo Full, services::wp_file_watch).
pub const FILE_CHANGES_CHECK: &str = "file_changes";

/// The danger ids that were not danger in `previous` (a stored check list).
#[must_use]
pub fn new_dangers(previous: Option<&Value>, danger: &[String]) -> Vec<String> {
    let was_danger = |id: &str| {
        previous.and_then(Value::as_array).is_some_and(|a| {
            a.iter().any(|c| c["id"].as_str() == Some(id) && c["status"].as_str() == Some("danger"))
        })
    };
    // File changes are alerted by the watch itself, the moment they are seen.
    danger.iter().filter(|id| !was_danger(id) && id.as_str() != FILE_CHANGES_CHECK).cloned().collect()
}

pub async fn store_error(db: &PgPool, id: Uuid, error: &str) {
    let _ = sqlx::query(
        "INSERT INTO wp_security_scans (install_id, scanned_at, error) VALUES ($1, NOW(), $2) \
         ON CONFLICT (install_id) DO UPDATE SET scanned_at = NOW(), error = $2",
    )
    .bind(id)
    .bind(error)
    .execute(db)
    .await;
}

// ── The WordPress list ──────────────────────────────────────────────

/// One row of the "All sites" list: the install, its domain and the last
/// security check (from the database only, so the page stays fast with many
/// sites).
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ListRow {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub domain: String,
    pub path: Option<String>,
    pub version: Option<String>,
    pub admin_user: Option<String>,
    pub status: Option<String>,
    pub is_staging: bool,
    pub source_install_id: Option<Uuid>,
    pub job_kind: Option<String>,
    pub job_status: Option<String>,
    pub installed_at: chrono::DateTime<Utc>,
    pub scanned_at: Option<chrono::DateTime<Utc>>,
    pub danger: Option<i32>,
    pub warning: Option<i32>,
    pub plugin_updates: Option<i32>,
    pub theme_updates: Option<i32>,
    pub scan_error: Option<String>,
}

pub async fn list_all(db: &PgPool, caller: &AuthUser) -> Result<Vec<ListRow>, AppError> {
    let account: Option<Uuid> = (caller.role != "admin").then_some(caller.id);
    Ok(sqlx::query_as(
        "SELECT w.id, w.account_id, w.domain_id, d.domain, w.path, w.version, w.admin_user, w.status, \
                w.is_staging, w.source_install_id, w.job_kind, w.job_status, w.installed_at, \
                s.scanned_at, s.danger, s.warning, s.plugin_updates, s.theme_updates, s.error AS scan_error \
         FROM wordpress_installs w \
         JOIN domains d ON d.id = w.domain_id \
         LEFT JOIN wp_security_scans s ON s.install_id = w.id \
         WHERE w.status IS DISTINCT FROM 'deleted' AND ($1::uuid IS NULL OR w.account_id = $1) \
         ORDER BY d.domain, w.path",
    )
    .bind(account)
    .fetch_all(db)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The upgrade's xmlrpc_mode_step gives 0644 only to a file that is
    /// exactly the panel's block: its pattern matches what this module
    /// writes.
    #[test]
    fn the_upgrade_recognises_exactly_the_panel_xmlrpc_block() {
        let up = include_str!("../../../../installer/solo/upgrade.sh");
        let py = &up[up.find("xmlrpc_block_text() {").unwrap()..];
        let py = &py[py.find("<<'PY'\n").unwrap() + 7..];
        let py = &py[..py.find("\nPY\n").unwrap()];
        let dir = tempfile::tempdir().unwrap();
        let run = |text: &str| {
            let f = dir.path().join("wp-xmlrpc.conf");
            std::fs::write(&f, text).unwrap();
            std::process::Command::new("python3").args(["-I", "-c", py]).arg(&f).status().unwrap().success()
        };
        assert!(run(&xmlrpc_snippet("/")) && run(&xmlrpc_snippet("/blog")) && run(&xmlrpc_snippet("/a/b")));
        assert!(!run(&format!("{}allow 10.0.0.1;\n", xmlrpc_snippet("/"))), "a hand-written line");
        assert!(!run("location = /xmlrpc.php { deny all; }\n"));
        assert!(up.matches("\n    xmlrpc_mode_step\n").count() + up.matches("\nxmlrpc_mode_step\n").count() == 2, "both upgrade paths run it");
    }

    /// A failed reload writes back a block that existed before; only a
    /// block that was not there is removed.
    #[tokio::test]
    async fn a_failed_reload_keeps_an_earlier_xmlrpc_block() {
        let path = "/etc/nginx/amira.d/a.test/wp-xmlrpc.conf";
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let (_, calls) = crate::sudo::record_sudo(undo_xmlrpc(path, Some(&xmlrpc_snippet("/")))).await;
        assert!(calls.iter().any(|c| c.iter().position(|a| a == "config-put").is_some_and(|i| c.get(i + 1).map(String::as_str) == Some(path))), "{calls:?}");
        assert!(!calls.iter().any(|c| c.iter().any(|a| a == "rm")), "{calls:?}");
        let (_, calls) = crate::sudo::record_sudo(undo_xmlrpc(path, None)).await;
        assert!(calls.iter().any(|c| c.iter().any(|a| a == "rm") && c.iter().any(|a| a == path)), "{calls:?}");
        let src = include_str!("wp_toolkit.rs");
        let f = &src[src.find("async fn block_xmlrpc").unwrap()..];
        assert!(f[..f.find("\n}\n").unwrap()].contains("undo_xmlrpc(&path, previous.as_deref())"));
    }

    #[test]
    fn core_version_is_read_from_version_php() {
        let php = "<?php\n/**\n * WordPress Version\n *\n * @global string $wp_version\n */\n$wp_version = '7.1.4';\n\n/**\n * @global int $wp_db_version\n */\n$wp_db_version = 60717;\n$tinymce_version = '49110-20250317';\n$required_php_version = '7.4';\n";
        assert_eq!(version_from_files(php).as_deref(), Some("7.1.4"));
        assert_eq!(version_from_files("<?php\n$wp_version = \"6.9.5-alpha-61234-src\";\n").as_deref(), Some("6.9.5-alpha-61234-src"));
        assert_eq!(version_from_files("<?php\n// nothing here\n"), None);
        assert_eq!(version_from_files("$wp_version = '7.1 $(id)';"), None);
    }

    #[test]
    fn names_are_validated() {
        assert!(valid_slug("litespeed-cache"));
        assert!(valid_slug("woocommerce/woocommerce.php"));
        assert!(!valid_slug("--allow-root"));
        assert!(!valid_slug("../../etc"));
        assert!(!valid_slug(""));
    }

    #[test]
    fn checksum_verdicts() {
        assert_eq!(checksum_verdict(&(true, String::new())).0, "ok");
        let extra = (false, "Warning: File should not exist: wp-includes/php-ai-client/x.php\nError: WordPress installation doesn't verify against checksums.".to_owned());
        assert_eq!(checksum_verdict(&extra).0, "warning");
        assert!(checksum_verdict(&extra).1.unwrap().contains("wp-includes/php-ai-client/x.php"));
        let changed = (false, "Warning: File doesn't verify against checksum: wp-includes/load.php\nError: x".to_owned());
        assert_eq!(checksum_verdict(&changed).0, "danger");
    }

    #[test]
    fn plugin_checksum_verdicts() {
        let (st, detail) = plugin_checksum_verdict(r#"[{"plugin_name":"akismet","file":"class.akismet.php","message":"Checksum does not match"},{"plugin_name":"akismet","file":"readme.txt","message":"Checksum does not match"},{"plugin_name":"x","file":"inc/new.php","message":"File was added"},{"plugin_name":"x","file":"log.txt","message":"File was added"}]"#);
        assert_eq!(st, "warning");
        let detail = detail.unwrap_or_default();
        assert!(detail.contains("1 PHP file(s) differ from the official release: akismet/class.akismet.php") && detail.contains("1 PHP file(s) are not part of the official release: x/inc/new.php") && !detail.contains("readme"), "{detail}");
        assert_eq!(plugin_checksum_verdict("[]"), ("ok", None));
        assert_eq!(plugin_checksum_verdict(r#"[{"plugin_name":"a","file":"readme.txt","message":"File is missing"}]"#), ("ok", None));
        assert!(watched_name("a.PHP") && watched_name("x.php7") && watched_name("s.phtml") && !watched_name("a.php.txt") && !watched_name("a.js"));
    }

    #[test]
    fn login_plugin_only_accepts_hex_tokens() {
        assert!(LOGIN_PLUGIN.contains("preg_match('/^[a-f0-9]{64}$/'"));
        assert!(LOGIN_PLUGIN.contains("delete_transient($key)"));
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn extension_lists_are_read_loosely() {
        let json = r#"[{"name":"akismet","title":"Akismet","status":"active","version":"5.3","update":"available","update_version":"5.4"},
                       {"name":"mu-thing","title":"","status":"must-use","version":"","update":false,"update_version":""},
                       {"name":"amira-login","title":"x","status":"must-use","version":"","update":"none"}]"#;
        let list = parse_extensions(json, "plugin").unwrap();
        assert_eq!(list.len(), 2, "the panel's login helper is hidden");
        assert_eq!(list[0].update_version.as_deref(), Some("5.4"));
        assert_eq!(list[1].title, "mu-thing");
        assert_eq!(list[1].update, "none");
    }

    #[test]
    fn xmlrpc_snippets_are_per_install_and_exact() {
        assert_eq!(xmlrpc_snippet("/"), "# Managed by Amira Solo — WordPress Security: block xmlrpc.php (brute-force target)\nlocation = /xmlrpc.php {\n    deny all;\n}\n");
        assert!(xmlrpc_snippet("/blog/").contains("location = /blog/xmlrpc.php {"));
        assert!(xmlrpc_blocked(&xmlrpc_snippet("/")));
        assert!(!xmlrpc_blocked(""));
    }

    #[test]
    fn autoindex_is_found_but_not_in_comments() {
        assert!(autoindex_on("server {\n    autoindex on;\n}"));
        assert!(!autoindex_on("server {\n    # autoindex on;\n    autoindex off;\n}"));
        assert!(!autoindex_on("server { root /x; }"));
    }

    #[test]
    fn new_dangers_are_only_the_new_ones() {
        let prev = json!([{ "id": "debug", "status": "danger" }, { "id": "xmlrpc", "status": "warning" }]);
        let now = vec!["debug".to_owned(), "uploads_php".to_owned()];
        assert_eq!(new_dangers(Some(&prev), &now), vec!["uploads_php".to_owned()]);
        assert_eq!(new_dangers(None, &now), now);
        // The file-change watch alerts by itself.
        assert!(new_dangers(None, &[FILE_CHANGES_CHECK.to_owned()]).is_empty());
    }
}
