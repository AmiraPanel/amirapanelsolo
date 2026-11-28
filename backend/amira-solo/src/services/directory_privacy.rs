//! Directory password protection for Nginx.
//!
//! Paths are relative to the selected domain document root. Password files are
//! stored outside hosted content under `/etc/nginx/amira-auth`, readable only
//! by root and the Nginx worker group.

use std::path::{Component, Path};
use std::process::Stdio;
use std::time::Duration;

use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::account::Account;
use crate::models::directory_privacy::{
    AddDirectoryUserRequest, CreateDirectoryPrivacyRequest, DirectoryPrivacy, DirectoryPrivacyUser,
    UpdateDirectoryPrivacyRequest,
};
use crate::models::domain::Domain;
use crate::services::{domains, nginx, nginx_includes, system_user};

const AUTH_ROOT: &str = "/etc/nginx/amira-auth";

/// The folder MiraServe reads users files from:
/// `<site>.htpasswd`, root:miraserve 0640, in a folder root:miraserve 0750.
/// The panel cannot write there: the root helper copies the panel's own
/// users file of the site in, after checking every line.
pub const MIRASERVE_AUTH_ROOT: &str = "/etc/miraserve/auth";

/// The users file MiraServe reads for a site. Domain names are plain
/// (`[a-z0-9.-]`, checked where they are made), so the name is one per site.
#[must_use]
pub fn miraserve_users_file(domain: &str) -> String {
    format!("{MIRASERVE_AUTH_ROOT}/{domain}.htpasswd")
}

/// Copy the site's users file to MiraServe's folder (`from`: the panel's
/// file under /etc/nginx/amira-auth), or remove it (`None`).
async fn miraserve_users(domain: &str, from: Option<&str>) -> Result<(), AppError> {
    use tokio::io::AsyncWriteExt as _;
    let helper = crate::services::webserver::miraserve::cert_helper();
    let verb = if from.is_some() { "auth-copy" } else { "auth-remove" };
    let mut child = tokio::process::Command::new("sudo")
        .args(["-n", &helper, verb])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("the users-file helper could not be run: {e}")))?;
    let input = match from {
        Some(f) => format!("site {domain}\nfrom {f}\n"),
        None => format!("site {domain}\n"),
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes()).await;
    }
    let out = tokio::time::timeout(std::time::Duration::from_secs(30), child.wait_with_output())
        .await
        .map_err(|_| AppError::SystemCommand("the users-file helper timed out".to_owned()))?
        .map_err(|e| AppError::SystemCommand(format!("the users-file helper failed: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&out.stderr);
    Err(AppError::Validation(format!(
        "The password file was not taken for MiraServe: {}",
        why.lines().last().unwrap_or("refused").trim().trim_start_matches("refused: ").chars().take(300).collect::<String>()
    )))
}

/// MiraServe takes a users file with at least one user. A whole-site
/// protection without users yet (just created, or its last user removed)
/// must lock everybody out, as Nginx does with an empty file — not leave the
/// site open or fail. Such a site gets a file whose one user is
/// `amira-locked` with the bcrypt hash of a random secret nobody knows.
const LOCKED_USER: &str = "amira-locked";

fn locked_users_line() -> Result<String, AppError> {
    let secret = hex::encode(rand::random::<[u8; 32]>());
    let hash = bcrypt::hash(secret, 10).map_err(|e| AppError::Internal(format!("bcrypt: {e}")))?;
    Ok(format!("{LOCKED_USER}:{hash}\n"))
}

/// The site's users for MiraServe: the panel's file when it has a user, else
/// the locked file (written next to it, in the root-only store).
async fn miraserve_publish_users(domain: &str, context: &DirectoryContext) -> Result<(), AppError> {
    match miraserve_users(domain, Some(&context.credential_file)).await {
        Err(AppError::Validation(why)) if why.contains("has no user") => {
            let locked = format!("{}/locked.htpasswd", context.credential_dir);
            tee_root(&locked, &locked_users_line()?).await?;
            run_root("/usr/bin/chown", &["root:www-data", "--", &locked]).await?;
            run_root("/usr/bin/chmod", &["0640", "--", &locked]).await?;
            miraserve_users(domain, Some(&locked)).await
        }
        other => other,
    }
}

/// On the MiraServe variant: a whole site only, when the installed MiraServe
/// takes `basic-auth` (0.1.0 or later; `[web.miraserve] access_auth = false`
/// switches it off); otherwise 422 as before.
fn allowed() -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() && !crate::services::webserver::miraserve::uses().basic_auth {
        return Err(crate::services::webserver::unsupported("directory_privacy"));
    }
    Ok(())
}

/// MiraServe reads a users file at start and on reload: after a change of
/// the users it is reloaded. Nginx reads the file at every request.
async fn reload_users(domain: &str, context: &DirectoryContext, whole_site: bool) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        if whole_site {
            miraserve_publish_users(domain, context).await?;
        }
        return crate::services::webserver::miraserve::reload().await;
    }
    Ok(())
}

/// A bcrypt hash (`$2y$`, `$2b$`, `$2a$`) with a cost MiraServe takes (4-12).
#[must_use]
pub fn is_usable_bcrypt(hash: &str) -> bool {
    let Some(rest) = ["$2y$", "$2b$", "$2a$"].iter().find_map(|p| hash.strip_prefix(p)) else { return false };
    let cost = rest.get(..2).and_then(|c| c.parse::<u8>().ok());
    cost.is_some_and(|c| (4..=12).contains(&c)) && rest.get(2..3) == Some("$") && rest.len() == 2 + 1 + 53
}
static DIRECTORY_PRIVACY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct DirectoryContext {
    credential_dir: String,
    credential_file: String,
    /// `<protected dir>/.htpasswd` from before the root-owned store. It lies
    /// in the tenant's tree, so it is only ever touched AS the site user.
    legacy_credential_file: String,
    system_user: String,
}

fn validate_realm(realm: &str) -> Result<(), AppError> {
    if realm.is_empty() || realm.len() > 255 {
        return Err(AppError::Validation(
            "Realm name must be 1-255 characters".to_owned(),
        ));
    }
    if realm.chars().any(char::is_control)
        || realm
            .chars()
            .any(|c| matches!(c, '{' | '}' | ';' | '"' | '\'' | '`' | '\\' | '$'))
    {
        return Err(AppError::Validation(
            "Realm name contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_user_request(req: &AddDirectoryUserRequest) -> Result<(), AppError> {
    if req.username.is_empty()
        || req.username.len() > 100
        || req.username.starts_with('-')
        || !req
            .username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AppError::Validation(
            "Username must be 1-100 characters using only letters, digits, '.', '_', or '-'"
                .to_owned(),
        ));
    }
    if !(8..=1024).contains(&req.password.len()) || req.password.chars().any(char::is_control) {
        return Err(AppError::Validation(
            "Password must be 8-1024 characters without control characters".to_owned(),
        ));
    }
    Ok(())
}

/// The whole site: `normalize_directory_path` says `/`, and the MiraServe
/// paths compare with that.
#[must_use]
pub fn is_site_root(folder: &str) -> bool {
    folder.trim_matches('/').is_empty()
}

pub fn normalize_directory_path(value: &str) -> Result<String, AppError> {
    if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        return Err(AppError::Validation(
            "Directory path must be 1-512 characters".to_owned(),
        ));
    }
    let trimmed = value.trim_matches('/');
    if trimmed.is_empty() {
        return Ok("/".to_owned());
    }
    let path = Path::new(trimmed);
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(AppError::Validation(
                "Directory path contains an unsafe component".to_owned(),
            ));
        };
        let name = name
            .to_str()
            .ok_or_else(|| AppError::Validation("Directory path must be UTF-8".to_owned()))?;
        if name.is_empty()
            || name.len() > 255
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(AppError::Validation(
                "Directory path components may only contain letters, digits, '.', '_', or '-'"
                    .to_owned(),
            ));
        }
    }
    Ok(path.to_string_lossy().replace('\\', "/"))
}

async fn run_root(program: &str, args: &[&str]) -> Result<std::process::Output, AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["--non-interactive", "--", program])
        .args(args)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to run {program}: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output)
}

async fn root_path_exists(path: &str) -> Result<bool, AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["--non-interactive", "--", "/usr/bin/test", "-e", path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to inspect auth path: {e}")))?;
    Ok(output.status.success())
}

async fn tee_empty_root(path: &str) -> Result<(), AppError> {
    let mut child = crate::sudo::Sudo::new()
        .args(["--non-interactive", "--", "/usr/bin/tee", "--", path])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("failed to create auth file: {e}")))?;
    drop(child.stdin.take());
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("auth file creation failed: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "auth file creation failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Write `content` as a root-owned file (the credential directory only
/// allows `tee --` through sudo).
// Used by the legacy .htpasswd migration (all editions) and .htaccess import.
async fn tee_root(path: &str, content: &str) -> Result<(), AppError> {
    let mut child = crate::sudo::Sudo::new()
        .args(["--non-interactive", "--", "/usr/bin/tee", "--", path])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("failed to write auth file: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AppError::SystemCommand("failed to open tee stdin".to_owned()))?;
    stdin
        .write_all(content.as_bytes())
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to write auth file: {e}")))?;
    drop(stdin);
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("auth file write failed: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "auth file write failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// `user:hash` lines of an htpasswd file whose names and hashes are safe to
/// carry over (Apache MD5, bcrypt, SHA1 and crypt hashes all work with Nginx).
// Not feature-gated: the legacy .htpasswd migration needs it in every edition.
pub fn parse_htpasswd(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (user, hash) = line.split_once(':')?;
            let user_ok = !user.is_empty()
                && user.len() <= 100
                && !user.starts_with('-')
                && user.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
            let hash_ok = (13..=255).contains(&hash.len())
                && hash.chars().all(|c| c.is_ascii_graphic() && c != ':');
            (user_ok && hash_ok).then(|| (user.to_owned(), hash.to_owned()))
        })
        .collect()
}


async fn resolve_context(
    paths: &PathsConfig,
    domain: &Domain,
    account: &Account,
    dir: &DirectoryPrivacy,
) -> Result<DirectoryContext, AppError> {
    if domain.id != dir.domain_id
        || domain.account_id != dir.account_id
        || account.id != dir.account_id
    {
        return Err(AppError::NotFound);
    }
    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Validation("Account has no system user".to_owned()))?;
    system_user::validate_username(system_username)?;
    let configured_root = domain
        .document_root
        .as_deref()
        .ok_or_else(|| AppError::Validation("Domain has no document root".to_owned()))?;
    let document_root =
        domains::prepare_document_root(&paths.home_base, system_username, configured_root).await?;
    let relative = normalize_directory_path(&dir.directory_path)?;
    let requested = if relative == "/" {
        Path::new(&document_root).to_path_buf()
    } else {
        Path::new(&document_root).join(&relative)
    };
    let requested = requested
        .to_str()
        .ok_or_else(|| AppError::Validation("Directory path must be UTF-8".to_owned()))?;
    let protected_dir =
        domains::prepare_document_root(&paths.home_base, system_username, requested).await?;
    if !Path::new(&protected_dir).starts_with(Path::new(&document_root)) {
        return Err(AppError::Validation(
            "Protected directory resolves outside the domain document root".to_owned(),
        ));
    }

    let credential_dir = format!("{AUTH_ROOT}/{}", domain.id.simple());
    Ok(DirectoryContext {
        credential_file: credential_file(domain.id, dir.id),
        credential_dir,
        legacy_credential_file: format!("{protected_dir}/.htpasswd"),
        system_user: system_username.to_owned(),
    })
}

/// Largest legacy `.htpasswd` carried over (a few thousand users).
const LEGACY_HTPASSWD_MAX: u64 = 512 * 1024;

/// Contents of the legacy `<dir>/.htpasswd`, read AS the site user, when it is
/// a regular file and not a symlink. `None` when there is none (or it is not
/// something to migrate).
async fn read_legacy_htpasswd(context: &DirectoryContext) -> Option<String> {
    let path = context.legacy_credential_file.as_str();
    let user = context.system_user.as_str();
    let is_plain_file = crate::sudo::Sudo::new()
        .args(["--non-interactive", "-u", user, "--", "/usr/bin/test", "-f", path, "-a", "!", "-L", path])
        .output()
        .await
        .is_ok_and(|o| o.status.success());
    if !is_plain_file {
        return None;
    }
    // Read as the tenant, so the read has the tenant's own access whatever
    // the path is when it is opened.
    let out = crate::sudo::Sudo::new()
        .args(["--non-interactive", "-u", user, "--", "/usr/bin/head", "-c"])
        .arg(LEGACY_HTPASSWD_MAX.to_string())
        .args(["--", path])
        .output()
        .await
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Remove the legacy `<dir>/.htpasswd` AS the site user (best effort: Nginx
/// already denies dotfiles, and the store copy is what is used).
async fn remove_legacy_htpasswd(context: &DirectoryContext) {
    let _ = system_user::run_as_user(
        &context.system_user,
        &["/usr/bin/rm", "-f", "--", &context.legacy_credential_file],
    )
    .await;
}

async fn ensure_credential_file(context: &DirectoryContext) -> Result<(), AppError> {
    run_root("/usr/bin/mkdir", &["-p", "--", &context.credential_dir]).await?;
    run_root(
        "/usr/bin/chown",
        &["root:www-data", "--", AUTH_ROOT, &context.credential_dir],
    )
    .await?;
    run_root(
        "/usr/bin/chmod",
        &["0750", "--", AUTH_ROOT, &context.credential_dir],
    )
    .await?;

    // The legacy file lives in the tenant's own tree, where the path can
    // change at any time. It is therefore read and removed only AS the site
    // user, and the store file is always created fresh by root from the
    // parsed lines.
    if !root_path_exists(&context.credential_file).await? {
        match read_legacy_htpasswd(context).await {
            Some(text) => {
                let mut content = String::new();
                for (user, hash) in parse_htpasswd(&text) {
                    content.push_str(&format!("{user}:{hash}\n"));
                }
                tee_root(&context.credential_file, &content).await?;
            }
            None => tee_empty_root(&context.credential_file).await?,
        }
    }
    remove_legacy_htpasswd(context).await;
    run_root(
        "/usr/bin/chown",
        &["root:www-data", "--", &context.credential_file],
    )
    .await?;
    run_root("/usr/bin/chmod", &["0640", "--", &context.credential_file]).await?;
    Ok(())
}

/// The panel's users file of a protected folder (`resolve_context`).
#[must_use]
pub fn credential_file(domain_id: Uuid, dir_id: Uuid) -> String {
    format!("{AUTH_ROOT}/{}/{}.htpasswd", domain_id.simple(), dir_id.simple())
}

fn section_name(dir: &DirectoryPrivacy) -> String {
    format!("privacy-{}", dir.id.simple())
}

fn legacy_section_name(directory_path: &str) -> Option<String> {
    let suffix = directory_path.replace('/', "-");
    let suffix = suffix.trim_matches('-');
    (!suffix.is_empty()).then(|| format!("privacy-{suffix}"))
}

async fn sync_config(
    paths: &PathsConfig,
    domain: &Domain,
    account: &Account,
    dir: &DirectoryPrivacy,
) -> Result<(), AppError> {
    let context = resolve_context(paths, domain, account, dir).await?;
    ensure_credential_file(&context).await?;
    if crate::services::webserver::is_miraserve() {
        // MiraServe (experimental): basic-auth of the WHOLE site on the
        // panel's users file — outside every served root, bcrypt only. One
        // folder: refused.
        let folder = normalize_directory_path(&dir.directory_path)?;
        if dir.is_active && is_site_root(&folder) {
            // The users file first: MiraServe's configuration names it
            // (the locked file while the protection has no user).
            miraserve_publish_users(&domain.domain, &context).await?;
        }
        let protection = dir.is_active.then(|| (miraserve_users_file(&domain.domain), dir.realm_name.clone()));
        crate::services::webserver::miraserve::set_protected(&domain.domain, &folder, protection).await?;
        nginx::reload_nginx().await?;
        if !dir.is_active && is_site_root(&folder) {
            miraserve_users(&domain.domain, None).await?;
        }
        return Ok(());
    }
    if let Some(legacy) = legacy_section_name(&dir.directory_path) {
        if legacy != section_name(dir) {
            nginx_includes::remove_include(paths, &domain.domain, &legacy).await?;
        }
    }
    if dir.is_active {
        // The protected location hands PHP to the domain's pool through this
        // include; make sure it exists and is on the current PHP version.
        let system_username = account.system_username.as_deref().unwrap_or_default();
        let php_version = domain.php_version.as_deref().unwrap_or("8.3");
        nginx::write_php_fastcgi_include(paths, &domain.domain, system_username, php_version, None).await?;
        nginx_includes::write_directory_privacy(
            paths,
            &domain.domain,
            &dir.directory_path,
            &context.credential_file,
            &dir.realm_name,
            &section_name(dir),
        )
        .await?;
    } else {
        nginx_includes::remove_include(paths, &domain.domain, &section_name(dir)).await?;
    }
    nginx::reload_nginx().await
}

async fn remove_config(
    paths: &PathsConfig,
    domain: &Domain,
    account: &Account,
    dir: &DirectoryPrivacy,
) -> Result<DirectoryContext, AppError> {
    let context = resolve_context(paths, domain, account, dir).await?;
    if crate::services::webserver::is_miraserve() {
        let folder = normalize_directory_path(&dir.directory_path)?;
        crate::services::webserver::miraserve::set_protected(&domain.domain, &folder, None).await?;
        nginx::reload_nginx().await?;
        if is_site_root(&folder) {
            miraserve_users(&domain.domain, None).await?;
        }
        return Ok(context);
    }
    nginx_includes::remove_include(paths, &domain.domain, &section_name(dir)).await?;
    if let Some(legacy) = legacy_section_name(&dir.directory_path) {
        nginx_includes::remove_include(paths, &domain.domain, &legacy).await?;
    }
    nginx::reload_nginx().await?;
    Ok(context)
}

async fn update_password_file(
    context: &DirectoryContext,
    username: &str,
    password: &str,
) -> Result<(), AppError> {
    ensure_credential_file(context).await?;
    let mut child = crate::sudo::Sudo::new()
        .args([
            "--non-interactive",
            "--",
            "/usr/bin/htpasswd",
            "-i",
            "-B",
            &context.credential_file,
            username,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("failed to start htpasswd: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AppError::SystemCommand("failed to open htpasswd stdin".to_owned()))?;
    stdin
        .write_all(password.as_bytes())
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to send password: {e}")))?;
    stdin
        .write_all(b"\n")
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to finish password input: {e}")))?;
    drop(stdin);
    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .map_err(|_| AppError::SystemCommand("htpasswd timed out".to_owned()))?
        .map_err(|e| AppError::SystemCommand(format!("htpasswd failed: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "htpasswd failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    run_root(
        "/usr/bin/chown",
        &["root:www-data", "--", &context.credential_file],
    )
    .await?;
    run_root("/usr/bin/chmod", &["0640", "--", &context.credential_file]).await?;
    Ok(())
}

async fn remove_password_entry(context: &DirectoryContext, username: &str) -> Result<(), AppError> {
    if !root_path_exists(&context.credential_file).await? {
        return Ok(());
    }
    run_root(
        "/usr/bin/htpasswd",
        &["-D", &context.credential_file, username],
    )
    .await?;
    // htpasswd -D writes a new file: its owner and mode again.
    run_root("/usr/bin/chown", &["root:www-data", "--", &context.credential_file]).await?;
    run_root("/usr/bin/chmod", &["0640", "--", &context.credential_file]).await?;
    Ok(())
}

/// A web server switch (services::webserver::switch): every active
/// protection written for the target — the users file published and the site
/// record (MiraServe) or the location include (Nginx) — before the cut over,
/// so a protection the preflight calls supported is carried over. Returns
/// `(domain, what could not be carried over)`.
pub async fn reapply_for_switch(db: &PgPool, paths: &PathsConfig) -> Result<Vec<(String, String)>, AppError> {
    let dirs = sqlx::query_as::<_, DirectoryPrivacy>("SELECT * FROM directory_privacy WHERE is_active ORDER BY domain_id, directory_path")
        .fetch_all(db)
        .await?;
    let mut lost = Vec::new();
    for dir in dirs {
        let domain = domains::get_domain(db, dir.domain_id).await?;
        let account = sqlx::query_as::<_, Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(dir.account_id)
            .fetch_one(db)
            .await?;
        let folder = normalize_directory_path(&dir.directory_path)?;
        if crate::services::webserver::is_miraserve() {
            if !is_site_root(&folder) {
                lost.push((domain.domain.clone(), format!("password-protected folder {folder}: MiraServe protects whole sites only")));
                continue;
            }
            if !crate::services::webserver::miraserve::uses().basic_auth {
                lost.push((domain.domain.clone(), "the whole-site password: the installed MiraServe does not take it".to_owned()));
                continue;
            }
        }
        let _guard = DIRECTORY_PRIVACY_LOCK.lock().await;
        if let Err(e) = sync_config(paths, &domain, &account, &dir).await {
            lost.push((domain.domain.clone(), format!("password protection of {folder}: {e}")));
        }
    }
    Ok(lost)
}

pub async fn list_protected_dirs(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<DirectoryPrivacy>, AppError> {
    Ok(sqlx::query_as::<_, DirectoryPrivacy>(
        "SELECT * FROM directory_privacy WHERE domain_id = $1 AND account_id = $2 ORDER BY directory_path",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_all(db)
    .await?)
}

pub async fn get_protected_dir(
    db: &PgPool,
    id: Uuid,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<DirectoryPrivacy, AppError> {
    sqlx::query_as::<_, DirectoryPrivacy>(
        "SELECT * FROM directory_privacy WHERE id = $1 AND domain_id = $2 AND account_id = $3",
    )
    .bind(id)
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

pub async fn create_protected_dir(
    db: &PgPool,
    paths: &PathsConfig,
    domain: &Domain,
    account: &Account,
    req: &CreateDirectoryPrivacyRequest,
) -> Result<DirectoryPrivacy, AppError> {
    allowed()?;
    let _guard = DIRECTORY_PRIVACY_LOCK.lock().await;
    validate_realm(&req.realm_name)?;
    let directory_path = normalize_directory_path(&req.directory_path)?;
    if crate::services::webserver::is_miraserve() && directory_path != "/" {
        return Err(AppError::Validation(crate::services::webserver::miraserve::PER_FOLDER.to_owned()));
    }
    let mut tx = db.begin().await?;
    let inserted = sqlx::query_as::<_, DirectoryPrivacy>(
        r#"INSERT INTO directory_privacy (account_id, domain_id, directory_path, realm_name)
           VALUES ($1, $2, $3, $4) RETURNING *"#,
    )
    .bind(domain.account_id)
    .bind(domain.id)
    .bind(&directory_path)
    .bind(&req.realm_name)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(dbe) if dbe.constraint() == Some("idx_dirprivacy_unique") => {
            AppError::Conflict("This directory is already protected".to_owned())
        }
        _ => AppError::Database(e),
    })?;
    if let Err(error) = sync_config(paths, domain, account, &inserted).await {
        if let Ok(context) = remove_config(paths, domain, account, &inserted).await {
            let _ = run_root("/usr/bin/rm", &["-f", "--", &context.credential_file]).await;
        }
        // No orphan credential folder when this was the domain's
        // first protected folder (the insert is rolled back with `tx`).
        let others: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM directory_privacy WHERE domain_id = $1")
            .bind(domain.id)
            .fetch_one(db)
            .await
            .unwrap_or(1);
        if others == 0 {
            let _ = run_root("/usr/bin/rm", &["-rf", "--", &format!("{AUTH_ROOT}/{}", domain.id.simple())]).await;
        }
        return Err(error);
    }
    if let Err(error) = tx.commit().await {
        if let Ok(context) = remove_config(paths, domain, account, &inserted).await {
            let _ = run_root("/usr/bin/rm", &["-f", "--", &context.credential_file]).await;
        }
        return Err(AppError::Database(error));
    }
    Ok(inserted)
}

pub async fn update_protected_dir(
    db: &PgPool,
    paths: &PathsConfig,
    domain: &Domain,
    account: &Account,
    id: Uuid,
    req: &UpdateDirectoryPrivacyRequest,
) -> Result<DirectoryPrivacy, AppError> {
    allowed()?;
    let _guard = DIRECTORY_PRIVACY_LOCK.lock().await;
    let existing = get_protected_dir(db, id, domain.id, domain.account_id).await?;
    let mut proposed = existing.clone();
    if let Some(realm) = &req.realm_name {
        validate_realm(realm)?;
        proposed.realm_name.clone_from(realm);
    }
    if let Some(active) = req.is_active {
        proposed.is_active = active;
    }
    sync_config(paths, domain, account, &proposed).await?;
    let result = sqlx::query_as::<_, DirectoryPrivacy>(
        r#"UPDATE directory_privacy SET realm_name = $1, is_active = $2, updated_at = NOW()
           WHERE id = $3 AND domain_id = $4 AND account_id = $5 RETURNING *"#,
    )
    .bind(&proposed.realm_name)
    .bind(proposed.is_active)
    .bind(id)
    .bind(domain.id)
    .bind(domain.account_id)
    .fetch_optional(db)
    .await;
    match result {
        Ok(Some(updated)) => Ok(updated),
        Ok(None) => {
            let _ = sync_config(paths, domain, account, &existing).await;
            Err(AppError::NotFound)
        }
        Err(error) => {
            let _ = sync_config(paths, domain, account, &existing).await;
            Err(AppError::Database(error))
        }
    }
}

pub async fn delete_protected_dir(
    db: &PgPool,
    paths: &PathsConfig,
    domain: &Domain,
    account: &Account,
    id: Uuid,
) -> Result<(), AppError> {
    let _guard = DIRECTORY_PRIVACY_LOCK.lock().await;
    let existing = get_protected_dir(db, id, domain.id, domain.account_id).await?;
    let context = remove_config(paths, domain, account, &existing).await?;
    let result = sqlx::query(
        "DELETE FROM directory_privacy WHERE id = $1 AND domain_id = $2 AND account_id = $3",
    )
    .bind(id)
    .bind(domain.id)
    .bind(domain.account_id)
    .execute(db)
    .await;
    match result {
        Ok(done) if done.rows_affected() == 1 => {}
        Ok(_) => {
            let _ = sync_config(paths, domain, account, &existing).await;
            return Err(AppError::NotFound);
        }
        Err(error) => {
            let _ = sync_config(paths, domain, account, &existing).await;
            return Err(AppError::Database(error));
        }
    }
    run_root("/usr/bin/rm", &["-f", "--", &context.credential_file]).await?;
    // The legacy copy is in the tenant's tree: removed as the tenant.
    remove_legacy_htpasswd(&context).await;
    // The domain's last protected folder: its credential folder in the
    // root-owned store goes too (every file in it belongs to one of this
    // domain's rows, so nothing else lives there).
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM directory_privacy WHERE domain_id = $1")
        .bind(domain.id)
        .fetch_one(db)
        .await
        .unwrap_or(1);
    if remaining == 0 && context.credential_dir.starts_with(&format!("{AUTH_ROOT}/")) {
        let _ = run_root("/usr/bin/rm", &["-rf", "--", &context.credential_dir]).await;
    }
    Ok(())
}

pub async fn list_users(db: &PgPool, dir_id: Uuid) -> Result<Vec<DirectoryPrivacyUser>, AppError> {
    Ok(sqlx::query_as::<_, DirectoryPrivacyUser>(
        "SELECT * FROM directory_privacy_users WHERE directory_privacy_id = $1 ORDER BY username",
    )
    .bind(dir_id)
    .fetch_all(db)
    .await?)
}

pub async fn add_user(
    db: &PgPool,
    paths: &PathsConfig,
    domain: &Domain,
    account: &Account,
    dir_id: Uuid,
    req: &AddDirectoryUserRequest,
) -> Result<DirectoryPrivacyUser, AppError> {
    allowed()?;
    let _guard = DIRECTORY_PRIVACY_LOCK.lock().await;
    validate_user_request(req)?;
    let dir = get_protected_dir(db, dir_id, domain.id, domain.account_id).await?;
    let context = resolve_context(paths, domain, account, &dir).await?;
    let mut tx = db.begin().await?;
    let user = sqlx::query_as::<_, DirectoryPrivacyUser>(
        r#"INSERT INTO directory_privacy_users (directory_privacy_id, username)
           VALUES ($1, $2) RETURNING *"#,
    )
    .bind(dir_id)
    .bind(&req.username)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(dbe) if dbe.constraint() == Some("idx_dpusers_unique") => {
            AppError::Conflict("This username already exists for this directory".to_owned())
        }
        _ => AppError::Database(e),
    })?;
    update_password_file(&context, &req.username, &req.password).await?;
    if let Err(error) = tx.commit().await {
        let _ = remove_password_entry(&context, &req.username).await;
        return Err(AppError::Database(error));
    }
    reload_users(&domain.domain, &context, dir.is_active && normalize_directory_path(&dir.directory_path).is_ok_and(|f| is_site_root(&f))).await?;
    Ok(user)
}

pub async fn remove_user(
    db: &PgPool,
    paths: &PathsConfig,
    domain: &Domain,
    account: &Account,
    dir_id: Uuid,
    user_id: Uuid,
) -> Result<(), AppError> {
    let _guard = DIRECTORY_PRIVACY_LOCK.lock().await;
    let dir = get_protected_dir(db, dir_id, domain.id, domain.account_id).await?;
    let context = resolve_context(paths, domain, account, &dir).await?;
    // The last user of a whole-site protection on MiraServe may go: the
    // site's users become the locked file (nobody gets in, as on Nginx),
    // never a copy that keeps the removed user's password.
    let mut tx = db.begin().await?;
    let user = sqlx::query_as::<_, DirectoryPrivacyUser>(
        "DELETE FROM directory_privacy_users WHERE id = $1 AND directory_privacy_id = $2 RETURNING *",
    )
    .bind(user_id)
    .bind(dir_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    remove_password_entry(&context, &user.username).await?;
    // The user goes from what the web server serves FIRST; the database row
    // only after that worked. When the
    // new file cannot be put in place, the site is locked (nobody gets in)
    // rather than left with the removed password, and the row stays.
    let whole_site = dir.is_active && normalize_directory_path(&dir.directory_path).is_ok_and(|f| is_site_root(&f));
    if let Err(e) = reload_users(&domain.domain, &context, whole_site).await {
        if whole_site && crate::services::webserver::is_miraserve() {
            if let Err(lock_err) = miraserve_lock_site(&domain.domain, &context).await {
                tracing::error!(domain = %domain.domain, error = %lock_err, "the protected site could not be locked after a failed user removal");
            }
        }
        return Err(e);
    }
    tx.commit().await?;
    Ok(())
}

/// The locked users file published and applied (no user can log in).
async fn miraserve_lock_site(domain: &str, context: &DirectoryContext) -> Result<(), AppError> {
    let locked = format!("{}/locked.htpasswd", context.credential_dir);
    tee_root(&locked, &locked_users_line()?).await?;
    run_root("/usr/bin/chown", &["root:www-data", "--", &locked]).await?;
    run_root("/usr/bin/chmod", &["0640", "--", &locked]).await?;
    miraserve_users(domain, Some(&locked)).await?;
    crate::services::webserver::miraserve::reload().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realms_cannot_carry_nginx_variables() {
        assert!(validate_realm("Members only").is_ok());
        // `$x` is expanded by Nginx inside "…": an undefined one fails the
        // global nginx -t.
        assert!(validate_realm("pay $undefined_var").is_err());
        assert!(validate_realm("a\\b").is_err());
    }

    #[test]
    fn directory_path_normalization_is_component_aware() {
        assert_eq!(normalize_directory_path("/").unwrap(), "/");
        assert_eq!(
            normalize_directory_path("/admin/api/").unwrap(),
            "admin/api"
        );
        assert!(normalize_directory_path("../private").is_err());
        assert!(normalize_directory_path("admin/../../private").is_err());
        assert!(normalize_directory_path("admin space").is_err());
        assert!(normalize_directory_path("admin\nlocation / {}").is_err());
    }
}

