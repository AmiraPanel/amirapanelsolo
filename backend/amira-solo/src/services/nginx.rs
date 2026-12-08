//! Nginx + PHP-FPM configuration management.
//!
//! Replaces the OLS (OpenLiteSpeed) service from Amira Pro with Nginx
//! server block management. All file operations on Nginx config directories
//! use sudo because the config files are owned by root.
//!
//! These functions are also the panel's web server interface: with
//! `[web] server = "miraserve"` (the staging variant) each one hands over to
//! `services::webserver::miraserve` in its first lines and nothing below
//! runs. With Nginx — the default — those lines are a no-op.

use std::io::Write;
use std::path::Path;

use sqlx::PgPool;

use crate::config::PathsConfig;
use crate::error::AppError;

/// Nginx releases with the HTTP/2 memory-corruption fixes (CVE-2026-123007,
/// CVE-2026-123633, "NGINX2Shell"): 1.30.7+ on the stable branch, 1.31.9+ on
/// mainline.
fn nginx_version_has_http2_fix(version: &str) -> bool {
    let mut parts = version.trim().split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let (major, minor, patch) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    match (major, minor) {
        (1, 30) => patch >= 7,
        (1, 31) => patch >= 9,
        (1, m) => m >= 32,
        (m, _) => m >= 2,
    }
}

/// `" http2"` for `listen … ssl` lines when the installed Nginx is safe to
/// serve HTTP/2, `""` when it is not. A distribution package keeps its old
/// version number when the fix is backported, so the package changelog is
/// checked too. Unknown means off: sites stay reachable over HTTP/1.1.
pub fn http2_listen_flag() -> &'static str {
    let version = std::process::Command::new("nginx")
        .arg("-v")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
        .and_then(|s| s.split("nginx/").nth(1).map(|v| v.split_whitespace().next().unwrap_or("").to_owned()));
    if version.as_deref().is_some_and(nginx_version_has_http2_fix) {
        return " http2";
    }
    let backported = ["/usr/share/doc/nginx/changelog.Debian.gz", "/usr/share/doc/nginx-common/changelog.Debian.gz"]
        .iter()
        .any(|f| {
            std::process::Command::new("zgrep")
                .args(["-qs", "CVE-2026-123007", f])
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        });
    if backported { " http2" } else { "" }
}

/// All supported PHP-FPM versions.
pub const PHP_VERSIONS: &[&str] = &["8.1", "8.2", "8.3", "8.4"];
static NGINX_ACCOUNT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const ACCOUNT_SUSPEND_MARKER: &str = "# AMIRA ACCOUNT SUSPENDED";

/// Returns true if the given PHP version is actually installed, i.e. its
/// PHP-FPM `pool.d` directory exists. A domain must never be pointed at an
/// uninstalled version: `create_php_fpm_pool` would silently skip pool
/// creation and nginx's `fastcgi_pass` would hit a nonexistent socket → a
/// permanent 502 with no recourse from the UI.
pub fn is_php_version_installed(version: &str) -> bool {
    std::path::Path::new(&format!("/etc/php/{version}/fpm/pool.d")).is_dir()
}

/// Validate that a domain/username is safe to embed in Nginx config files.
/// Prevents config injection by rejecting anything with special characters.
fn validate_config_safe(value: &str, label: &str) -> Result<(), AppError> {
    let re = regex_lite::Regex::new(r"^[a-zA-Z0-9._-]+$").unwrap();
    if !re.is_match(value) {
        return Err(AppError::Validation(format!(
            "{label} contains characters not safe for config embedding"
        )));
    }
    Ok(())
}

/// A document root that is safe to write into a server block: absolute, only
/// plain path characters, no `..` segment.
///
/// This is the ONE docroot check: every path that ends up after `root` in a
/// generated server block goes through it (domain create/update, the PHP
/// tools' document-root switch, and `regenerate_server_block` itself as the
/// last line of defence). `;`, `{`, `}`, `#`, quotes, `$`, `\`, backticks,
/// whitespace and control characters would let a path end the `root`
/// directive and add its own (`/x; location / { alias /; }`).
pub(crate) fn validate_docroot_safe(value: &str) -> Result<(), AppError> {
    let re = regex_lite::Regex::new(r"^/[a-zA-Z0-9._/-]+$").unwrap();
    if !re.is_match(value) || value.split('/').any(|seg| seg == "..") {
        return Err(AppError::Validation(format!(
            "Document root {value:?} is not allowed: use an absolute path made of letters, \
             digits, '.', '_', '-' and '/' only (no spaces, quotes, ';', '{{', '}}', '#', '$' or '..')"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Path validation for privileged file operations
// ---------------------------------------------------------------------------

/// Allowed directory prefixes for privileged write/delete operations.
///
/// Any path passed to `sudo_write_config` or `sudo_rm` must start with one of
/// these prefixes, so a path parameter can never name a system file outside
/// them.
const ALLOWED_WRITE_PREFIXES: &[&str] = &[
    "/etc/nginx/",
    "/etc/php/",
    "/etc/modsecurity/",
    "/run/php/",
    "/opt/amira-solo/",
    "/var/cache/nginx/",
];

/// Validate that a path is within the set of allowed directories.
///
/// Rejects paths containing `..` components (to prevent traversal) and paths
/// that do not start with one of [`ALLOWED_WRITE_PREFIXES`].
fn validate_write_path(path: &std::path::Path) -> Result<(), AppError> {
    let path_str = path
        .to_str()
        .ok_or_else(|| AppError::Validation("path contains invalid UTF-8".into()))?;

    // Reject traversal sequences before checking prefixes.
    if path_str.contains("..") {
        return Err(AppError::Validation("path must not contain '..'".into()));
    }

    if !ALLOWED_WRITE_PREFIXES
        .iter()
        .any(|prefix| path_str.starts_with(prefix))
    {
        return Err(AppError::Validation(format!(
            "write not allowed to path: {path_str}"
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Low-level sudo helpers
// ---------------------------------------------------------------------------

/// Write content to a privileged path via sudo (write to temp file, then sudo cp).
///
/// The destination path must fall within one of the allowed directory prefixes
/// (e.g. `/etc/nginx/`, `/etc/php/`, `/opt/amira-solo/`). Paths containing
/// `..` are rejected.
pub async fn sudo_write_config(dest: &str, content: &str) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() && dest.starts_with("/etc/nginx/") {
        return Err(crate::services::webserver::unsupported("custom_config"));
    }
    validate_write_path(std::path::Path::new(dest))?;
    sudo_write(dest, content).await
}

/// Read a privileged file via sudo cat.
pub async fn sudo_read_config(path: &str) -> Result<String, AppError> {
    if crate::services::webserver::is_miraserve() && path.starts_with("/etc/nginx/") {
        return Err(AppError::NotFoundMsg("There is no Nginx configuration on the MiraServe variant".to_owned()));
    }
    sudo_read(path).await
}

/// Read a file of the Nginx tree as root whichever web server the panel
/// drives: for the switch's check of the files Nginx would load (pre-check,
/// conversion and rewrite-snippets), which reads leftover Nginx files on
/// purpose. [`sudo_read_config`] refuses /etc/nginx on MiraServe, and the
/// conversion runs as MiraServe and must read the same files its pre-check
/// read (a 0600 snippet, for one). Only below /etc/nginx/,
/// never with a `..` or `.` part.
pub async fn sudo_read_nginx_tree(path: &str) -> Result<String, AppError> {
    if !nginx_tree_path(path) {
        return Err(AppError::Validation(format!("not a file of the Nginx tree: {path}")));
    }
    sudo_read(path).await
}

/// Whether `path` is below /etc/nginx/ with no `..` or `.` part. Pure.
fn nginx_tree_path(path: &str) -> bool {
    path.strip_prefix("/etc/nginx/").is_some_and(|rest| !rest.is_empty() && rest.split('/').all(|c| !c.is_empty() && c != ".." && c != "."))
}

/// The panel database, for the site context of a configuration write.
static WRITE_DB: std::sync::OnceLock<sqlx::PgPool> = std::sync::OnceLock::new();

/// Remember the database (startup) so writes of a site's files can name
/// the site's account, ports and id to the root helper.
pub fn remember_db(db: &sqlx::PgPool) {
    let _ = WRITE_DB.set(db.clone());
}

/// The site a configuration path belongs to: `sites-available/<d>.conf`
/// (and its suspend backup / quarantine marker) or `amira.d/<d>/...`; not the
/// panel's own vhosts or the terminal proxies.
pub(crate) fn site_of_config_path(dest: &str) -> Option<&str> {
    // MiraServe variant: a site's PHP settings file
    // (/etc/php/X.Y/fpm/conf.d/90-amira-site-<domain>.ini).
    if let Some(rest) = dest.strip_prefix("/etc/php/") {
        let name = rest.split_once("/fpm/conf.d/90-amira-site-")?.1.strip_suffix(".ini")?;
        return (!name.is_empty() && !name.contains('/')).then_some(name);
    }
    if let Some(rest) = dest.strip_prefix("/etc/nginx/sites-available/") {
        let name = rest
            .strip_suffix(".conf.presuspend")
            .or_else(|| rest.strip_suffix(".conf.quarantined"))
            .or_else(|| rest.strip_suffix(".conf"))?;
        if name.starts_with("amira-solo-") || name.starts_with("amira-acme-") || name == "webmail" {
            return None;
        }
        return Some(name);
    }
    let rest = dest.strip_prefix("/etc/nginx/amira.d/")?;
    let (domain, _) = rest.split_once('/')?;
    (domain != "terminal").then_some(domain)
}

/// (account, loopback ports it owns, site id) for the root helper's
/// `config-put`, from the database; "-" where there is none (the helper
/// never guesses whose file it is from the content).
pub(crate) async fn write_context(dest: &str) -> (String, String, String) {
    let none = || ("-".to_owned(), "-".to_owned(), "-".to_owned());
    let Some(domain) = site_of_config_path(dest) else {
        return none();
    };
    let Some(db) = WRITE_DB.get() else {
        // A process that writes site files without remember_db (the
        // switch's `webserver convert` must call it): the helper refuses
        // every site file.
        tracing::error!(dest, "a site's file is written without the panel database (remember_db): the root helper will refuse it");
        return none();
    };
    let row: Option<(uuid::Uuid, Option<String>, uuid::Uuid)> = sqlx::query_as(
        "SELECT d.id, a.system_username, a.id FROM domains d JOIN accounts a ON a.id = d.account_id WHERE d.domain = $1",
    )
    .bind(domain)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some((site_id, Some(user), account_id)) = row else {
        return none();
    };
    // The site's own ports first, then the account's others, each in port
    // order, so a list cut at its limit always holds the site's own port
    // (the helper refuses a site's file whose port is not in the list —
    // its suspension too).
    let rows: Vec<(i32, bool)> = sqlx::query_as(
        "SELECT port, bool_or(own) FROM ( \
           SELECT port, domain_id IS NOT DISTINCT FROM $2 AS own FROM apps WHERE account_id = $1 AND port IS NOT NULL AND status IS DISTINCT FROM 'deleted' \
           UNION ALL SELECT port, domain_id IS NOT DISTINCT FROM $2 FROM docker_containers WHERE account_id = $1 AND port IS NOT NULL AND status IS DISTINCT FROM 'deleted' \
           UNION ALL SELECT unnest(host_ports), domain_id IS NOT DISTINCT FROM $2 FROM compose_stacks WHERE account_id = $1) p \
         GROUP BY port ORDER BY bool_or(own) DESC, port",
    )
    .bind(account_id)
    .bind(site_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    // A site sent to a local app (services::local_proxy) names that port,
    // first. Its own query: a database without the table keeps the others.
    let mut ports = crate::services::local_proxy::ports_for_site_file(db, site_id, domain).await;
    ports.extend(rows.into_iter().map(|(p, _)| p));
    (user, ports_arg(&ports), site_id.simple().to_string())
}

/// The ports argument: comma list (at most 200, in the given order, each
/// once), or "-".
pub(crate) fn ports_arg(ports: &[i32]) -> String {
    let mut list: Vec<String> = Vec::new();
    for p in ports.iter().filter(|p| (1..=65535).contains(*p)) {
        let p = p.to_string();
        if list.len() < 200 && !list.contains(&p) {
            list.push(p);
        }
    }
    if list.is_empty() { "-".to_owned() } else { list.join(",") }
}

/// `rootfs config-put <dest> <account> <ports> <site id>` with the content on
/// stdin: root daemons' configuration (nginx, PHP pools, ModSecurity).
async fn config_put(dest: &str, content: &str) -> Result<(), AppError> {
    let (account, ports, site) = write_context(dest).await;
    config_put_as(dest, content, &account, &ports, &site).await
}

pub(crate) async fn config_put_as(dest: &str, content: &str, account: &str, ports: &str, site: &str) -> Result<(), AppError> {
    use tokio::io::AsyncWriteExt;
    let mut child = crate::sudo::Sudo::new()
        .args(["config-put", dest, account, ports, site])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("could not write {dest}: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(content.as_bytes())
            .await
            .map_err(|e| AppError::SystemCommand(format!("could not write {dest}: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("could not write {dest}: {e}")))?;
    if !out.status.success() {
        return Err(AppError::Io(format!("writing {dest} failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(())
}

async fn sudo_write(dest: &str, content: &str) -> Result<(), AppError> {
    if dest.starts_with("/etc/") {
        return config_put(dest, content).await;
    }
    let mut temp = tempfile::Builder::new()
        .prefix("amira-nginx-")
        .tempfile_in("/tmp")
        .map_err(|e| AppError::Io(format!("failed to create Nginx temporary file: {e}")))?;
    temp.write_all(content.as_bytes())
        .and_then(|_| temp.flush())
        .map_err(|e| AppError::Io(format!("failed to write Nginx temporary file: {e}")))?;
    let tmp = temp
        .path()
        .to_str()
        .ok_or_else(|| AppError::Io("Nginx temporary path is not valid UTF-8".to_owned()))?;

    let output = crate::sudo::Sudo::new()
        .args(["cp", "--", tmp, dest])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo cp failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Io(format!("sudo cp to {dest} failed: {stderr}")));
    }
    Ok(())
}

pub(crate) async fn sudo_read(path: &str) -> Result<String, AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["cat", "--", path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo cat failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Io(format!("failed to read {path}: {stderr}")));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

pub(crate) async fn sudo_mkdir(path: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["mkdir", "-p", "--", path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo mkdir failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Io(format!(
            "failed to create dir {path}: {stderr}"
        )));
    }
    Ok(())
}

pub(crate) async fn sudo_rmdir(path: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["rm", "-rf", "--", path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo rm failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Io(format!(
            "failed to remove dir {path}: {stderr}"
        )));
    }
    Ok(())
}

pub(crate) async fn sudo_rm(path: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["rm", "-f", "--", path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo rm failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Io(format!(
            "failed to remove file {path}: {stderr}"
        )));
    }
    Ok(())
}

async fn sudo_ln(target: &str, link: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["ln", "-sf", "--", target, link])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo ln failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Io(format!("sudo ln -sf failed: {stderr}")));
    }
    Ok(())
}

async fn sudo_chown(owner: &str, path: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["chown", owner, "--", path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sudo chown failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::Io(format!("sudo chown failed: {stderr}")));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Server block generation
// ---------------------------------------------------------------------------

/// Generate the HTTP-only server block for a domain.
/// The `disable_symlinks` line of a site: checked from the account's home
/// (`/home/<user>`, a directory the tenant cannot replace because `/home` is
/// root's), so every component below it — `public_html`, the site folder,
/// the document root itself — must not be a link to something the tenant
/// does not own. A document root outside that home is checked from `/`.
pub(crate) fn symlink_guard(docroot: &str, username: &str) -> String {
    let home = format!("/home/{username}");
    let under_home = docroot.strip_prefix(&home).is_some_and(|r| r.starts_with('/'));
    if under_home && crate::services::system_user::validate_username(username).is_ok() {
        format!("disable_symlinks if_not_owner from={home};")
    } else {
        "disable_symlinks if_not_owner;".to_owned()
    }
}

/// The port-80 server of a site with a certificate: the ACME challenge
/// folder, and a 301 to HTTPS for everything else. A files site and a site
/// sent to a local app (services::local_proxy) both use it, so turning the
/// proxy on and off keeps the redirect exactly as it was.
fn http_redirect_server(domain: &str, acme_challenge_dir: &str) -> String {
    format!(
        r#"server {{
    listen 80;
    listen [::]:80;
    server_name {domain} www.{domain};
    server_tokens off;

    # ACME HTTP-01 challenge (must stay on port 80 for renewals)
    location /.well-known/acme-challenge/ {{
        auth_basic off;
        alias {acme_challenge_dir}/;
        try_files $uri =404;
    }}

    # Everything else redirects to HTTPS
    location / {{
        return 301 https://$host$request_uri;
    }}
}}
"#
    )
}

fn generate_http_server_block(
    domain: &str,
    docroot: &str,
    username: &str,
    php_version: &str,
    snippets_dir: &str,
    acme_challenge_dir: &str,
    php_value_params: &str,
    redirect_to_https: bool,
) -> String {
    // When SSL is active, port 80 only answers ACME challenges and 301s
    // everything else to HTTPS — the app is never served in plaintext.
    if redirect_to_https {
        return format!("# Managed by Amira Solo — do not edit manually\n{}", http_redirect_server(domain, acme_challenge_dir));
    }
    let symlink_guard = symlink_guard(docroot, username);

    format!(
        r#"# Managed by Amira Solo — do not edit manually
server {{
    listen 80;
    listen [::]:80;
    server_name {domain} www.{domain};
    # WAF Host guard first: before every snippet.
    include {snippets_dir}/{domain}/amira-waf-host*.inc;
    server_tokens off;

    root {docroot};
    index index.php index.html index.htm;
    # A symlink in the site is followed only when it and its target have the
    # same owner: no www-data, root or panel file (WAF log, .htpasswd, cache)
    # through a link a site planted. Checked from the account's home, so the
    # document root itself is checked too.
    {symlink_guard}

    # Security headers
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options SAMEORIGIN always;

    # ACME HTTP-01 challenge
    location /.well-known/acme-challenge/ {{
        auth_basic off;
        alias {acme_challenge_dir}/;
        try_files $uri =404;
    }}

    # No PHP from WordPress uploads (a planted web shell) — before the PHP location
    location ~* /wp-content/uploads/.*\.(?:php\d*|phtml|phar|pht|phps)$ {{
        deny all;
    }}

    # PHP processing via PHP-FPM
    location ~ \.php$ {{
        try_files $uri =404;
        fastcgi_pass unix:/run/php/php{php_version}-fpm-{username}.sock;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param HTTPS $amira_https if_not_empty;
        fastcgi_param REQUEST_SCHEME $amira_scheme;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param DOCUMENT_ROOT $document_root;
{php_value_params}    }}

    # Deny access to hidden files (except .well-known)
    location ~ /\.(?!well-known) {{
        deny all;
    }}

    # Per-domain include snippets
    include {snippets_dir}/{domain}/*.conf;

    # Logging
    access_log /var/log/nginx/{domain}.access.log amira;
    error_log /var/log/nginx/{domain}.error.log warn;
}}
"#,
        domain = domain,
        docroot = docroot,
        php_version = php_version,
        username = username,
        snippets_dir = snippets_dir,
        acme_challenge_dir = acme_challenge_dir,
        php_value_params = php_value_params,
    )
}

/// Generate the HTTPS server block for a domain (appended after the HTTP block).
fn generate_ssl_server_block(
    domain: &str,
    docroot: &str,
    username: &str,
    php_version: &str,
    ssl_cert: &str,
    ssl_key: &str,
    snippets_dir: &str,
    php_value_params: &str,
) -> String {
    let symlink_guard = symlink_guard(docroot, username);
    format!(
        r#"
server {{
    listen 443 ssl{h2};
    listen [::]:443 ssl{h2};
    server_name {domain} www.{domain};
    # WAF Host guard first: before every snippet.
    include {snippets_dir}/{domain}/amira-waf-host*.inc;

    root {docroot};
    index index.php index.html index.htm;
    # A symlink in the site is followed only when it and its target have the
    # same owner: no www-data, root or panel file (WAF log, .htpasswd, cache)
    # through a link a site planted. Checked from the account's home, so the
    # document root itself is checked too.
    {symlink_guard}

    ssl_certificate {ssl_cert};
    ssl_certificate_key {ssl_key};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;
    server_tokens off;

    # Security headers
    add_header Strict-Transport-Security "max-age=63072000" always;
    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options SAMEORIGIN always;

    # No PHP from WordPress uploads (a planted web shell) — before the PHP location
    location ~* /wp-content/uploads/.*\.(?:php\d*|phtml|phar|pht|phps)$ {{
        deny all;
    }}

    # PHP processing via PHP-FPM
    location ~ \.php$ {{
        try_files $uri =404;
        fastcgi_pass unix:/run/php/php{php_version}-fpm-{username}.sock;
        fastcgi_index index.php;
        include fastcgi_params;
        fastcgi_param HTTPS $amira_https if_not_empty;
        fastcgi_param REQUEST_SCHEME $amira_scheme;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param DOCUMENT_ROOT $document_root;
{php_value_params}    }}

    # Deny access to hidden files (except .well-known)
    location ~ /\.(?!well-known) {{
        deny all;
    }}

    # Per-domain include snippets
    include {snippets_dir}/{domain}/*.conf;

    # Logging
    access_log /var/log/nginx/{domain}.access.log amira;
    error_log /var/log/nginx/{domain}.error.log warn;
}}
"#,
        h2 = http2_listen_flag(),
        domain = domain,
        docroot = docroot,
        php_version = php_version,
        username = username,
        ssl_cert = ssl_cert,
        ssl_key = ssl_key,
        snippets_dir = snippets_dir,
        php_value_params = php_value_params,
    )
}

/// Generate a reverse proxy server block for a Node.js/Python app on a given port.
/// Where a reverse-proxy site sends its requests: `127.0.0.1:<port>` (an
/// app of the site) or the name of a load balancer's `upstream` block.
fn proxy_target_for_port(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

/// The `proxy_pass http://<target>;` of an existing reverse-proxy block:
/// `127.0.0.1:<port>` or an upstream name (`[A-Za-z0-9_-]`).
fn extract_proxy_target(config: &str) -> Option<String> {
    config.lines().find_map(|line| {
        let target = line.trim().strip_prefix("proxy_pass http://")?.strip_suffix(';')?;
        if let Some(port) = target.strip_prefix("127.0.0.1:") {
            return port.parse::<u16>().ok().map(proxy_target_for_port);
        }
        (!target.is_empty() && target.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .then(|| target.to_owned())
    })
}

/// `redirect_http`: with a certificate, port 80 answers only the ACME
/// challenge and redirects the rest to HTTPS ([`http_redirect_server`]), as
/// the files site does. Only a site sent to a local app asks for it
/// ([`keeps_https_redirect`]); an app's proxy serves port 80 too.
pub(crate) fn generate_proxy_server_block(
    domain: &str,
    upstream_target: &str,
    snippets_dir: &str,
    acme_challenge_dir: &str,
    ssl_cert: Option<&str>,
    ssl_key: Option<&str>,
    redirect_http: bool,
) -> String {
    let mut config = if redirect_http && ssl_cert.is_some() && ssl_key.is_some() {
        format!("# Managed by Amira Solo — reverse proxy\n{}", http_redirect_server(domain, acme_challenge_dir))
    } else {
        format!(
        r#"# Managed by Amira Solo — reverse proxy
server {{
    listen 80;
    listen [::]:80;
    server_name {domain} www.{domain};
    # WAF Host guard first: before every snippet.
    include {snippets_dir}/{domain}/amira-waf-host*.inc;

    # ACME HTTP-01 challenge
    location /.well-known/acme-challenge/ {{
        alias {acme_challenge_dir}/;
        try_files $uri =404;
    }}

    location / {{
        proxy_pass http://{upstream_target};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $amira_scheme;
        proxy_read_timeout 86400;
    }}

    include {snippets_dir}/{domain}/*.conf;

    access_log /var/log/nginx/{domain}.access.log amira;
    error_log /var/log/nginx/{domain}.error.log warn;
}}
"#,
        domain = domain,
        upstream_target = upstream_target,
        snippets_dir = snippets_dir,
        acme_challenge_dir = acme_challenge_dir,
        )
    };

    if let (Some(cert), Some(key)) = (ssl_cert, ssl_key) {
        config.push_str(&format!(
            r#"
server {{
    listen 443 ssl{h2};
    listen [::]:443 ssl{h2};
    server_name {domain} www.{domain};
    # WAF Host guard first: before every snippet.
    include {snippets_dir}/{domain}/amira-waf-host*.inc;

    ssl_certificate {cert};
    ssl_certificate_key {key};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;
    ssl_session_tickets off;

    add_header Strict-Transport-Security "max-age=63072000" always;

    location / {{
        proxy_pass http://{upstream_target};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $amira_scheme;
        proxy_read_timeout 86400;
    }}

    include {snippets_dir}/{domain}/*.conf;

    access_log /var/log/nginx/{domain}.access.log amira;
    error_log /var/log/nginx/{domain}.error.log warn;
}}
"#,
            h2 = http2_listen_flag(),
            domain = domain,
            upstream_target = upstream_target,
            cert = cert,
            key = key,
            snippets_dir = snippets_dir,
        ));
    }

    config
}

// ---------------------------------------------------------------------------
// Public API — matches OLS function signatures for easy migration
// ---------------------------------------------------------------------------

/// Path of the domain's PHP include: the body of its PHP location, for
/// locations that must hand PHP to the domain's FPM pool themselves.
///
/// A password-protected folder is a `location ^~ /dir/`, which stops the
/// server's `\.php$` location from matching inside it — PHP files there were
/// sent as plain text (source disclosure). The protected location now nests
/// its own PHP location that includes this file. It ends in `.inc`, so the
/// `*.conf` include of the snippets directory doesn't pick it up.
pub fn php_fastcgi_include_path(paths: &PathsConfig, domain: &str) -> String {
    format!("{}/{domain}/php-fastcgi.inc", paths.nginx_snippets_dir)
}

/// Body of a PHP location for this domain (same as the server block's).
pub(crate) fn php_fastcgi_body(username: &str, php_version: &str, php_value_params: &str) -> String {
    format!(
        "# Managed by Amira Solo — PHP handling for this domain's protected folders\n\
         try_files $uri =404;\n\
         fastcgi_pass unix:/run/php/php{php_version}-fpm-{username}.sock;\n\
         fastcgi_index index.php;\n\
         include fastcgi_params;\n\
         fastcgi_param HTTPS $amira_https if_not_empty;\n\
         fastcgi_param REQUEST_SCHEME $amira_scheme;\n\
         fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n\
         fastcgi_param DOCUMENT_ROOT $document_root;\n\
         {}\n",
        php_value_params.trim()
    )
}

/// Write the domain's PHP include. `php_value_params` `None` keeps the
/// PHP settings found in the domain's current server block.
pub async fn write_php_fastcgi_include(
    paths: &PathsConfig,
    domain: &str,
    username: &str,
    php_version: &str,
    php_value_params: Option<&str>,
) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return Ok(());
    }
    // Templates use $amira_https/$amira_scheme (FORWARDED_PROTO_CONF).
    ensure_forwarded_proto_conf().await?;
    validate_config_safe(domain, "Domain name")?;
    validate_config_safe(username, "Username")?;
    validate_config_safe(php_version, "PHP version")?;
    let params = match php_value_params {
        Some(p) => p.to_owned(),
        None => {
            let available_path = format!("{}/{domain}.conf", paths.nginx_sites_available);
            extract_php_value_block(&sudo_read(&available_path).await.unwrap_or_default())
        }
    };
    sudo_mkdir(&format!("{}/{domain}", paths.nginx_snippets_dir)).await?;
    sudo_write(
        &php_fastcgi_include_path(paths, domain),
        &php_fastcgi_body(username, php_version, &params),
    )
    .await
}

/// Create a new Nginx server block for a domain.
///
/// This creates the config file in `sites-available`, the snippets directory,
/// `/etc/nginx/conf.d/amira-forwarded-proto.conf`: the scheme the visitor
/// used, for sites behind Cloudflare (proxied DNS or the Tunnel).
///
/// Cloudflare serves HTTPS to the visitor and reaches the site over plain
/// HTTP (always through the Tunnel until the site has a certificate, and with
/// "Flexible" SSL). PHP then saw `HTTPS` unset, so WordPress built `http://`
/// links (mixed content, unstyled pages) and `FORCE_SSL_ADMIN` sent
/// wp-login.php/wp-admin into an endless redirect to itself.
///
/// `X-Forwarded-Proto` is believed only from a trusted proxy, i.e. when the
/// real-IP module replaced the visitor address (`amira-real-ip.conf` lists
/// the trusted networks: Cloudflare's ranges, and loopback while a tunnel
/// exists). A request sent straight to the server keeps `$https`/`$scheme`,
/// whatever headers it carries. Site templates use `$amira_https` and
/// `$amira_scheme`, so this file must exist before any of them is loaded:
/// [`ensure_forwarded_proto_conf`] writes it at boot and before writing a
/// server block, and installer/solo/upgrade.sh writes the same text.
pub const FORWARDED_PROTO_CONF_PATH: &str = "/etc/nginx/conf.d/amira-forwarded-proto.conf";
pub const FORWARDED_PROTO_CONF: &str = r#"# Amira Solo — the scheme visitors used, behind Cloudflare (proxied DNS and Tunnel).
# Managed by Amira Solo (services/nginx.rs, installer/solo/upgrade.sh); rewritten at every panel start.
# X-Forwarded-Proto is believed only when real_ip replaced the address, i.e. the
# request came from a network amira-real-ip.conf trusts.
map "$remote_addr|$realip_remote_addr" $amira_via_trusted_proxy {
    default 1;
    "~^([^|]*)\|\1$" 0;
}
map "$amira_via_trusted_proxy:$http_x_forwarded_proto" $amira_https {
    default $https;
    "1:https" on;
}
map "$amira_via_trusted_proxy:$http_x_forwarded_proto" $amira_scheme {
    default $scheme;
    "1:https" https;
}
"#;

/// Write [`FORWARDED_PROTO_CONF`] when it is missing or different, and
/// reload nginx in that case. Returns whether it was written.
pub async fn ensure_forwarded_proto_conf() -> Result<bool, AppError> {
    if crate::services::webserver::is_miraserve() {
        return Ok(false);
    }
    if sudo_read(FORWARDED_PROTO_CONF_PATH).await.is_ok_and(|c| c == FORWARDED_PROTO_CONF) {
        return Ok(false);
    }
    sudo_write(FORWARDED_PROTO_CONF_PATH, FORWARDED_PROTO_CONF).await?;
    tracing::info!(path = FORWARDED_PROTO_CONF_PATH, "nginx: forwarded-proto maps written");
    Ok(true)
}

/// `/etc/nginx/conf.d/amira-log-format.conf`: the `amira` access log format
/// of the built-in website analytics — the Combined
/// format plus the response time at the end, so tools that read Combined
/// still work. Site server blocks log with it; [`ensure_log_format_conf`]
/// writes it before any server block is written and at every panel start
/// ([`heal_access_log_format`]), and installer/solo/lib/nginx.sh writes the
/// same text (a unit test keeps them equal). It also sets `log_not_found
/// off` at http level (upgrade.sh `nginx_log_not_found_step` brings it to
/// existing servers; the panel's start does too).
pub const LOG_FORMAT_CONF_PATH: &str = "/etc/nginx/conf.d/amira-log-format.conf";

/// The log format part of [`LOG_FORMAT_CONF`] (also the whole file on a
/// server whose http context already sets `log_not_found` itself).
macro_rules! log_format_base {
    () => {
        r#"# Amira Solo — access log format for the built-in website analytics.
# Managed by Amira Solo (services/nginx.rs, installer/solo/lib/nginx.sh); rewritten at every panel start.
# The Combined format plus the response time (seconds), so tools that read Combined still work.
log_format amira '$remote_addr - $remote_user [$time_local] "$request" '
                 '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
                 'rt=$request_time';
"#
    };
}
macro_rules! log_not_found_part {
    () => {
        r#"# A request for a file that does not exist is a 404 in the access log only:
# no "open() ... failed (2: No such file or directory)" error line per request
# (4.3 GB of error log in two minutes under a scanner). Every server block
# inherits it, the panel's too.
log_not_found off;
"#
    };
}
/// [`LOG_FORMAT_CONF`] without `log_not_found off` (nginx refuses a second
/// one in the same context: "directive is duplicate").
pub const LOG_FORMAT_CONF_BASE: &str = log_format_base!();
pub const LOG_FORMAT_CONF: &str = concat!(log_format_base!(), log_not_found_part!());

/// Whether `text` sets `log_not_found` in nginx's http context: inside
/// `http { }` when `whole_file` (nginx.conf), at the top level otherwise (a
/// conf.d file, included inside http). nginx's tokens: comments, quoted
/// words; a word inside a `map`/`types` block is not a directive here.
fn sets_log_not_found_in_http(text: &str, whole_file: bool) -> bool {
    let b = text.as_bytes();
    let (mut stack, mut words): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'{' => {
                stack.push(words.first().cloned().unwrap_or_default());
                words.clear();
                i += 1;
            }
            b'}' => {
                stack.pop();
                words.clear();
                i += 1;
            }
            b';' => {
                let in_http = if whole_file { stack.len() == 1 && stack[0] == "http" } else { stack.is_empty() };
                if in_http && words.first().map(String::as_str) == Some("log_not_found") {
                    return true;
                }
                words.clear();
                i += 1;
            }
            q @ (b'"' | b'\'') => {
                i += 1;
                let from = i;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                words.push(String::from_utf8_lossy(&b[from..i.min(b.len())]).into_owned());
                i += 1;
            }
            _ => {
                let from = i;
                while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{') {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                words.push(String::from_utf8_lossy(&b[from..i.min(b.len())]).into_owned());
            }
        }
    }
    false
}

/// Whether the server's own configuration already sets `log_not_found` in
/// the http context (nginx.conf's http block, another conf.d file): then
/// ours would be a duplicate and nginx would refuse every file.
async fn http_sets_log_not_found_elsewhere(nginx_dir: &str) -> bool {
    if tokio::fs::read_to_string(format!("{nginx_dir}/nginx.conf")).await.is_ok_and(|t| sets_log_not_found_in_http(&t, true)) {
        return true;
    }
    let Ok(mut dir) = tokio::fs::read_dir(format!("{nginx_dir}/conf.d")).await else { return false };
    let ours = std::path::Path::new(LOG_FORMAT_CONF_PATH).file_name().map(std::ffi::OsStr::to_os_string);
    while let Ok(Some(entry)) = dir.next_entry().await {
        let name = entry.file_name();
        if Some(&name) == ours.as_ref() || !name.to_string_lossy().ends_with(".conf") {
            continue;
        }
        if tokio::fs::read_to_string(entry.path()).await.is_ok_and(|t| sets_log_not_found_in_http(&t, false)) {
            return true;
        }
    }
    false
}

/// What [`ensure_log_format_conf`] did: `None` nothing; `Some(previous)`
/// written, `previous` the file's former text (None: there was none).
pub type LogFormatWrite = Option<Option<String>>;

/// Put the log format file back as it was (never just delete one that was there).
async fn restore_log_format(previous: Option<&str>) {
    let done = match previous {
        Some(text) => sudo_write(LOG_FORMAT_CONF_PATH, text).await,
        None => sudo_rm(LOG_FORMAT_CONF_PATH).await,
    };
    if let Err(e) = done {
        tracing::error!(path = LOG_FORMAT_CONF_PATH, error = %e, "nginx: the previous log format file could not be put back");
    }
}

/// Write [`LOG_FORMAT_CONF`] when it is missing or different — without its
/// `log_not_found off` when the http context sets one already. Outside a
/// switch (write-only), a configuration that passed `nginx -t` before must
/// pass it after: else the file without `log_not_found` is tried (a
/// duplicate we could not see, through an include), and else the previous
/// file goes back and the error is returned. The caller reloads nginx (and
/// on a failed reload calls [`restore_log_format`] with what this returned).
pub async fn ensure_log_format_conf() -> Result<LogFormatWrite, AppError> {
    if crate::services::webserver::is_miraserve() {
        return Ok(None);
    }
    let previous = sudo_read(LOG_FORMAT_CONF_PATH).await.ok();
    let want = if http_sets_log_not_found_elsewhere("/etc/nginx").await { LOG_FORMAT_CONF_BASE } else { LOG_FORMAT_CONF };
    if previous.as_deref() == Some(want) {
        return Ok(None);
    }
    let write_only = WRITE_ONLY.load(std::sync::atomic::Ordering::SeqCst);
    // A configuration that already fails (another site's file) is not
    // judged by this file: written as before, reload_nginx deals with it.
    let judge = !write_only && test_nginx_config().await.is_ok();
    sudo_write(LOG_FORMAT_CONF_PATH, want).await?;
    if judge {
        if let Err(e) = test_nginx_config().await {
            let base_ok = want == LOG_FORMAT_CONF
                && sudo_write(LOG_FORMAT_CONF_PATH, LOG_FORMAT_CONF_BASE).await.is_ok()
                && test_nginx_config().await.is_ok();
            if !base_ok {
                restore_log_format(previous.as_deref()).await;
                return Err(e);
            }
            tracing::warn!("nginx: log_not_found is set elsewhere in the http context (an include); the panel's file leaves it out");
        }
    }
    tracing::info!(path = LOG_FORMAT_CONF_PATH, "nginx: analytics log format written");
    Ok(Some(previous))
}

/// A site config with its `access_log /var/log/nginx/<site>.access.log
/// combined;` lines switched to the `amira` format; `None` when nothing
/// changes.
pub fn switch_access_log_format(conf: &str) -> Option<String> {
    static RE: std::sync::LazyLock<regex_lite::Regex> = std::sync::LazyLock::new(|| {
        regex_lite::Regex::new(r"(access_log\s+/var/log/nginx/[^\s;]+\.access\.log)\s+combined\s*;")
            .expect("valid access_log regex")
    });
    if !RE.is_match(conf) {
        return None;
    }
    Some(RE.replace_all(conf, "$1 amira;").into_owned())
}

/// Marker of the "no PHP from WordPress uploads" location.
pub const UPLOADS_PHP_DENY_MARKER: &str = "location ~* /wp-content/uploads/.*\\.(?:php\\d*|phtml|phar|pht|phps)$";

/// A site config with the "no PHP from WordPress uploads" location added
/// before each `location ~ \.php$` block that lacks it (site blocks written
/// before this rule existed); `None` when nothing changes or the file has no
/// PHP location. Only blocks the panel manages are touched.
pub fn with_uploads_php_deny(conf: &str) -> Option<String> {
    if !conf.contains("Managed by Amira Solo") || conf.contains(UPLOADS_PHP_DENY_MARKER) {
        return None;
    }
    let mut out = String::with_capacity(conf.len() + 256);
    let mut changed = false;
    for line in conf.split_inclusive('\n') {
        if line.trim() == "location ~ \\.php$ {" {
            let indent = &line[..line.len() - line.trim_start().len()];
            out.push_str(&format!(
                "{indent}# No PHP from WordPress uploads (a planted web shell) — before the PHP location\n\
                 {indent}{UPLOADS_PHP_DENY_MARKER} {{\n{indent}    deny all;\n{indent}}}\n\n"
            ));
            changed = true;
        }
        out.push_str(line);
    }
    changed.then_some(out)
}

/// At panel start: make sure the `amira` log format exists and every site
/// server block (including suspended sites' saved originals) logs with it.
/// One `nginx -t` + reload when something changed; nothing is done when all
/// is current. If nginx refuses the result, the previous files are put back.
/// Returns how many site files were switched.
pub async fn heal_access_log_format(paths: &PathsConfig) -> Result<usize, AppError> {
    if crate::services::webserver::is_miraserve() {
        return Ok(0);
    }
    let wrote_conf = ensure_log_format_conf().await?;

    let mut files = Vec::new();
    let mut dir = tokio::fs::read_dir(&paths.nginx_sites_available)
        .await
        .map_err(|e| AppError::Io(format!("read {}: {e}", paths.nginx_sites_available)))?;
    while let Ok(Some(entry)) = dir.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("amira-solo-panel")
            || !(name.ends_with(".conf") || name.ends_with(".conf.presuspend"))
        {
            continue;
        }
        files.push(format!("{}/{name}", paths.nginx_sites_available));
    }

    let mut changed: Vec<(String, String)> = Vec::new();
    for path in files {
        let Ok(current) = sudo_read(&path).await else { continue };
        // Two upgrades of existing site blocks share this pass (one nginx -t
        // + reload): the analytics log format and, for PHP sites, the "no PHP
        // from WordPress uploads" location.
        let logged = switch_access_log_format(&current);
        let base = logged.as_deref().unwrap_or(&current);
        let guarded = with_uploads_php_deny(base);
        if let Some(new) = guarded.or(logged) {
            sudo_write(&path, &new).await?;
            changed.push((path, current));
        }
    }

    if wrote_conf.is_none() && changed.is_empty() {
        return Ok(0);
    }
    if let Err(e) = reload_nginx().await {
        for (path, original) in &changed {
            let _ = sudo_write(path, original).await;
        }
        // The file as it was (every site logs with its `amira` format, so
        // the file is never just deleted).
        if let Some(previous) = &wrote_conf {
            restore_log_format(previous.as_deref()).await;
        }
        return Err(e);
    }
    if !changed.is_empty() {
        tracing::info!(sites = changed.len(), "nginx: site blocks updated (analytics log format, no PHP in WordPress uploads)");
    }
    Ok(changed.len())
}

/// and enables the site via a symlink in `sites-enabled`.
pub async fn create_server_block(
    paths: &PathsConfig,
    domain: &str,
    username: &str,
    php_version: &str,
    ssl_cert: Option<&str>,
    ssl_key: Option<&str>,
    php_value_params: Option<&str>,
    docroot: Option<&str>,
) -> Result<(), AppError> {
    // The owner sent this domain to a local app (services::local_proxy):
    // it stays a proxy whoever writes it as a files site.
    if let Some(lp) = crate::services::local_proxy::stored_for_site(domain).await? {
        return write_local_proxy_site(paths, domain, &lp, ssl_cert, ssl_key).await;
    }
    // What kind of site this is goes into the database too (both web
    // servers): a switch to the other one reads it there.
    crate::services::webserver::record_site_kind(domain, None).await;
    if crate::services::webserver::is_miraserve() {
        // Per-site PHP values (`php_value_params`) have no place in
        // MiraServe: the pool's settings apply.
        validate_config_safe(domain, "Domain name")?;
        validate_config_safe(username, "Username")?;
        let docroot = match docroot {
            Some(root) => {
                validate_docroot_safe(root)?;
                root.to_owned()
            }
            None => format!("{}/{username}/public_html/{domain}", paths.home_base),
        };
        crate::services::webserver::miraserve::create_site(domain, username, php_version, ssl_cert, ssl_key, &docroot).await?;
        // The site's PHP settings (the panel's defaults for a new site) go
        // into PHP-FPM's configuration: the web server passes none.
        // A failure is the request's: the site must not run on PHP's own
        // defaults.
        if let Some(params) = php_value_params.filter(|p| !p.trim().is_empty()) {
            crate::services::php::write_site_ini(domain, &docroot, php_version, params)
                .await
                .map_err(|e| AppError::SystemCommand(format!("the site's PHP settings could not be put into effect: {e}")))?;
        }
        return Ok(());
    }
    // Templates use $amira_https/$amira_scheme (FORWARDED_PROTO_CONF).
    ensure_forwarded_proto_conf().await?;
    // Templates log with the `amira` format (LOG_FORMAT_CONF).
    ensure_log_format_conf().await?;
    validate_config_safe(domain, "Domain name")?;
    validate_config_safe(username, "Username")?;

    // The domain's own document root (custom roots from the API, MCP or the
    // cPanel import); before 1.7.0 this was always public_html/<domain>, so a
    // domain created with another root served an empty folder.
    let docroot = match docroot {
        Some(root) => {
            validate_docroot_safe(root)?;
            root.to_owned()
        }
        None => format!("{}/{username}/public_html/{domain}", paths.home_base),
    };
    let acme_challenge_dir = "/opt/amira-solo/acme-challenges";
    let php_params = php_value_params.unwrap_or("");

    // Create per-domain snippets directory.
    let snippets_dir = format!("{}/{domain}", paths.nginx_snippets_dir);
    sudo_mkdir(&snippets_dir).await?;
    // Bot protection + IP blocklist apply to new websites too.
    if let Err(e) = crate::services::web_guard::ensure_domain(paths, domain).await {
        tracing::warn!(domain, error = %e, "could not add the guard snippet");
    }
    // The WAF too, while its switch is on.
    if let Err(e) = crate::services::modsecurity::ensure_domain(paths, domain).await {
        tracing::warn!(domain, error = %e, "could not add the WAF snippet");
    }

    // Generate config.
    let mut config = generate_http_server_block(
        domain,
        &docroot,
        username,
        php_version,
        &paths.nginx_snippets_dir,
        acme_challenge_dir,
        php_params,
        ssl_cert.is_some() && ssl_key.is_some(),
    );

    // If SSL cert/key are provided, add HTTPS block.
    if let (Some(cert), Some(key)) = (ssl_cert, ssl_key) {
        config.push_str(&generate_ssl_server_block(
            domain,
            &docroot,
            username,
            php_version,
            cert,
            key,
            &paths.nginx_snippets_dir,
            php_params,
        ));
    }

    // Write to sites-available (a suspended site stays suspended).
    let available_path = format!("{}/{domain}.conf", paths.nginx_sites_available);
    write_site_conf(&available_path, domain, &config).await?;
    write_php_fastcgi_include(paths, domain, username, php_version, Some(php_params)).await?;

    // Enable the site.
    enable_site(paths, domain).await?;

    Ok(())
}

/// Regenerate a server block, preserving SSL paths and per-domain PHP settings
/// from the existing config if not explicitly provided.
///
/// `php_value_params` is the fully-formatted `fastcgi_param PHP_VALUE "...";`
/// block to inject into the PHP location. Pass `None` to preserve whatever the
/// existing config already had (so an SSL/docroot regeneration doesn't wipe a
/// domain's applied PHP settings); pass `Some` only when the settings change.
pub async fn regenerate_server_block(
    paths: &PathsConfig,
    domain: &str,
    username: &str,
    php_version: &str,
    docroot_override: Option<&str>,
    ssl_cert: Option<&str>,
    ssl_key: Option<&str>,
    php_value_params: Option<&str>,
) -> Result<(), AppError> {
    // A domain the owner sent to a local app stays that proxy, whatever the
    // site's file or MiraServe record holds now: a repair, a domain update
    // or a certificate request of a site whose file is missing or has no
    // proxy_pass must not write it as a files site. The database row decides; a new
    // document root (an installer, the domain's settings) is stored, not
    // served. The certificate given is used, else the one the site has.
    if let Some(lp) = crate::services::local_proxy::stored_for_site(domain).await? {
        return write_local_proxy_site(paths, domain, &lp, ssl_cert, ssl_key).await;
    }
    // A site proxying to a loopback port none of the domain's backends uses
    // (its container was removed) is written as a
    // files site, never carried over to whatever takes that port next.
    let orphan_root = match docroot_override {
        Some(_) => None,
        None => crate::services::site_backends::root_for_orphaned_site(paths, domain).await,
    };
    let docroot_override = docroot_override.or(orphan_root.as_deref());
    // A new document root turns an app's domain back into a site with files.
    if docroot_override.is_some() {
        crate::services::webserver::record_site_kind(domain, None).await;
    }
    if crate::services::webserver::is_miraserve() {
        validate_config_safe(domain, "Domain name")?;
        validate_config_safe(username, "Username")?;
        if let Some(root) = docroot_override {
            validate_docroot_safe(root)?;
        }
        return crate::services::webserver::miraserve::regenerate_site(domain, username, php_version, docroot_override, ssl_cert, ssl_key).await;
    }
    // Templates use $amira_https/$amira_scheme (FORWARDED_PROTO_CONF).
    ensure_forwarded_proto_conf().await?;
    // Templates log with the `amira` format (LOG_FORMAT_CONF).
    ensure_log_format_conf().await?;
    validate_config_safe(domain, "Domain name")?;
    validate_config_safe(username, "Username")?;

    let available_path = format!("{}/{domain}.conf", paths.nginx_sites_available);
    let acme_challenge_dir = "/opt/amira-solo/acme-challenges";

    // Read existing config to extract SSL paths + PHP settings if not provided.
    let existing = sudo_read(&available_path).await.unwrap_or_default();
    let (existing_cert, existing_key) = extract_ssl_paths(&existing);

    let final_cert = ssl_cert.map(|s| s.to_string()).or(existing_cert);
    let final_key = ssl_key.map(|s| s.to_string()).or(existing_key);

    // A domain serving an app (Node.js, Python, binary, container) keeps
    // its reverse proxy: issuing SSL used to rewrite it as a PHP site, so
    // the app vanished behind the placeholder page.
    if docroot_override.is_none() {
        // ...unless it names a load balancer upstream that no longer exists
        // (the balancer was removed): rewriting that proxy kept a site that
        // made nginx -t fail; it becomes a website again.
        let target = match extract_proxy_target(&existing) {
            Some(t) if t.starts_with("127.0.0.1:") || sudo_file_exists(&upstream_block_path(&t)).await => Some(t),
            _ => None,
        };
        if let Some(target) = target {
            let redirect = keeps_https_redirect(domain, &target).await?;
            let config = generate_proxy_server_block(
                domain,
                &target,
                &paths.nginx_snippets_dir,
                acme_challenge_dir,
                final_cert.as_deref(),
                final_key.as_deref(),
                redirect,
            );
            write_site_conf(&available_path, domain, &config).await?;
            release_quarantine(paths, domain).await?;
            return Ok(());
        }
    }

    let php_params = php_value_params
        .map(|s| s.to_owned())
        .unwrap_or_else(|| extract_php_value_block(&existing));

    // Keep the root the server block already has (a custom document root
    // must survive SSL issuance, PHP changes, …) unless one is given.
    let docroot = docroot_override
        .map(|s| s.to_owned())
        .or_else(|| extract_root(&existing))
        .unwrap_or_else(|| format!("{}/{username}/public_html/{domain}", paths.home_base));
    // Last line of defence: a root from the database that predates the
    // strict check must make the rewrite fail, never be written as config.
    validate_docroot_safe(&docroot).map_err(|e| {
        AppError::Validation(format!(
            "Not rewriting the Nginx configuration of {domain}: {e}. \
             Set a valid document root for the domain first."
        ))
    })?;

    // Ensure snippets directory exists.
    let snippets_dir = format!("{}/{domain}", paths.nginx_snippets_dir);
    sudo_mkdir(&snippets_dir).await?;
    // Bot protection + IP blocklist apply to new websites too.
    if let Err(e) = crate::services::web_guard::ensure_domain(paths, domain).await {
        tracing::warn!(domain, error = %e, "could not add the guard snippet");
    }
    // The WAF too, while its switch is on.
    if let Err(e) = crate::services::modsecurity::ensure_domain(paths, domain).await {
        tracing::warn!(domain, error = %e, "could not add the WAF snippet");
    }

    // Generate config.
    let mut config = generate_http_server_block(
        domain,
        &docroot,
        username,
        php_version,
        &paths.nginx_snippets_dir,
        acme_challenge_dir,
        &php_params,
        final_cert.is_some() && final_key.is_some(),
    );

    if let (Some(ref cert), Some(ref key)) = (&final_cert, &final_key) {
        config.push_str(&generate_ssl_server_block(
            domain,
            &docroot,
            username,
            php_version,
            cert,
            key,
            &paths.nginx_snippets_dir,
            &php_params,
        ));
    }

    write_site_conf(&available_path, domain, &config).await?;
    // Protected folders include this; keep it on the current PHP version.
    write_php_fastcgi_include(paths, domain, username, php_version, Some(&php_params)).await?;
    release_quarantine(paths, domain).await?;

    Ok(())
}

/// Write a site's server block, keeping a suspended site suspended whatever
/// writes it (a certificate renewal, a PHP change, a domain edit). While
/// `<site>.conf.presuspend` is there, the new block goes there
/// and the active file gets its 503 version.
async fn write_site_conf(available_path: &str, domain: &str, config: &str) -> Result<(), AppError> {
    // The lock suspend/unsuspend hold, so the check for .presuspend and the
    // write are one step with respect to a suspension.
    let _guard = NGINX_ACCOUNT_LOCK.lock().await;
    let backup = format!("{available_path}.presuspend");
    if sudo_file_exists(&backup).await {
        sudo_write(&backup, config).await?;
        let suspended = render_suspended_server_block(config, domain)?;
        return sudo_write(available_path, &suspended).await;
    }
    sudo_write(available_path, config).await
}

/// Extract the existing `fastcgi_param PHP_VALUE "...";` block (possibly
/// multi-line) from a rendered server config, so a regeneration that isn't
/// changing PHP settings preserves them. Returns the block formatted for
/// re-injection (indented, trailing newline) or an empty string if none.
fn extract_php_value_block(existing: &str) -> String {
    const NEEDLE: &str = "fastcgi_param PHP_VALUE \"";
    let Some(start) = existing.find(NEEDLE) else {
        return String::new();
    };
    // Find the closing `";` that terminates the (possibly multi-line) value.
    let after = &existing[start + NEEDLE.len()..];
    let Some(end) = after.find("\";") else {
        return String::new();
    };
    let value = &after[..end];
    format!("        fastcgi_param PHP_VALUE \"{value}\";\n")
}

/// The site of a domain sent to a local app, written from the database row
/// whatever the site's file or record holds (`create_server_block`,
/// `regenerate_server_block`): its port, the certificate given or else the
/// domain's, and on MiraServe the domain's redirect policy.
async fn write_local_proxy_site(
    paths: &PathsConfig,
    domain: &str,
    lp: &crate::services::local_proxy::StoredLocalProxy,
    ssl_cert: Option<&str>,
    ssl_key: Option<&str>,
) -> Result<(), AppError> {
    let (cert, key) = match (ssl_cert, ssl_key) {
        (Some(c), Some(k)) => (Some(c), Some(k)),
        _ => (lp.cert.as_deref(), lp.key.as_deref()),
    };
    create_proxy_server_block(paths, domain, lp.port, cert, key).await?;
    if crate::services::webserver::is_miraserve() {
        crate::services::webserver::miraserve::set_force_https(domain, lp.force_https).await?;
    }
    Ok(())
}

/// Create a reverse proxy server block for a Node.js/Python app.
pub async fn create_proxy_server_block(
    paths: &PathsConfig,
    domain: &str,
    upstream_port: u16,
    ssl_cert: Option<&str>,
    ssl_key: Option<&str>,
) -> Result<(), AppError> {
    // The owner sent this domain to a local app: no other port takes it
    // (an app, a container: they refuse earlier, this is the last guard).
    if let Some(port) = crate::services::local_proxy::port_for_site(domain).await? {
        // The CONFIRMED port of a pending change is the setting's too (it
        // serves the site until the change is active): a web-server switch
        // writes that one.
        let confirmed = crate::services::local_proxy::stored_for_site(domain).await?.map(|lp| lp.port);
        if port != upstream_port && confirmed != Some(upstream_port) {
            return Err(AppError::Validation(crate::services::local_proxy::taken_text(domain, port)));
        }
    }
    crate::services::webserver::record_site_kind(domain, Some(upstream_port)).await;
    if crate::services::webserver::is_miraserve() {
        validate_config_safe(domain, "Domain name")?;
        return crate::services::webserver::miraserve::create_proxy_site(domain, upstream_port, ssl_cert, ssl_key).await;
    }
    write_proxy_server_block(paths, domain, &proxy_target_for_port(upstream_port), ssl_cert, ssl_key).await
}

/// Whether the proxy site of `domain` to `target` keeps the redirect of
/// plain http to HTTPS: yes when the owner sent the domain to a local app on
/// that port (the files site redirected, so the proxy does too).
async fn keeps_https_redirect(domain: &str, target: &str) -> Result<bool, AppError> {
    if crate::services::local_proxy::port_for_site(domain).await?.is_some_and(|p| target == proxy_target_for_port(p)) {
        return Ok(true);
    }
    // The confirmed port of a pending change too.
    Ok(crate::services::local_proxy::stored_for_site(domain).await?.is_some_and(|lp| target == proxy_target_for_port(lp.port)))
}

/// A reverse-proxy site whose requests go to the load balancer's
/// `upstream <name>` block (`/etc/nginx/conf.d/upstream-<name>.conf`), so
/// Nginx connects to the backends that were authorized — never to
/// `127.0.0.1:<port of the first backend>`, which turned a public backend
/// `1.2.3.4:8081` into the server's own port 8081.
pub async fn create_upstream_proxy_server_block(
    paths: &PathsConfig,
    domain: &str,
    upstream_name: &str,
) -> Result<(), AppError> {
    validate_config_safe(upstream_name, "Upstream name")?;
    if let Some(port) = crate::services::local_proxy::port_for_site(domain).await? {
        return Err(AppError::Validation(crate::services::local_proxy::taken_text(domain, port)));
    }
    if upstream_name.is_empty()
        || !upstream_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AppError::Validation("Invalid upstream name".to_owned()));
    }
    write_proxy_server_block(paths, domain, upstream_name, None, None).await
}

async fn write_proxy_server_block(
    paths: &PathsConfig,
    domain: &str,
    upstream_target: &str,
    ssl_cert: Option<&str>,
    ssl_key: Option<&str>,
) -> Result<(), AppError> {
    // Templates use $amira_https/$amira_scheme (FORWARDED_PROTO_CONF).
    ensure_forwarded_proto_conf().await?;
    // Templates log with the `amira` format (LOG_FORMAT_CONF).
    ensure_log_format_conf().await?;
    validate_config_safe(domain, "Domain name")?;

    let acme_challenge_dir = "/opt/amira-solo/acme-challenges";

    // Create per-domain snippets directory.
    let snippets_dir = format!("{}/{domain}", paths.nginx_snippets_dir);
    sudo_mkdir(&snippets_dir).await?;
    // Bot protection + IP blocklist apply to new websites too.
    if let Err(e) = crate::services::web_guard::ensure_domain(paths, domain).await {
        tracing::warn!(domain, error = %e, "could not add the guard snippet");
    }
    // The WAF too, while its switch is on.
    if let Err(e) = crate::services::modsecurity::ensure_domain(paths, domain).await {
        tracing::warn!(domain, error = %e, "could not add the WAF snippet");
    }

    // Keep the domain's certificate when none is given: turning a site
    // with SSL into an app used to drop its HTTPS server block.
    let available_path = format!("{}/{domain}.conf", paths.nginx_sites_available);
    let (existing_cert, existing_key) =
        extract_ssl_paths(&sudo_read(&available_path).await.unwrap_or_default());
    let (cert, key) = match (ssl_cert, ssl_key) {
        (Some(c), Some(k)) => (Some(c.to_owned()), Some(k.to_owned())),
        _ => (existing_cert, existing_key),
    };

    let config = generate_proxy_server_block(
        domain,
        upstream_target,
        &paths.nginx_snippets_dir,
        acme_challenge_dir,
        cert.as_deref(),
        key.as_deref(),
        keeps_https_redirect(domain, upstream_target).await?,
    );

    // A suspended site stays suspended, whoever writes its block (the load
    // balancer's sweeps, its upstream-name migration at start, a switch to
    // Nginx).
    write_site_conf(&available_path, domain, &config).await?;

    enable_site(paths, domain).await?;
    release_quarantine(paths, domain).await?;

    Ok(())
}

/// The include of the WAF Host guard (`modsecurity::HOST_GUARD_FILE`) in a
/// site's server block, right after its `server_name`: it runs before every
/// snippet whatever their names sort as. A glob, so a
/// site without the WAF (no guard file) loads nothing.
#[must_use]
pub(crate) fn host_guard_include(snippets_dir: &str, domain: &str) -> String {
    // A glob (`amira-waf-host*.inc`): a site without the WAF has no guard
    // file, and Nginx loads nothing.
    let stem = crate::services::modsecurity::HOST_GUARD_FILE.trim_end_matches(".inc");
    format!("include {snippets_dir}/{domain}/{stem}*.inc;")
}

/// `text` (a site file) with the Host guard include after the `server_name`
/// of every server block that loads the site's snippets and has no guard
/// include yet; `None` when nothing changes. Blocks are told apart by their
/// `server {` lines. Pure.
#[must_use]
pub(crate) fn with_host_guard(text: &str, snippets_dir: &str, domain: &str) -> Option<String> {
    let wildcard = format!("include {snippets_dir}/{domain}/*.conf;");
    let guard = host_guard_include(snippets_dir, domain);
    // The include line of 1.30 test builds (`-amira-waf-host*.conf`, a name
    // the root helper refuses): dropped, the current one goes in its place.
    let old = format!("include {snippets_dir}/{domain}/-amira-waf-host*.conf;");
    let dropped = text.split_inclusive('\n').any(|l| l.trim() == old);
    let text: String = text.split_inclusive('\n').filter(|l| l.trim() != old).collect();
    let text = text.as_str();
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let starts: Vec<usize> = (0..lines.len()).filter(|&i| lines[i].trim() == "server {").collect();
    let mut insert_after = Vec::new();
    for (k, &start) in starts.iter().enumerate() {
        let end = starts.get(k + 1).copied().unwrap_or(lines.len());
        let block = &lines[start..end];
        if !block.iter().any(|l| l.trim() == wildcard) || block.iter().any(|l| l.trim() == guard) {
            continue;
        }
        if let Some(off) = block.iter().position(|l| l.trim_start().starts_with("server_name ")) {
            insert_after.push(start + off);
        }
    }
    if insert_after.is_empty() {
        return dropped.then(|| text.to_owned());
    }
    let mut out = String::with_capacity(text.len() + insert_after.len() * (guard.len() + 8));
    for (i, l) in lines.iter().enumerate() {
        out.push_str(l);
        if insert_after.contains(&i) {
            if !l.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("    ");
            out.push_str(&guard);
            out.push('\n');
        }
    }
    Some(out)
}

/// At the panel's start (also after every upgrade): every site file (and
/// its suspended copy) gets the Host guard include, in one tested
/// transaction: when `nginx -t` refuses the result, every file is put back.
pub async fn add_host_guard_includes(db: &sqlx::PgPool, paths: &PathsConfig) {
    if crate::services::webserver::is_miraserve() {
        return;
    }
    let Ok(domains) = sqlx::query_scalar::<_, String>("SELECT domain FROM domains ORDER BY domain").fetch_all(db).await else { return };
    let _txn = CONFIG_TXN_LOCK.lock().await;
    let mut written: Vec<(String, String)> = Vec::new();
    for domain in &domains {
        if validate_config_safe(domain, "Domain name").is_err() {
            continue;
        }
        let available = format!("{}/{domain}.conf", paths.nginx_sites_available);
        for file in [available.clone(), format!("{available}.presuspend")] {
            let Ok(old) = sudo_read(&file).await else { continue };
            let Some(new) = with_host_guard(&old, &paths.nginx_snippets_dir, domain) else { continue };
            match sudo_write_config(&file, &new).await {
                Ok(()) => written.push((file, old)),
                Err(e) => tracing::warn!(domain, error = %e, "the WAF Host guard include was not added"),
            }
        }
    }
    if written.is_empty() {
        return;
    }
    match test_nginx_config().await {
        Ok(()) => {
            tracing::info!(files = written.len(), "the WAF Host guard now runs first in every website");
            if let Err(e) = reload_nginx().await {
                tracing::warn!(error = %e, "Nginx did not reload after the WAF Host guard includes were added");
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "Nginx refused the WAF Host guard includes: the site files are put back (tried again at the next start)");
            for (file, old) in &written {
                let _ = sudo_write_config(file, old).await;
            }
        }
    }
}

/// The `proxy_pass` target of a domain's current server block
/// (`127.0.0.1:<port>` or a load balancer upstream name), if it is a proxy.
pub async fn site_proxy_target(paths: &PathsConfig, domain: &str) -> Option<String> {
    validate_config_safe(domain, "Domain name").ok()?;
    let available = format!("{}/{domain}.conf", paths.nginx_sites_available);
    extract_proxy_target(&sudo_read(&available).await.ok()?)
}

/// Delete a server block and its associated snippets directory.
/// Both web servers' files of a deleted domain go (a later switch must not
/// find the other server's files of a deleted site), and its per-site PHP
/// settings file.
pub async fn delete_server_block(paths: &PathsConfig, domain: &str) -> Result<(), AppError> {
    validate_config_safe(domain, "Domain name")?;
    crate::services::webserver::record_site_kind(domain, None).await;
    crate::services::webserver::forget_rewrites(domain).await;
    crate::services::php::remove_site_ini(domain).await;
    if crate::services::webserver::is_miraserve() {
        crate::services::webserver::miraserve::delete_site(domain).await?;
        // Nginx is not running: its files are only removed (no test, no
        // reload).
        let _txn = CONFIG_TXN_LOCK.lock().await;
        if let Err(e) = remove_nginx_files(paths, domain).await {
            tracing::warn!(domain, error = %e, "the deleted domain's Nginx files could not be removed");
        }
        return Ok(());
    }
    // One at a time with the snippet writers (the bot-protection
    // apply, which holds this lock, skips a site whose server block is gone),
    // so no writer recreates amira.d/<deleted domain>/.
    let _txn = CONFIG_TXN_LOCK.lock().await;
    remove_nginx_files(paths, domain).await?;
    crate::services::webserver::miraserve::forget_site_offline(domain).await;
    Ok(())
}

/// The domain's Nginx files: sites-enabled, sites-available (and its
/// suspended / quarantined copies), amira.d/<domain>.
async fn remove_nginx_files(paths: &PathsConfig, domain: &str) -> Result<(), AppError> {
    sudo_rm(&format!("{}/{domain}.conf", paths.nginx_sites_enabled)).await?;

    // Remove the config file from sites-available.
    let available_path = format!("{}/{domain}.conf", paths.nginx_sites_available);
    sudo_rm(&available_path).await?;
    sudo_rm(&format!("{available_path}.presuspend")).await?;
    sudo_rm(&format!("{available_path}{QUARANTINE_SUFFIX}")).await?;

    // Remove the per-domain snippets directory.
    let snippets_dir = format!("{}/{domain}", paths.nginx_snippets_dir);
    sudo_rmdir(&snippets_dir).await?;

    Ok(())
}

/// Byte positions just after the `{` of every `server` block: nginx's own
/// tokens (comments, quoted strings, any white space, the brace on another
/// line or a directive on the same one).
fn server_block_starts(text: &str) -> Vec<usize> {
    let b = text.as_bytes();
    let mut starts = Vec::new();
    // The words of the statement being read: only "is it exactly `server`".
    let (mut words, mut is_server) = (0usize, false);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'{' => {
                i += 1;
                if words == 1 && is_server {
                    starts.push(i);
                }
                (words, is_server) = (0, false);
            }
            b'}' | b';' => {
                i += 1;
                (words, is_server) = (0, false);
            }
            q @ (b'"' | b'\'') => {
                i += 1;
                let from = i;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i = i.min(b.len());
                words += 1;
                is_server = words == 1 && &b[from..i] == b"server";
                i += 1;
            }
            _ => {
                // A word ends at white space, `;` or `{` (nginx); `${x}` is
                // part of it, and `#` inside a word is not a comment.
                let from = i;
                while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{') {
                    if b[i] == b'\\' {
                        i += 1;
                    } else if b[i] == b'$' && b.get(i + 1) == Some(&b'{') {
                        i += 1;
                    }
                    i += 1;
                }
                i = i.min(b.len());
                words += 1;
                is_server = words == 1 && &b[from..i] == b"server";
            }
        }
    }
    starts
}

/// EVERY server block of a site's file answers 503: the port-80 block and
/// the HTTPS block of a site with a certificate alike. A block already
/// marked is left as it is.
pub fn render_suspended_server_block(current: &str, domain: &str) -> Result<String, AppError> {
    let directive = format!(
        "    {ACCOUNT_SUSPEND_MARKER}\n    return 503 \"This hosting account has been suspended.\\n\";\n"
    );
    let starts = server_block_starts(current);
    if starts.is_empty() {
        return Err(AppError::Validation(format!("Nginx server block for {domain} is malformed")));
    }
    let mut suspended = String::with_capacity(current.len() + 256);
    let mut from = 0;
    for at in starts {
        let line_end = current[at..].find('\n').map_or(current.len(), |n| at + n + 1);
        let rest = current[at..line_end].trim();
        if rest.is_empty() || rest.starts_with('#') {
            // The line ends with the brace (or a comment): after the line.
            let marked = current[line_end..]
                .lines()
                .find(|l| !l.trim().is_empty())
                .is_some_and(|l| l.trim() == ACCOUNT_SUSPEND_MARKER);
            suspended.push_str(&current[from..line_end]);
            from = line_end;
            if !marked {
                if !suspended.ends_with('\n') {
                    suspended.push('\n');
                }
                suspended.push_str(&directive);
            }
        } else {
            // A directive on the same line: right after the brace.
            suspended.push_str(&current[from..at]);
            from = at;
            suspended.push('\n');
            suspended.push_str(&directive);
        }
    }
    suspended.push_str(&current[from..]);
    Ok(suspended)
}

/// Make an account's existing HTTP and HTTPS server block return 503 while
/// preserving its listeners and certificate directives for later restoration.
pub async fn suspend_server_block(paths: &PathsConfig, domain: &str) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::set_suspended(domain, true).await;
    }
    validate_config_safe(domain, "Domain name")?;
    let _guard = NGINX_ACCOUNT_LOCK.lock().await;
    let available = format!("{}/{domain}.conf", paths.nginx_sites_available);
    let backup = format!("{available}.presuspend");

    let exists = crate::sudo::Sudo::new()
        .args(["test", "-f", &available])
        .status()
        .await
        .map_err(|e| AppError::SystemCommand(format!("inspect Nginx server block: {e}")))?;
    if !exists.success() {
        return Ok(());
    }

    let current = sudo_read(&available).await?;
    let backup_exists = crate::sudo::Sudo::new()
        .args(["test", "-f", &backup])
        .status()
        .await
        .map_err(|e| AppError::SystemCommand(format!("inspect Nginx suspension backup: {e}")))?;

    if current.contains(ACCOUNT_SUSPEND_MARKER) {
        if backup_exists.success() {
            // Suspended by an older version: only its first block was
            // marked — the others get the 503 now.
            let complete = render_suspended_server_block(&current, domain)?;
            if complete != current {
                sudo_write(&available, &complete).await?;
            }
            return Ok(());
        }
        return Err(AppError::Conflict(format!(
            "cannot suspend {domain}: the active config is marked suspended but its backup is missing"
        )));
    }

    if backup_exists.success() {
        let existing_backup = sudo_read(&backup).await?;
        if existing_backup != current {
            return Err(AppError::Conflict(format!(
                "cannot suspend {domain}: a different pre-suspension Nginx backup already exists"
            )));
        }
    }
    if !backup_exists.success() {
        // Through config-put with the site's account: the root helper's
        // `cp` has no account context and refuses every site file.
        sudo_write(&backup, &current).await?;
    }

    let suspended = render_suspended_server_block(&current, domain)?;
    sudo_write(&available, &suspended).await
}

/// Restore a server block saved by [`suspend_server_block`].
pub async fn unsuspend_server_block(paths: &PathsConfig, domain: &str) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::set_suspended(domain, false).await;
    }
    validate_config_safe(domain, "Domain name")?;
    let _guard = NGINX_ACCOUNT_LOCK.lock().await;
    let available = format!("{}/{domain}.conf", paths.nginx_sites_available);
    let backup = format!("{available}.presuspend");

    let backup_exists = crate::sudo::Sudo::new()
        .args(["test", "-f", &backup])
        .status()
        .await
        .map_err(|e| AppError::SystemCommand(format!("inspect Nginx suspension backup: {e}")))?;
    if backup_exists.success() {
        // Read, written through config-put with the site's account, then
        // the backup removed (the helper's `mv` has no
        // account context). A stop in between leaves both, which the next
        // suspension accepts (the backup equals the site file).
        let saved = sudo_read(&backup).await?;
        sudo_write(&available, &saved).await?;
        sudo_rm(&backup).await?;
        return Ok(());
    }

    let current = sudo_read(&available).await?;
    if current.contains(ACCOUNT_SUSPEND_MARKER) {
        return Err(AppError::Conflict(format!(
            "cannot restore {domain}: the pre-suspension Nginx backup is missing"
        )));
    }
    Ok(())
}

/// Enable a site by creating a symlink in sites-enabled.
pub async fn enable_site(paths: &PathsConfig, domain: &str) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::set_enabled(domain, true).await;
    }
    validate_config_safe(domain, "Domain name")?;

    let available = format!("{}/{domain}.conf", paths.nginx_sites_available);
    let enabled = format!("{}/{domain}.conf", paths.nginx_sites_enabled);

    // Only create symlink if the source file exists.
    if !Path::new(&available).exists() {
        // Try with sudo stat.
        let check = crate::sudo::Sudo::new()
            .args(["test", "-f", &available])
            .status()
            .await
            .map_err(|e| AppError::SystemCommand(format!("sudo test failed: {e}")))?;

        if !check.success() {
            return Err(AppError::NotFound);
        }
    }

    sudo_ln(&available, &enabled).await?;

    Ok(())
}

/// Disable a site by removing the symlink from sites-enabled.
pub async fn disable_site(paths: &PathsConfig, domain: &str) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::set_enabled(domain, false).await;
    }
    validate_config_safe(domain, "Domain name")?;

    let enabled = format!("{}/{domain}.conf", paths.nginx_sites_enabled);
    sudo_rm(&enabled).await?;

    Ok(())
}

/// Test the Nginx configuration for syntax errors.
/// One writer at a time for "write a snippet → `nginx -t` → roll back on
/// failure" sequences (per-domain snippets, the web guard). Without it, one
/// request's half-written snippet made another's test fail, which then
/// skipped (or restored the wrong) rollback and left a broken global config
/// that blocked every later reload (web guard updates included).
pub static CONFIG_TXN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn test_nginx_config() -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::test().await;
    }
    let output = crate::sudo::Sudo::new()
        .args(["nginx", "-t"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("nginx -t failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "Nginx config test failed: {stderr}"
        )));
    }

    Ok(())
}

/// Reload Nginx gracefully after testing the configuration.
///
/// Runs `nginx -t` first, then `systemctl reload nginx`. If the config
/// test fails, returns an error without reloading.
/// `amira-solo webserver convert nginx`: Nginx is stopped (masked) while
/// MiraServe still serves — the conversion only writes files and tests them
/// once at the end; a reload after each site only logged "Unit nginx.service
/// is masked".
static WRITE_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_write_only(on: bool) {
    WRITE_ONLY.store(on, std::sync::atomic::Ordering::SeqCst);
}

/// [`reload_nginx`], returning what the reload did: MiraServe's own outcome
/// (copies, activation); for Nginx, activated unless only the file is
/// written (a web server switch runs).
pub async fn reload_nginx_with_outcome() -> Result<crate::services::webserver::miraserve::ApplyOutcome, AppError> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::reload_with_outcome().await;
    }
    if WRITE_ONLY.load(std::sync::atomic::Ordering::SeqCst) {
        return Ok(crate::services::webserver::miraserve::ApplyOutcome::default());
    }
    reload_nginx().await?;
    Ok(crate::services::webserver::miraserve::ApplyOutcome::activated())
}

pub async fn reload_nginx() -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::reload().await;
    }
    if WRITE_ONLY.load(std::sync::atomic::Ordering::SeqCst) {
        return Ok(());
    }
    // Test config first. When another site's own files make it fail, that
    // site is taken offline (never while a transaction holds the lock) so
    // one tenant cannot block every reload on the server.
    if let Err(e) = test_nginx_config().await {
        let isolated = match CONFIG_TXN_LOCK.try_lock() {
            Ok(_txn) => !isolate_broken_sites_locked().await.is_empty(),
            Err(_) => false,
        };
        if !isolated {
            return Err(e);
        }
        test_nginx_config().await?;
    }

    // Reload.
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", "reload", "nginx"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl reload nginx failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "Nginx reload failed: {stderr}"
        )));
    }

    tracing::debug!("Nginx reloaded successfully");
    Ok(())
}

// ---------------------------------------------------------------------------
// Configuration transactions and broken-site isolation
// ---------------------------------------------------------------------------

/// Paths the broken-site isolation uses ([`remember_paths`] at startup).
static NGINX_PATHS: std::sync::OnceLock<PathsConfig> = std::sync::OnceLock::new();

/// Remember the configured Nginx paths (called once at startup).
pub fn remember_paths(paths: &PathsConfig) {
    let _ = NGINX_PATHS.set(paths.clone());
}

pub(crate) fn known_paths() -> PathsConfig {
    NGINX_PATHS.get().cloned().unwrap_or_default()
}

/// Suffix of the marker left in sites-available when a site was taken
/// offline by [`isolate_broken_sites_locked`]; the next rewrite of the site
/// ([`release_quarantine`]) puts it back.
const QUARANTINE_SUFFIX: &str = ".quarantined";

/// A site name the isolation may take offline: a domain-like name, never
/// the panel's own, webmail or the distribution default site.
fn quarantinable(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    !["amira-solo-panel", "webmail", "default"].iter().any(|p| lower.starts_with(p))
        && name.contains('.')
        && !name.starts_with('.')
        && !name.contains("..")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
}

/// The site whose own files make `nginx -t` fail, from its output: the
/// first `[emerg]` line that points into `sites_enabled/<site>.conf` or
/// `snippets_dir/<site>/…`. `None` for anything else (an http-level file,
/// the panel's own site): those are never taken offline automatically.
fn broken_site_from_test_output(stderr: &str, sites_enabled: &str, snippets_dir: &str) -> Option<String> {
    let line = stderr.lines().find(|l| l.contains("[emerg]"))?;
    // Only an error in the site's OWN content takes it offline. An error
    // about something outside the file (an upstream, an included file, a
    // certificate) may have been caused by someone else's change — the site
    // is never picked for that.
    let lower = line.to_ascii_lowercase();
    if ["host not found", "no such file", "open()", "upstream", "cannot load certificate", "permission denied",
        "bind()", "zero size shared memory zone", "unknown \"", "duplicate upstream"]
        .iter()
        .any(|k| lower.contains(k))
    {
        return None;
    }
    let at = line.rfind(" in /")?;
    let place = &line[at + 4..];
    let path = match place.rsplit_once(':') {
        Some((p, n)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => p,
        _ => place,
    };
    let name = if let Some(rest) = path.strip_prefix(&format!("{sites_enabled}/")) {
        rest.strip_suffix(".conf")?
    } else if let Some(rest) = path.strip_prefix(&format!("{snippets_dir}/")) {
        rest.split('/').next()?
    } else {
        return None;
    };
    quarantinable(name).then(|| name.to_owned())
}

/// Take the panel-made sites whose own files make the configuration invalid
/// out of sites-enabled until `nginx -t` passes (at most 5). One tenant's
/// broken site (a removed upstream, a bad snippet) otherwise blocked every
/// reload on the server: other tenants' new sites did not serve and domain
/// deletes failed. The site's file stays in sites-available with a marker;
/// saving the site again puts it back ([`release_quarantine`]).
///
/// Call with [`CONFIG_TXN_LOCK`] held. Returns the sites taken offline.
async fn isolate_broken_sites_locked() -> Vec<String> {
    // MiraServe checks every site before it is added and keeps the last
    // good configuration: there is nothing to take offline.
    if crate::services::webserver::is_miraserve() {
        return Vec::new();
    }
    let paths = known_paths();
    let mut out = Vec::new();
    for _ in 0..5 {
        let Err(AppError::SystemCommand(msg)) = test_nginx_config().await else { break };
        let Some(domain) = broken_site_from_test_output(&msg, &paths.nginx_sites_enabled, &paths.nginx_snippets_dir) else {
            break;
        };
        if out.contains(&domain) {
            break;
        }
        let available = format!("{}/{domain}.conf", paths.nginx_sites_available);
        // Only sites the panel wrote; a hand-made site is left to the admin.
        if !sudo_read(&available).await.is_ok_and(|c| c.contains("Managed by Amira Solo")) {
            break;
        }
        let reason = msg.lines().find(|l| l.contains("[emerg]")).unwrap_or("nginx -t failed").trim();
        if let Err(e) = sudo_write(&format!("{available}{QUARANTINE_SUFFIX}"), &format!("{reason}\n")).await {
            tracing::warn!(domain, error = %e, "could not mark a broken site");
            break;
        }
        if let Err(e) = disable_site(&paths, &domain).await {
            tracing::warn!(domain, error = %e, "could not take a broken site offline");
            break;
        }
        tracing::error!(
            domain,
            error = %msg,
            "this site's own Nginx configuration was invalid and blocked every reload on the server: \
             it was taken offline (sites-enabled) so the other sites keep working; saving the site again restores it"
        );
        out.push(domain);
    }
    out
}

/// Put a site taken offline by [`isolate_broken_sites_locked`] back in
/// sites-enabled (called after its server block was rewritten; the
/// caller's `nginx -t` decides, and a still-broken site goes again).
async fn release_quarantine(paths: &PathsConfig, domain: &str) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return Ok(());
    }
    let marker = format!("{}/{domain}.conf{QUARANTINE_SUFFIX}", paths.nginx_sites_available);
    if !sudo_file_exists(&marker).await {
        return Ok(());
    }
    enable_site(paths, domain).await?;
    sudo_rm(&marker).await
}

/// Whether the site was taken offline by the broken-site isolation (its
/// marker in sites-available; the folder is world-readable).
#[must_use]
pub fn site_offline(paths: &PathsConfig, domain: &str) -> bool {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::site_problem(domain).is_some();
    }
    validate_config_safe(domain, "Domain name").is_ok()
        && Path::new(&format!("{}/{domain}.conf{QUARANTINE_SUFFIX}", paths.nginx_sites_available)).exists()
}

/// The Nginx error that took the site offline (its own file's line).
pub async fn site_offline_reason(paths: &PathsConfig, domain: &str) -> Option<String> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::site_problem(domain);
    }
    if !site_offline(paths, domain) {
        return None;
    }
    let text = sudo_read(&format!("{}/{domain}.conf{QUARANTINE_SUFFIX}", paths.nginx_sites_available)).await.ok()?;
    // Only this site's own file names stay; anything else is cut.
    // The root helper stores the reason as `# ` comment lines.
    let line = text.lines().next().unwrap_or_default().trim().trim_start_matches('#').trim().to_owned();
    Some(if line.is_empty() { "nginx -t failed".to_owned() } else { line })
}

/// Rewrite a site's server block (keeping its proxy, document root, PHP
/// settings and certificate), test it and bring it back online when it was
/// taken offline. One tested transaction: when Nginx still refuses it,
/// nothing changes and the error is returned.
pub async fn repair_site(
    paths: &PathsConfig,
    domain: &str,
    username: &str,
    php_version: &str,
    docroot_override: Option<&str>,
) -> Result<(), AppError> {
    validate_config_safe(domain, "Domain name")?;
    if crate::services::webserver::is_miraserve() {
        // MiraServe checks the site before it is applied; a refusal changes
        // nothing and is returned. Then the configuration is ACTIVATED and
        // the site's presence in it checked: a save is done only when the
        // new record is what serves.
        regenerate_server_block(paths, domain, username, php_version, docroot_override, None, None, None).await?;
        reload_nginx().await?;
        return crate::services::webserver::ensure_site_served(domain);
    }
    // Activated: a reload or `nginx -t` that
    // fails undoes the files and fails the call, so a domain update puts
    // its row back instead of answering 200 with the old files serving.
    // The sites-enabled link only when root does not find it (the root
    // helper refuses a write to an existing link's path).
    let touched = site_txn_files(paths, domain).await;
    config_txn_activated(&touched, || async {
        regenerate_server_block(paths, domain, username, php_version, docroot_override, None, None, None).await
    })
    .await
}

/// A site's Nginx files a change may write, for the undo of `config_txn`.
/// The link in sites-enabled only when it is not there yet (the undo
/// removes it; an existing link is never written over with a copy).
pub(crate) async fn site_txn_files(paths: &PathsConfig, domain: &str) -> Vec<String> {
    let available = format!("{}/{domain}.conf", paths.nginx_sites_available);
    // The site's PHP include too: a PHP-version change that nginx -t
    // refuses must not leave the include on the new socket.
    let mut touched = vec![
        available.clone(),
        format!("{available}.presuspend"),
        format!("{available}{QUARANTINE_SUFFIX}"),
        php_fastcgi_include_path(paths, domain),
    ];
    let enabled = format!("{}/{domain}.conf", paths.nginx_sites_enabled);
    // Asked as root: the panel's user may not be able to look into
    // sites-enabled, and an existing link would then count as missing. An
    // existing link
    // is never touched by the change, so it is not in the list.
    if !sudo_file_exists(&enabled).await {
        touched.push(enabled);
    }
    touched
}

pub(crate) async fn sudo_file_exists(path: &str) -> bool {
    crate::sudo::Sudo::new()
        .args(["test", "-f", path])
        .status()
        .await
        .is_ok_and(|s| s.success())
}

/// Change Nginx files as one transaction: `change` writes or removes the
/// files listed in `touched`; when `nginx -t` then fails, every touched file
/// is put back as it was (or removed when it did not exist) and the error is
/// returned, so a change never leaves an invalid configuration behind. A
/// configuration that was already invalid (someone else's file) is first
/// healed by taking that site offline; when it still fails the change is
/// kept (it is not the cause). Reloads Nginx on success.
pub async fn config_txn<F, Fut>(touched: &[String], change: F) -> Result<(), AppError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), AppError>>,
{
    config_txn_with(touched, change, false).await
}

/// [`config_txn`] where the reload is part of the change: when Nginx does
/// not reload, the files are put back (and Nginx reloaded once more, best
/// effort) and the error is returned, so the caller can undo its own state
/// and never report a change the server does not serve.
pub async fn config_txn_activated<F, Fut>(touched: &[String], change: F) -> Result<(), AppError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), AppError>>,
{
    config_txn_with(touched, change, true).await
}

/// What the caller is told when a change failed AND some of its files
/// could not be put back. Pure.
#[must_use]
pub fn undo_failed_text(error: &str, files: &[String]) -> String {
    format!("{error} — and these files could NOT be put back as they were: {}. Check them by hand (the panel log has the reason).", files.join(", "))
}

/// What the caller is told when the reload of an activated change failed
/// (not just "system command failed"): the plain reason,
/// never the configuration text or a file path. Pure.
#[must_use]
pub fn activation_failure_text(error: &str) -> String {
    let why = if error.contains("config test failed") || error.contains("[emerg]") {
        "the web server's configuration test failed (a file of the server is broken; the administrator sees which in the panel log)"
    } else {
        "the web server did not reload"
    };
    format!("The change was undone because {why}. The previous configuration still serves.")
}

async fn config_txn_with<F, Fut>(touched: &[String], change: F, activated: bool) -> Result<(), AppError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), AppError>>,
{
    // MiraServe variant: there are no Nginx files. The change goes through
    // the MiraServe writer, which checks the whole configuration before it
    // reloads and keeps the running one when it is refused.
    if crate::services::webserver::is_miraserve() {
        return change().await;
    }
    let guard = CONFIG_TXN_LOCK.lock().await;
    if test_nginx_config().await.is_err() {
        isolate_broken_sites_locked().await;
    }
    let was_valid = test_nginx_config().await.is_ok();
    let mut before = Vec::with_capacity(touched.len());
    for path in touched {
        let old = if sudo_file_exists(path).await { Some(sudo_read(path).await?) } else { None };
        before.push((path.as_str(), old));
    }
    let result = match change().await {
        Err(e) => Err(e),
        Ok(()) if was_valid => test_nginx_config()
            .await
            .map_err(|e| {
                // The raw `nginx -t` output names other sites' files and
                // settings: it goes to the panel log, not to the caller.
                tracing::warn!(error = %e, "nginx -t refused a change; it was undone");
                AppError::Validation(
                    "The web server refused this configuration change, so it was undone. \
                     The administrator can see the details in the panel log."
                        .to_owned(),
                )
            }),
        Ok(()) => Ok(()),
    };
    // Activated: the reload inside the transaction (its lock held: a
    // reload that finds the configuration broken does not isolate sites
    // here; that is the change's own failure).
    let result = match result {
        Ok(()) if activated => reload_nginx().await.map_err(|e| {
            tracing::warn!(error = %e, "Nginx did not reload a configuration change; it was undone");
            AppError::Unavailable(activation_failure_text(&e.to_string()))
        }),
        other => other,
    };
    let mut not_back: Vec<String> = Vec::new();
    if result.is_err() {
        for (path, old) in &before {
            let restored = match old {
                Some(content) => sudo_write(path, content).await,
                None => sudo_rm(path).await,
            };
            if let Err(e) = restored {
                tracing::error!(path, error = %e, "could not undo an Nginx change");
                not_back.push((*path).to_owned());
            }
        }
    }
    // The caller must not be told "undone" when a file could not be put
    // back.
    let result = match result {
        Err(e) if !not_back.is_empty() => Err(AppError::Internal(undo_failed_text(&e.to_string(), &not_back))),
        other => other,
    };
    if result.is_err() && activated {
        // The files are back; what runs must be them too.
        if let Err(e) = reload_nginx().await {
            tracing::error!(error = %e, "Nginx not reloaded after undoing a change");
        }
    }
    drop(guard);
    result?;
    if !activated {
        if let Err(e) = reload_nginx().await {
            tracing::warn!(error = %e, "Nginx not reloaded after a configuration change");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PHP-FPM pool management
// ---------------------------------------------------------------------------

/// Create a PHP-FPM pool configuration for a system user.
///
/// The pool runs as the specified user and listens on a Unix socket at
/// `/run/php/php{version}-fpm-{username}.sock`.
pub async fn create_php_fpm_pool(
    username: &str,
    php_version: &str,
    max_children: i32,
    memory_limit_mb: i32,
    hardened: bool,
) -> Result<(), AppError> {
    validate_config_safe(username, "Username")?;
    let pool_config = php_fpm_pool_config(username, php_version, max_children, memory_limit_mb, hardened);

    // Pool config path: /etc/php/{version}/fpm/pool.d/{username}.conf
    let pool_dir = format!("/etc/php/{php_version}/fpm/pool.d");
    let pool_path = php_fpm_pool_path(username, php_version);

    if Path::new(&pool_dir).exists() {
        sudo_write(&pool_path, &pool_config).await?;
        // MiraServe writes the pool's size into its PHP routes.
        if crate::services::webserver::is_miraserve() {
            crate::services::webserver::miraserve::schedule_reload();
        }
    } else {
        tracing::warn!(
            pool_dir = %pool_dir,
            "PHP-FPM pool directory does not exist, skipping pool creation"
        );
    }

    Ok(())
}

/// Write a pool file the panel manages (its text checked by the root helper
/// like every pool: config-put's PHP pool rules).
pub async fn write_pool_file(username: &str, php_version: &str, content: &str) -> Result<(), AppError> {
    validate_config_safe(username, "Username")?;
    if !PHP_VERSIONS.contains(&php_version) {
        return Err(AppError::Validation(format!("unsupported PHP version {php_version}")));
    }
    sudo_write(&php_fpm_pool_path(username, php_version), content).await?;
    // MiraServe writes the pool's size into its PHP routes.
    if crate::services::webserver::is_miraserve() {
        crate::services::webserver::miraserve::schedule_reload();
    }
    Ok(())
}

/// The functions PHP Hardening disables (services::php_hardening), on top of
/// `dl` which every pool disables.
pub const PHP_HARDENED_FUNCTIONS: &[&str] = &["exec", "passthru", "shell_exec", "system", "proc_open", "popen", "pcntl_exec"];

/// The `disable_functions` value of a pool.
#[must_use]
pub fn pool_disable_functions(hardened: bool) -> String {
    if hardened {
        let mut all = vec!["dl"];
        all.extend_from_slice(PHP_HARDENED_FUNCTIONS);
        all.join(",")
    } else {
        "dl".to_owned()
    }
}

/// Whether a pool file runs hardened PHP (its disable_functions takes the
/// command functions away).
#[must_use]
pub fn pool_is_hardened(content: &str) -> bool {
    content.lines().any(|l| {
        let l = l.trim();
        l.starts_with("php_admin_value[disable_functions]")
            && l.split_once('=').is_some_and(|(_, v)| v.split(',').any(|f| f.trim() == "shell_exec"))
    })
}

/// The pool file the panel writes for `username` (pure, for tests and the
/// hardening sweep).
#[must_use]
pub fn php_fpm_pool_config(username: &str, php_version: &str, max_children: i32, memory_limit_mb: i32, hardened: bool) -> String {
    let max_children = max_children.max(2);
    let start_servers = (max_children / 4).max(1);
    let min_spare = start_servers;
    let max_spare = (max_children / 2).max(1);

    format!(
        r#"; Managed by Amira Solo — PHP-FPM pool for {username}
[{username}]
user = {username}
group = {username}

listen = /run/php/php{php_version}-fpm-{username}.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660

pm = dynamic
pm.max_children = {max_children}
pm.start_servers = {start_servers}
pm.min_spare_servers = {min_spare}
pm.max_spare_servers = {max_spare}
pm.max_requests = 500
pm.process_idle_timeout = 10s

; Security locks — enforced per user, NOT overridable by the app or per-domain
; settings. open_basedir + disable_functions are the isolation boundary.
; PHP Hardening ({hardening}): with it on, the functions a web shell runs
; commands with are disabled too (Security → PHP Hardening switches it).
; Temporary files (sessions, uploads in progress, tempnam(), SOAP WSDL cache)
; stay in the account's own tmp folder; the shared /tmp is not reachable.
php_admin_value[open_basedir] = /home/{username}/:/usr/share/php/
php_admin_value[disable_functions] = {disable_functions}
php_admin_value[session.save_path] = /home/{username}/tmp
php_admin_value[upload_tmp_dir] = /home/{username}/tmp
php_admin_value[sys_temp_dir] = /home/{username}/tmp
php_admin_value[soap.wsdl_cache_dir] = /home/{username}/tmp
env[TMPDIR] = /home/{username}/tmp
env[TMP] = /home/{username}/tmp
env[TEMP] = /home/{username}/tmp
php_admin_value[error_log] = /home/{username}/logs/php-error.log

; Default memory limit from the plan. Uses php_value (NOT php_admin_value) so a
; domain's PHP settings can raise/lower it. upload_max_filesize, post_max_size
; and max_execution_time are deliberately NOT set here — they are governed
; per-domain via nginx `fastcgi_param PHP_VALUE`. Locking them here (as this
; pool previously did) pinned every domain at 64M regardless of the panel.
php_value[memory_limit] = {memory_limit}M

; Logging
catch_workers_output = yes
decorate_workers_output = no
"#,
        username = username,
        php_version = php_version,
        max_children = max_children,
        start_servers = start_servers,
        min_spare = min_spare,
        max_spare = max_spare,
        memory_limit = memory_limit_mb,
        hardening = if hardened { "on" } else { "off" },
        disable_functions = pool_disable_functions(hardened),
    )
}

/// Whether a pool file keeps PHP's temporary files private to `username`:
/// its open_basedir does not reach the shared /tmp and upload_tmp_dir,
/// sys_temp_dir and soap.wsdl_cache_dir point at `/home/{username}/tmp`.
/// A pool file of an older release may not; the caller rewrites it.
#[must_use]
pub fn pool_temp_is_private(content: &str, username: &str) -> bool {
    let tmp = format!("/home/{username}/tmp");
    let value = |key: &str| {
        let prefix = format!("php_admin_value[{key}]");
        content.lines().find_map(|l| {
            let l = l.trim();
            l.strip_prefix(&prefix).and_then(|rest| rest.trim_start().strip_prefix('=')).map(|v| v.trim().to_owned())
        })
    };
    let basedir_private = value("open_basedir")
        .is_some_and(|v| !v.split(':').any(|p| p.trim_end_matches('/') == "/tmp" || p.trim_end_matches('/').is_empty()));
    // The C libraries of extensions (imagick, zip, sqlite3…) use TMPDIR, not
    // PHP's settings.
    let env = |key: &str| content.lines().any(|l| l.trim() == format!("env[{key}] = {tmp}"));
    basedir_private
        && ["upload_tmp_dir", "sys_temp_dir", "soap.wsdl_cache_dir", "session.save_path"]
            .iter()
            .all(|k| value(k).as_deref() == Some(tmp.as_str()))
        && ["TMPDIR", "TMP", "TEMP"].iter().all(|k| env(k))
}

/// Absolute path of the PHP-FPM pool file the panel manages for `username`
/// under PHP `php_version`.
#[must_use]
pub fn php_fpm_pool_path(username: &str, php_version: &str) -> String {
    format!("/etc/php/{php_version}/fpm/pool.d/{username}.conf")
}

/// The server's memory and CPUs, as the pool sizing sees them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostResources {
    /// MemTotal, in MB.
    pub ram_mb: i32,
    /// CPUs this process may use (affinity and cgroup quota included).
    pub cpus: i32,
}

/// Average resident size of one PHP-FPM worker (a WordPress-class request),
/// in MB: what the RAM budget is divided by.
pub const POOL_WORKER_MB: i32 = 64;
/// Workers per CPU (PHP waits on the database and the network much of the time).
pub const POOL_WORKERS_PER_CPU: i32 = 4;
/// No pool gets more workers than this, whatever the server.
pub const POOL_MAX_CHILDREN_CAP: i32 = 64;
/// The per-request memory_limit default is never lowered below this.
pub const POOL_MEMORY_LIMIT_FLOOR_MB: i32 = 128;

/// MemTotal of a /proc/meminfo text, in MB.
fn mem_total_mb(meminfo: &str) -> Option<i32> {
    let kb: i64 = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    i32::try_from(kb / 1024).ok().filter(|mb| *mb > 0)
}

/// This server's resources (read once; None when /proc/meminfo cannot be read).
#[must_use]
pub fn host_resources() -> Option<HostResources> {
    static HOST: std::sync::OnceLock<Option<HostResources>> = std::sync::OnceLock::new();
    *HOST.get_or_init(|| {
        let ram_mb = mem_total_mb(&std::fs::read_to_string("/proc/meminfo").ok()?)?;
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Some(HostResources { ram_mb, cpus: i32::try_from(cpus).unwrap_or(i32::MAX) })
    })
}

/// Pool sizing `(pm.max_children, memory_limit MB)` from a plan's PHP memory
/// limit AND the server it runs on. Up to 1.28 only the plan counted (one
/// worker per 128 MB): the default admin plan (8192 MB) gave 64 workers with
/// an 8 GB memory_limit each on a 2 GB VPS, so a burst of requests swapped or
/// woke the OOM killer. Now the smallest of:
/// - the plan: one worker per 128 MB of its memory limit;
/// - RAM: half the server's memory (the rest is the databases, mail, the
///   panel) divided by [`POOL_WORKER_MB`];
/// - CPU: [`POOL_WORKERS_PER_CPU`] per CPU;
///
/// bounded to 2..=[`POOL_MAX_CHILDREN_CAP`]. The memory_limit default (a
/// `php_value`, which a domain's PHP settings may still raise) is the plan's,
/// at most a quarter of the server's memory, never below
/// [`POOL_MEMORY_LIMIT_FLOOR_MB`] unless the plan asks for less. Without
/// /proc/meminfo only the plan and the bounds count.
#[must_use]
pub fn pool_limits_for(memory_limit_mb: i32, host: Option<HostResources>) -> (i32, i32) {
    let plan_cap = (memory_limit_mb / 128).max(2);
    let Some(h) = host else {
        return (plan_cap.clamp(2, POOL_MAX_CHILDREN_CAP), memory_limit_mb);
    };
    let ram_cap = (h.ram_mb / 2) / POOL_WORKER_MB;
    let cpu_cap = h.cpus.max(1).saturating_mul(POOL_WORKERS_PER_CPU);
    let max_children = plan_cap.min(ram_cap).min(cpu_cap).clamp(2, POOL_MAX_CHILDREN_CAP);
    let memory = memory_limit_mb.min((h.ram_mb / 4).max(POOL_MEMORY_LIMIT_FLOOR_MB));
    (max_children, memory)
}

/// [`pool_limits_for`] on this server. Shared by account provisioning, pool
/// self-heal and the boot sweep (which rewrites managed pools whose size no
/// longer matches), so all write identical pools for the same plan.
#[must_use]
pub fn pool_limits_for_memory(memory_limit_mb: i32) -> (i32, i32) {
    pool_limits_for(memory_limit_mb, host_resources())
}

/// Whether a managed pool file has this size (`pm.max_children` and the
/// `memory_limit` default), as [`php_fpm_pool_config`] writes them.
#[must_use]
pub fn pool_size_is(content: &str, max_children: i32, memory_limit_mb: i32) -> bool {
    let has = |want: &str| content.lines().any(|l| l.trim() == want);
    has(&format!("pm.max_children = {}", max_children.max(2))) && has(&format!("php_value[memory_limit] = {memory_limit_mb}M"))
}

/// The four `pm.*` sizing lines [`php_fpm_pool_config`] writes for
/// `max_children`, in its order.
fn pool_sizing_lines(max_children: i32) -> [String; 4] {
    let max_children = max_children.max(2);
    let start = (max_children / 4).max(1);
    [
        format!("pm.max_children = {max_children}"),
        format!("pm.start_servers = {start}"),
        format!("pm.min_spare_servers = {start}"),
        format!("pm.max_spare_servers = {}", (max_children / 2).max(1)),
    ]
}

/// A pool's current size as written in it: `(pm.max_children, memory_limit
/// MB)`, each when the file has exactly one such line of the panel's form.
#[must_use]
pub fn pool_size_of(content: &str) -> (Option<i32>, Option<i32>) {
    // `key = value` with any spaces around `=`, comment lines (`;`, `#`) and
    // an inline `; comment` ignored (`pm.max_children=16` is a size too).
    let values = |key: &str| -> Vec<String> {
        content
            .lines()
            .filter_map(|l| {
                let l = l.trim();
                if l.starts_with([';', '#']) {
                    return None;
                }
                let (k, v) = l.split_once('=')?;
                (k.trim() == key).then(|| v.split(';').next().unwrap_or("").trim().to_owned())
            })
            .collect()
    };
    let one = |key: &str, suffix: &str| {
        let found = values(key);
        if found.len() != 1 {
            return None;
        }
        let v = found[0].trim_matches('"');
        let v = if suffix.is_empty() { v } else { v.strip_suffix(suffix)?.trim() };
        v.parse::<i32>().ok()
    };
    (one("pm.max_children", ""), one("php_value[memory_limit]", "M"))
}

/// Up to 1.28 a pool's size came from the plan alone (one worker per 128 MB,
/// memory_limit = the plan's). The boot sweep lowers ONLY what still is that
/// old default, in place: the four `pm.*` lines when all four are exactly
/// what the old default wrote, and the memory_limit line when it is exactly
/// the plan's value — each only when the size for this server is SMALLER.
/// A value an admin set (any other number, or extra lines) is never
/// touched and nothing is ever raised; every other line of the file stays
/// as it is. None: nothing to change.
#[must_use]
pub fn shrink_default_pool_size(content: &str, plan_memory_mb: i32, new_children: i32, new_memory_mb: i32) -> Option<String> {
    if !content.starts_with("; Managed by Amira Solo") {
        return None;
    }
    let (old_children, old_memory) = ((plan_memory_mb / 128).max(2), plan_memory_mb);
    let old_lines = pool_sizing_lines(old_children);
    let new_lines = pool_sizing_lines(new_children);
    let count = |want: &str| content.lines().filter(|l| l.trim() == want).count();
    // Each of the four keys exactly once, with exactly the old default value.
    let sizing_is_default = old_lines.iter().all(|l| {
        let key = l.split(" =").next().unwrap_or(l);
        count(l) == 1 && content.lines().filter(|c| c.trim_start().starts_with(key)).count() == 1
    });
    let shrink_children = sizing_is_default && new_children.max(2) < old_children;
    let old_mem_line = format!("php_value[memory_limit] = {old_memory}M");
    let shrink_memory = new_memory_mb < old_memory && count(&old_mem_line) == 1 && pool_size_of(content).1 == Some(old_memory);
    if !shrink_children && !shrink_memory {
        return None;
    }
    let mut out = String::with_capacity(content.len());
    for line in content.split_inclusive('\n') {
        let body = line.trim_end_matches('\n');
        let eol = &line[body.len()..];
        let replaced = if shrink_children {
            old_lines.iter().position(|l| body.trim() == l).map(|i| new_lines[i].clone())
        } else {
            None
        }
        .or_else(|| (shrink_memory && body.trim() == old_mem_line).then(|| format!("php_value[memory_limit] = {new_memory_mb}M")));
        match replaced {
            Some(r) => {
                out.push_str(&r);
                out.push_str(eol);
            }
            None => out.push_str(line),
        }
    }
    Some(out)
}

/// Fallback plan limits for an account without a plan row (memory in MB).
const FALLBACK_POOL_MEMORY_MB: i32 = 256;

/// Look up the PHP pool limits for the account owning `username` from its plan.
pub(crate) async fn pool_limits_for_user(db: &PgPool, username: &str) -> Result<(i32, i32), AppError> {
    let memory: Option<i32> = sqlx::query_scalar(
        r#"
        SELECT p.memory_limit_mb
        FROM accounts a
        JOIN plans p ON p.id = a.plan_id
        WHERE a.system_username = $1
        "#,
    )
    .bind(username)
    .fetch_optional(db)
    .await?;
    let memory = memory.unwrap_or_else(|| {
        tracing::warn!(
            username,
            "account has no plan; using fallback PHP-FPM pool limits"
        );
        FALLBACK_POOL_MEMORY_MB
    });
    Ok(pool_limits_for_memory(memory))
}

/// Make sure the tenant directories the pool template points at exist:
/// PHP's temporary folder `/home/{user}/tmp` (sessions, uploads in progress,
/// sys_temp_dir, SOAP cache; owner-only, 0700) and `error_log =
/// /home/{user}/logs/…`.
///
/// Homes are `0751`, so the panel cannot stat inside them; `mkdir`/`chmod`
/// are run AS the tenant (idempotent, and the kernel enforces the tenant's
/// own permissions on every path component).
pub(crate) async fn ensure_tenant_php_dirs(username: &str) -> Result<(), AppError> {
    let tmp = format!("/home/{username}/tmp");
    let logs = format!("/home/{username}/logs");
    let run = crate::services::system_user::run_as_user;
    run(username, &["mkdir", "-p", "-m", "0700", "--", &tmp]).await?;
    // An existing folder gets the owner-only mode too.
    if let Err(e) = run(username, &["chmod", "0700", "--", &tmp]).await {
        tracing::warn!(username, error = %e, "could not make the PHP temporary folder owner-only");
    }
    run(username, &["mkdir", "-p", "--", &logs]).await
}

/// Idempotently guarantee that `username` has a PHP-FPM pool for
/// `php_version`, sized from the given plan limits.
///
/// Returns `Ok(true)` when a pool file was written (and that version's
/// php-fpm reloaded), `Ok(false)` when it already existed. The version must be
/// installed — callers validate with [`is_php_version_installed`] first, and
/// an uninstalled version is rejected here as well so a vhost can never be
/// pointed at a socket no pool will ever create.
pub async fn ensure_php_fpm_pool_with_limits(
    username: &str,
    php_version: &str,
    max_children: i32,
    memory_limit_mb: i32,
    hardened: bool,
) -> Result<bool, AppError> {
    validate_config_safe(username, "Username")?;
    if !PHP_VERSIONS.contains(&php_version) {
        return Err(AppError::Validation(format!(
            "Unsupported PHP version '{php_version}'"
        )));
    }
    if !is_php_version_installed(php_version) {
        return Err(AppError::Validation(format!(
            "PHP {php_version} is not installed on this server"
        )));
    }

    let pool_path = php_fpm_pool_path(username, php_version);
    // pool.d is 0755 root (Debian packaging default) so an unprivileged stat is
    // authoritative. If it ever is not, treat "unknown" as missing: rewriting an
    // identical pool is harmless, a missing one is a permanent 502.
    let exists = match Path::new(&pool_path).try_exists() {
        Ok(exists) => exists,
        Err(e) => {
            tracing::warn!(path = %pool_path, error = %e, "cannot stat PHP-FPM pool; assuming missing");
            false
        }
    };
    if exists {
        return Ok(false);
    }

    ensure_tenant_php_dirs(username).await?;
    create_php_fpm_pool(username, php_version, max_children, memory_limit_mb, hardened).await?;
    reload_php_fpm_or_queue(php_version).await?;
    tracing::info!(
        username,
        php_version,
        max_children,
        memory_limit_mb,
        path = %pool_path,
        "created missing PHP-FPM pool"
    );
    Ok(true)
}

/// [`ensure_php_fpm_pool_with_limits`] with the limits taken from the plan of
/// the account that owns `username`. This is what every vhost-writing path
/// must call before referencing `php{ver}-fpm-{username}.sock`.
pub async fn ensure_php_fpm_pool(
    db: &PgPool,
    username: &str,
    php_version: &str,
) -> Result<bool, AppError> {
    // A suspended account has no pool (its sites answer 503 before PHP):
    // a site rewritten meanwhile (a switch, a PHP change) does not start it
    // again; unsuspending does.
    let suspended: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts WHERE system_username = $1 AND status = 'suspended')")
        .bind(username)
        .fetch_one(db)
        .await
        .unwrap_or(false);
    if suspended {
        return Ok(false);
    }
    let (max_children, memory_limit_mb) = pool_limits_for_user(db, username).await?;
    let hardened = crate::services::php_hardening::is_hardened(db, username).await;
    ensure_php_fpm_pool_with_limits(username, php_version, max_children, memory_limit_mb, hardened).await
}

/// Delete a PHP-FPM pool config for a user.
pub async fn delete_php_fpm_pool(username: &str, php_version: &str) -> Result<(), AppError> {
    let pool_path = php_fpm_pool_path(username, php_version);

    if Path::new(&pool_path).exists() {
        // `rm -f` through the root helper (rootfs), which accepts exactly
        // /etc/php/X.Y/fpm/pool.d/usr_<name>.conf (merge 1.29: the
        // variant's account-units.sh php-pool-remove did the same).
        sudo_rm(&pool_path).await?;
    }

    Ok(())
}

/// PHP versions whose reload failed after a pool was added or removed: the
/// pool guard retries them, so a removed pool does not keep its workers
/// and an added one does run.
static PENDING_FPM_RELOADS: std::sync::Mutex<std::collections::BTreeSet<String>> = std::sync::Mutex::new(std::collections::BTreeSet::new());

/// [`reload_php_fpm`]; a failure is queued for the pool guard's retry.
pub async fn reload_php_fpm_or_queue(php_version: &str) -> Result<(), AppError> {
    let result = reload_php_fpm(php_version).await;
    if let Ok(mut q) = PENDING_FPM_RELOADS.lock() {
        if result.is_err() {
            q.insert(php_version.to_owned());
        } else {
            q.remove(php_version);
        }
    }
    result
}

/// The pool guard: reload the versions whose reload failed before.
pub async fn retry_pending_fpm_reloads() {
    let pending: Vec<String> = PENDING_FPM_RELOADS.lock().map(|q| q.iter().cloned().collect()).unwrap_or_default();
    for v in pending {
        match reload_php_fpm_or_queue(&v).await {
            Ok(()) => tracing::info!(php_version = %v, "PHP-FPM reloaded (an earlier reload had failed)"),
            Err(e) => tracing::warn!(php_version = %v, error = %e, "PHP-FPM reload still fails; retried later"),
        }
    }
}

/// Reload a specific PHP-FPM version.
pub async fn reload_php_fpm(php_version: &str) -> Result<(), AppError> {
    let service = format!("php{php_version}-fpm");
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", "reload", &service])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("reload {service} failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "PHP-FPM {php_version} reload failed: {stderr}"
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Nginx FastCGI cache management
// ---------------------------------------------------------------------------

/// Path to the Nginx FastCGI cache zone for a domain.
pub fn cache_zone_path(domain: &str) -> String {
    format!("/var/cache/nginx/{domain}")
}

/// Purge the Nginx FastCGI cache for a domain by removing its cache directory.
pub async fn purge_cache(domain: &str) -> Result<(), AppError> {
    // No page cache on the MiraServe variant: nothing to purge.
    if crate::services::webserver::is_miraserve() {
        return Ok(());
    }
    validate_config_safe(domain, "Domain name")?;

    let cache_path = cache_zone_path(domain);
    if Path::new(&cache_path).exists() {
        sudo_rmdir(&cache_path).await?;
        // Recreate empty directory for future caching.
        sudo_mkdir(&cache_path).await?;
        sudo_chown("www-data:www-data", &cache_path).await?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Upstream block management (for load balancers)
// ---------------------------------------------------------------------------

/// Validate that an upstream host value is safe to embed in Nginx config.
///
/// Allows `localhost`, `127.0.0.1`, `::1`, valid hostnames, and IPv4/IPv6
/// addresses. Rejects every character that has a meaning in Nginx syntax
/// (`;`, `{`, `}`, `"`, whitespace, etc.).
fn validate_upstream_host(host: &str) -> Result<(), AppError> {
    if host.is_empty() || host.len() > 253 {
        return Err(AppError::Validation("invalid upstream host length".into()));
    }
    // Only allow hostname-safe characters: alphanumeric, '.', '-', ':', '[', ']'
    // This covers hostnames, IPv4 (digits + dots), and IPv6 (hex + colons + brackets).
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        return Err(AppError::Validation(
            "upstream host contains invalid characters".into(),
        ));
    }
    Ok(())
}

/// Validate that an upstream port is in the valid TCP range (1..=65535).
fn validate_upstream_port(port: u16) -> Result<(), AppError> {
    if port == 0 {
        return Err(AppError::Validation("upstream port must be > 0".into()));
    }
    Ok(())
}

/// Write an Nginx `upstream` block configuration file.
///
/// This creates a file at `/etc/nginx/conf.d/upstream-{name}.conf` with the
/// upstream definition that can be referenced in server blocks.
///
/// All backend host and port values are validated before being interpolated
/// into the config to prevent Nginx directive injection.
pub async fn write_upstream_block(
    name: &str,
    backends: &[(String, u16, Option<u32>)], // (host, port, weight)
    algorithm: &str,                         // "round_robin", "least_conn", "ip_hash"
) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        validate_config_safe(name, "Upstream name")?;
        for (host, port, _weight) in backends {
            validate_upstream_host(host)?;
            validate_upstream_port(*port)?;
        }
        return crate::services::webserver::miraserve::write_lb(name, backends, algorithm).await;
    }
    validate_config_safe(name, "Upstream name")?;

    // Validate all backend entries before generating config.
    for (host, port, _weight) in backends {
        validate_upstream_host(host)?;
        validate_upstream_port(*port)?;
    }

    let block = render_upstream_block(name, backends, algorithm);

    let conf_path = format!("/etc/nginx/conf.d/upstream-{name}.conf");
    sudo_write(&conf_path, &block).await?;

    Ok(())
}

/// The text of an upstream block. `backends`: `(host, port, weight)`.
pub(crate) fn render_upstream_block(name: &str, backends: &[(String, u16, Option<u32>)], algorithm: &str) -> String {
    let mut block = format!("# Managed by Amira Solo\nupstream {name} {{\n");

    match algorithm {
        "least_conn" => block.push_str("    least_conn;\n"),
        "ip_hash" => block.push_str("    ip_hash;\n"),
        _ => {} // round_robin is default
    }

    for (host, port, weight) in backends {
        let weight_str = weight.map(|w| format!(" weight={w}")).unwrap_or_default();
        block.push_str(&format!("    server {host}:{port}{weight_str};\n"));
    }

    block.push_str("}\n");
    block
}

/// Remove an upstream block configuration file. Only when no site proxies
/// to it any more: a site's `proxy_pass http://<name>` to a missing upstream
/// makes `nginx -t` fail for the whole server.
pub async fn remove_upstream_block(name: &str) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::remove_lb(name).await;
    }
    validate_config_safe(name, "Upstream name")?;

    sudo_rm(&upstream_block_path(name)).await?;

    Ok(())
}

/// Whether `upstream-<name>.conf` exists.
pub async fn upstream_block_exists(name: &str) -> bool {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::lb_exists(name).await;
    }
    validate_config_safe(name, "Upstream name").is_ok() && sudo_file_exists(&upstream_block_path(name)).await
}

/// Where the `upstream <name>` block of a load balancer lives.
#[must_use]
pub fn upstream_block_path(name: &str) -> String {
    format!("/etc/nginx/conf.d/upstream-{name}.conf")
}

/// An upstream with no usable server: Nginx accepts it and the site that
/// proxies to it answers 502, while every other site keeps working. Used
/// when a balancer is switched off or has no enabled backend left (removing
/// the file instead broke `nginx -t` for the whole server).
#[must_use]
pub fn render_parked_upstream(name: &str) -> String {
    format!(
        "# Managed by Amira Solo — no backend is switched on: this site answers 502\n\
         upstream {name} {{\n    server 127.0.0.1:9 down;\n}}\n"
    )
}

/// Write [`render_parked_upstream`] for `name`.
pub async fn write_parked_upstream_block(name: &str) -> Result<(), AppError> {
    validate_config_safe(name, "Upstream name")?;
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(AppError::Validation("Invalid upstream name".to_owned()));
    }
    sudo_write(&upstream_block_path(name), &render_parked_upstream(name)).await
}

// ---------------------------------------------------------------------------
// ModSecurity integration
// ---------------------------------------------------------------------------

/// Enable or disable ModSecurity for a domain by writing an include file.
pub async fn configure_modsecurity(paths: &PathsConfig, domain: &str, enabled: bool) -> Result<(), AppError> {
    crate::services::webserver::require_nginx("waf")?;
    validate_config_safe(domain, "Domain name")?;

    let snippets_dir = format!("{}/{domain}", paths.nginx_snippets_dir);
    let modsec_conf = format!("{snippets_dir}/modsecurity.conf");

    use crate::services::modsecurity::HOST_GUARD_FILE;
    let guard = format!("{snippets_dir}/{HOST_GUARD_FILE}");
    if enabled {
        sudo_mkdir(&snippets_dir).await?;
        // The Host guard first (it sorts before every other snippet).
        sudo_write(&guard, crate::services::modsecurity::HOST_GUARD_SNIPPET).await?;
        sudo_write(&modsec_conf, crate::services::modsecurity::SITE_SNIPPET).await?;
    } else {
        sudo_rm(&modsec_conf).await?;
        sudo_rm(&guard).await?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Extract SSL certificate and key paths from an existing Nginx server block.
/// The document root of an existing server block (`root …;`), if any.
pub(crate) fn extract_root(config: &str) -> Option<String> {
    config.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("root ")?;
        let root = rest.trim().strip_suffix(';')?.trim();
        validate_docroot_safe(root).is_ok().then(|| root.to_owned())
    })
}

/// The app port of a reverse-proxy server block
/// ([`generate_proxy_server_block`]: `proxy_pass http://127.0.0.1:<port>;`).
pub(crate) fn extract_app_upstream_port(config: &str) -> Option<u16> {
    config.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("proxy_pass http://127.0.0.1:")?;
        rest.strip_suffix(';')?.parse().ok()
    })
}

pub(crate) fn extract_ssl_paths(content: &str) -> (Option<String>, Option<String>) {
    let mut cert = None;
    let mut key = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("ssl_certificate ") && !trimmed.starts_with("ssl_certificate_key") {
            // ssl_certificate /path/to/cert.pem;
            cert = trimmed
                .strip_prefix("ssl_certificate ")
                .and_then(|s| s.strip_suffix(';'))
                .map(|s| s.trim().to_string());
        } else if trimmed.starts_with("ssl_certificate_key ") {
            key = trimmed
                .strip_prefix("ssl_certificate_key ")
                .and_then(|s| s.strip_suffix(';'))
                .map(|s| s.trim().to_string());
        }
    }
    (cert, key)
}

/// Get the Nginx version string.
pub async fn get_version() -> Result<String, AppError> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::version().await.map(|v| format!("MiraServe {v}"));
    }
    let output = tokio::process::Command::new("nginx")
        .arg("-v")
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("nginx -v failed: {e}")))?;

    // nginx -v writes to stderr.
    let version = String::from_utf8_lossy(&output.stderr).to_string();
    Ok(version.trim().to_string())
}

/// Check if Nginx service is running.
pub async fn is_running() -> bool {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::is_running().await;
    }
    crate::sudo::Sudo::new()
        .args(["systemctl", "is-active", "--quiet", "nginx"])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Fixtures other modules' template tests use.
#[cfg(test)]
pub(crate) mod tests_support {
    /// A PHP site's server block as the panel writes it.
    pub(crate) fn php_site(domain: &str, user: &str) -> String {
        super::generate_http_server_block(domain, &format!("/home/{user}/public_html/{domain}"), user, "8.3",
            "/etc/nginx/amira.d", "/opt/amira-solo/acme-challenges", "", false)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn php_site_fixture_is_the_panel_template() {
        assert!(super::tests_support::php_site("a.example", "usr_a").contains("fpm-usr_a.sock"));
    }

    /// Every configuration text the panel generates passes the root
    /// helper's content check for the file it is written to.
    #[test]
    fn generated_config_passes_the_root_helper() {
        use crate::sudo::helper_accepts;
        let ok = |path: &str, text: &str| {
            if let Err(e) = helper_accepts(path, text) {
                panic!("{path}: {e}\n---\n{text}");
            }
        };
        let site = "/etc/nginx/sites-available/example.com.conf";
        let snip = "/etc/nginx/amira.d/example.com";
        let root = "/home/usr_admin/public_html/example.com";
        for redirect in [false, true] {
            ok(site, &super::generate_http_server_block("example.com", root, "usr_admin", "8.3", "/etc/nginx/amira.d",
                "/opt/amira-solo/acme-challenges", "fastcgi_param PHP_VALUE \"upload_max_filesize=64M\";", redirect));
        }
        let ssl = format!(
            "{}\n{}",
            super::generate_http_server_block("example.com", root, "usr_admin", "8.3", "/etc/nginx/amira.d",
                "/opt/amira-solo/acme-challenges", "", true),
            super::generate_ssl_server_block("example.com", root, "usr_admin", "8.3",
                "/opt/amira-solo/ssl/certs/example.com/fullchain.pem", "/opt/amira-solo/ssl/certs/example.com/privkey.pem",
                "/etc/nginx/amira.d", "")
        );
        ok(site, &ssl);
        ok(&format!("{site}.presuspend"), &ssl);
        ok(site, &super::render_suspended_server_block(&ssl, "example.com").unwrap());
        ok(&format!("{snip}/php-fastcgi.inc"), &super::php_fastcgi_body("usr_admin", "8.3", ""));
        ok(site, &ssl);
        for (target, cert) in [("127.0.0.1:3000", None), ("amira_lb_0a1b2c3d4e5f60718293a4b5c6d7e8f9", Some("/opt/amira-solo/ssl/certs/app.example/fullchain.pem"))] {
            ok("/etc/nginx/sites-available/app.example.conf", &super::generate_proxy_server_block(
                "app.example", target, "/etc/nginx/amira.d", "/opt/amira-solo/acme-challenges",
                cert, cert.map(|_| "/opt/amira-solo/ssl/certs/app.example/privkey.pem"), false));
        }
        // A suspended proxied site round-trips — its
        // backup and its 503 text (which keeps the proxy_pass) pass the
        // helper with the site's port in the list; suspend and unsuspend
        // write them through config-put (never the helper's cp / mv, which
        // carry no account and refuse every site file).
        let proxied = super::generate_proxy_server_block("app.example", "127.0.0.1:3001", "/etc/nginx/amira.d", "/opt/amira-solo/acme-challenges",
            Some("/opt/amira-solo/ssl/certs/app.example/fullchain.pem"), Some("/opt/amira-solo/ssl/certs/app.example/privkey.pem"), true);
        ok("/etc/nginx/sites-available/app.example.conf.presuspend", &proxied);
        let suspended = super::render_suspended_server_block(&proxied, "app.example").unwrap();
        assert!(suspended.contains("127.0.0.1:3001"), "{suspended}");
        ok("/etc/nginx/sites-available/app.example.conf", &suspended);
        ok("/etc/nginx/sites-available/app.example.conf", &proxied);
        let src = include_str!("nginx.rs");
        for f in ["pub async fn suspend_server_block", "pub async fn unsuspend_server_block"] {
            let body = &src[src.find(f).unwrap()..];
            let body = &body[..body.find("\n}\n").unwrap()];
            assert!(!body.contains("\"cp\"") && !body.contains("\"mv\"") && body.contains("sudo_write("), "{f}");
        }
        // A site sent to a local app, with its certificate: port 80 redirects.
        ok("/etc/nginx/sites-available/app.example.conf", &super::generate_proxy_server_block(
            "app.example", "127.0.0.1:3000", "/etc/nginx/amira.d", "/opt/amira-solo/acme-challenges",
            Some("/opt/amira-solo/ssl/certs/app.example/fullchain.pem"), Some("/opt/amira-solo/ssl/certs/app.example/privkey.pem"), true));
        ok("/etc/nginx/conf.d/upstream-amira_lb_0a1b.conf", &super::render_parked_upstream("amira_lb_0a1b"));
        ok("/etc/nginx/conf.d/amira-forwarded-proto.conf", super::FORWARDED_PROTO_CONF);
        ok("/etc/nginx/conf.d/amira-log-format.conf", super::LOG_FORMAT_CONF);
        ok("/etc/php/8.3/fpm/pool.d/usr_admin.conf", &super::php_fpm_pool_config("usr_admin", "8.3", 4, 256, true));
        ok("/etc/php/8.3/fpm/pool.d/usr_admin.conf", &super::php_fpm_pool_config("usr_admin", "8.3", 4, 256, false));
        ok("/etc/nginx/sites-available/webmail.conf", &crate::services::webmail::vhost::render(
            "webmail.example.com", "/opt/amira-solo/ssl/certs/webmail.example.com/fullchain.pem",
            "/opt/amira-solo/ssl/certs/webmail.example.com/privkey.pem", "/opt/amira-solo/acme-challenges", "'sha256-abc'"));
        ok("/etc/nginx/conf.d/amira-cf-origin.conf", &crate::services::cloudflare_protection::render_origin_conf(
            &["173.245.48.0/20".to_owned(), "2400:cb00::/32".to_owned()]));
        ok(&format!("{snip}/cloudflare-origin.conf"), crate::services::cloudflare_protection::SNIPPET_CONTENT);
        ok("/etc/nginx/conf.d/amira-modsecurity.conf", &crate::services::modsecurity::http_rules_conf());
        ok(&format!("{snip}/modsecurity.conf"), crate::services::modsecurity::SITE_SNIPPET);
        ok("/etc/modsecurity/modsecurity.conf", &crate::services::modsecurity::render_modsec_conf(
            true, &["942100".to_owned()], &[], "SecRule REQUEST_URI \"@contains /xmlrpc.php\" \"id:9100001,phase:1,deny\""));
        // The WordPress REST method-override rule (in the defaults
        // above) passes the helper; the defaults alone too.
        ok("/etc/modsecurity/modsecurity.conf", &crate::services::modsecurity::render_modsec_conf(true, &[], &[], ""));
        ok(&format!("{snip}/wp-xmlrpc.conf"), &crate::services::wp_toolkit::xmlrpc_snippet("/blog"));
        ok(&format!("{snip}/wp-xmlrpc.conf"), &crate::services::wp_toolkit::xmlrpc_snippet("/"));
        ok(&format!("{snip}/spa.conf"), crate::services::deploy_upload::SPA_CONF);
        ok("/etc/nginx/amira-blocklist.geo", &crate::services::web_guard::render_blocklist_geo(
            &["203.0.113.7/32".to_owned(), "2001:db8::/64".to_owned()]));
    }

    /// What the helper must refuse even though nginx would load it.
    #[test]
    fn root_helper_refuses_snippets_that_read_or_write_as_root() {
        use crate::sudo::helper_accepts;
        let root = "/home/usr_admin/public_html/example.com";
        helper_accepts("/etc/nginx/sites-available/example.com.conf",
            &super::generate_http_server_block("example.com", root, "usr_admin", "8.3", "/etc/nginx/amira.d",
                "/opt/amira-solo/acme-challenges", "", false)).unwrap();
        for bad in [
            "xslt_stylesheet /etc/shadow;", "xml_entities /etc/shadow;", "modsecurity_rules_remote k https://x/r;",
            "modsecurity_rules 'SecAuditLog /etc/cron.d/x';", "proxy_ssl_crl /etc/shadow;",
            "grpc_ssl_certificate /etc/shadow;", "uwsgi_ssl_password_file /etc/shadow;",
            "location /x { root /; autoindex on; }", "location /x { alias /etc/; }",
            "location /x { fastcgi_pass unix:/run/php/php8.3-fpm-usr_bob.sock; }",
            "location /x { proxy_pass http://unix:/var/run/docker.sock:/; }", "location /x { proxy_store on; }",
            "access_log /var/log/nginx/$host.log;", "client_body_temp_path /etc 1 2;", "load_module /tmp/x.so;",
        ] {
            assert!(helper_accepts("/etc/nginx/amira.d/example.com/custom.conf", bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn site_blocks_follow_only_owner_symlinks() {
        let http = super::generate_http_server_block("a.example", "/home/usr_a/public_html", "usr_a", "8.3", "/etc/nginx/amira.d", "/opt/amira-solo/acme-challenges", "", false);
        assert!(http.contains("    disable_symlinks if_not_owner from=/home/usr_a;\n"), "{http}");
        assert!(!http.contains("from=$document_root"));
        let ssl = super::generate_ssl_server_block("a.example", "/home/usr_a/public_html/a.example", "usr_a", "8.3", "/c.pem", "/k.pem", "/etc/nginx/amira.d", "");
        assert!(ssl.contains("    disable_symlinks if_not_owner from=/home/usr_a;\n"), "{ssl}");
        // Never a `from=` that the tenant controls, never a prefix of another home.
        assert_eq!(super::symlink_guard("/home/usr_ab/public_html", "usr_a"), "disable_symlinks if_not_owner;");
        assert_eq!(super::symlink_guard("/srv/www", "usr_a"), "disable_symlinks if_not_owner;");
        assert_eq!(super::symlink_guard("/home/usr_a", "usr_a"), "disable_symlinks if_not_owner;");
    }


    #[test]
    fn extract_root_reads_the_server_block_root() {
        let conf = "server {\n    server_name a.example www.a.example;\n    root /home/usr_admin/public_html/cpanel-x/public_html;\n    index index.php;\n}\n";
        assert_eq!(
            super::extract_root(conf).as_deref(),
            Some("/home/usr_admin/public_html/cpanel-x/public_html")
        );
        assert_eq!(super::extract_root("server { }"), None);
        assert_eq!(super::extract_root("    root relative/path;"), None);
        assert_eq!(super::extract_root("    root /home/u/../../etc;"), None);
        assert!(super::validate_docroot_safe("/home/u/public_html/a b").is_err());
    }

    use super::*;

    /// Every template that loads the site's snippets
    /// loads the WAF Host guard first, right after `server_name`; an older
    /// site file gets the same line once (and nothing changes after that).
    #[test]
    fn the_host_guard_is_included_before_every_snippet() {
        let d = "/etc/nginx/amira.d";
        let guard = host_guard_include(d, "example.com");
        assert_eq!(guard, "include /etc/nginx/amira.d/example.com/amira-waf-host*.inc;");
        let blocks = [
            generate_http_server_block("example.com", "/home/u/public_html/example.com", "u", "8.3", d, "/acme", "", false),
            generate_ssl_server_block("example.com", "/home/u/public_html/example.com", "u", "8.3", "/c.pem", "/k.pem", d, ""),
            generate_proxy_server_block("example.com", "127.0.0.1:3000", d, "/acme", None, None, false),
            generate_proxy_server_block("example.com", "127.0.0.1:3000", d, "/acme", Some("/c.pem"), Some("/k.pem"), false),
        ];
        let wildcard = "include /etc/nginx/amira.d/example.com/*.conf;";
        for b in &blocks {
            for server in b.split("server {").skip(1).filter(|s| s.contains(wildcard)) {
                let g = server.find(&guard).expect("the guard include");
                assert!(g < server.find(wildcard).unwrap() && g > server.find("server_name ").unwrap(), "{server}");
                assert!(!server[..g].lines().any(|l| l.trim_start().starts_with("rewrite") || l.trim_start().starts_with("if ") || l.trim_start().starts_with("include ")), "{server}");
            }
            assert_eq!(with_host_guard(b, d, "example.com"), None, "already there");
        }
        // A site file of an older release: the line is added once.
        let old = blocks[1].replace(&format!("    # WAF Host guard first: before every snippet.\n    {guard}\n"), "");
        assert!(!old.contains(&guard));
        let new = with_host_guard(&old, d, "example.com").expect("added");
        assert_eq!(new.matches(&guard).count(), new.matches(wildcard).count());
        assert_eq!(with_host_guard(&new, d, "example.com"), None);
        // A site file of a 1.30 test build: its `-amira-waf-host*.conf`
        // line is replaced by the current include.
        let test_build = blocks[1].replace(&guard, "include /etc/nginx/amira.d/example.com/-amira-waf-host*.conf;");
        let healed = with_host_guard(&test_build, d, "example.com").expect("healed");
        assert!(!healed.contains("-amira-waf-host") && healed.matches(&guard).count() == healed.matches(wildcard).count(), "{healed}");
        // Another site's wildcard is not this site's: nothing added.
        assert_eq!(with_host_guard(&old.replace("example.com/*.conf", "other.test/*.conf"), d, "example.com"), None);
    }

    #[test]
    fn php_sites_refuse_php_from_wordpress_uploads() {
        let http = generate_http_server_block("example.com", "/home/u/public_html/example.com", "u", "8.3", "/etc/nginx/amira.d", "/acme", "", false);
        let ssl = generate_ssl_server_block("example.com", "/home/u/public_html/example.com", "u", "8.3", "/c.pem", "/k.pem", "/etc/nginx/amira.d", "");
        for block in [&http, &ssl] {
            let deny = block.find(UPLOADS_PHP_DENY_MARKER).expect("uploads deny");
            let php = block.find("location ~ \\.php$ {").expect("php location");
            assert!(deny < php, "the deny must come first (regex locations match in order)");
            assert_eq!(with_uploads_php_deny(block), None, "already current");
        }
        // The regex refuses the usual web-shell names, not images.
        let re = regex_lite::Regex::new(r"(?i)/wp-content/uploads/.*\.(?:php\d*|phtml|phar|pht|phps)$").unwrap();
        for bad in ["/wp-content/uploads/2026/10/x.php", "/blog/wp-content/uploads/a.PHP", "/wp-content/uploads/s.php7", "/wp-content/uploads/s.phtml", "/wp-content/uploads/s.phar"] {
            assert!(re.is_match(bad), "{bad}");
        }
        for ok in ["/wp-content/uploads/2026/10/x.jpg", "/wp-content/plugins/p/x.php", "/index.php"] {
            assert!(!re.is_match(ok), "{ok}");
        }
    }

    #[test]
    fn existing_php_blocks_get_the_uploads_deny_once() {
        let old = "# Managed by Amira Solo — do not edit manually\nserver {\n    root /x;\n\n    # PHP processing via PHP-FPM\n    location ~ \\.php$ {\n        try_files $uri =404;\n    }\n}\n\nserver {\n    listen 443 ssl;\n    location ~ \\.php$ {\n    }\n}\n";
        let new = with_uploads_php_deny(old).expect("changed");
        assert_eq!(new.matches(UPLOADS_PHP_DENY_MARKER).count(), 2, "{new}");
        assert!(new.find(UPLOADS_PHP_DENY_MARKER).unwrap() < new.find("location ~ \\.php$ {").unwrap());
        assert!(new.contains("    location ~* /wp-content/uploads/"));
        assert_eq!(with_uploads_php_deny(&new), None, "idempotent");
        // Proxy (app) blocks and hand-written files are left alone.
        let proxy = generate_proxy_server_block("example.com", "127.0.0.1:3000", "/etc/nginx/amira.d", "/acme", None, None, false);
        assert_eq!(with_uploads_php_deny(&proxy), None);
        assert_eq!(with_uploads_php_deny("server {\n    location ~ \\.php$ {\n    }\n}\n"), None);
    }

    /// A site with a certificate sent to a local app
    /// keeps the files site's port-80 server (ACME
    /// challenge + 301), byte for byte. Without a certificate there is
    /// nothing to redirect to; an app's proxy is unchanged.
    #[test]
    fn a_local_proxy_keeps_the_sites_https_redirect() {
        let files = generate_http_server_block("example.com", "/home/u/public_html/example.com", "u", "8.3", "/etc/nginx/amira.d", "/acme", "", true);
        let port80 = |c: &str| c.split("\nserver {\n    listen 443").next().unwrap().to_owned();
        let lp = generate_proxy_server_block("example.com", "127.0.0.1:18877", "/etc/nginx/amira.d", "/acme", Some("/c.pem"), Some("/k.pem"), true);
        let after_header = |c: &str| c.split_once('\n').unwrap().1.to_owned();
        assert_eq!(after_header(&port80(&lp)), after_header(&files), "{lp}");
        assert!(port80(&lp).contains("return 301 https://$host$request_uri;") && !port80(&lp).contains("proxy_pass"));
        assert_eq!(lp.matches("proxy_pass http://127.0.0.1:18877;").count(), 1, "only the HTTPS server proxies");
        assert_eq!(extract_proxy_target(&lp).as_deref(), Some("127.0.0.1:18877"));
        assert!(lp.starts_with("# Managed by Amira Solo — reverse proxy\n"));
        let no_cert = generate_proxy_server_block("example.com", "127.0.0.1:18877", "/etc/nginx/amira.d", "/acme", None, None, true);
        assert_eq!(no_cert, generate_proxy_server_block("example.com", "127.0.0.1:18877", "/etc/nginx/amira.d", "/acme", None, None, false));
        let app = generate_proxy_server_block("example.com", "127.0.0.1:12000", "/etc/nginx/amira.d", "/acme", Some("/c.pem"), Some("/k.pem"), false);
        assert_eq!(app.matches("proxy_pass").count(), 2, "an app's proxy serves port 80 as before");
    }

    #[test]
    fn app_domains_are_recognised_by_their_proxy_port() {
        let proxy = generate_proxy_server_block("example.com", "127.0.0.1:12000", "/etc/nginx/amira.d", "/acme", None, None, false);
        assert_eq!(extract_proxy_target(&proxy).as_deref(), Some("127.0.0.1:12000"));
        let php = generate_http_server_block("example.com", "/home/u/public_html/example.com", "u", "8.3", "/etc/nginx/amira.d", "/acme", "", false);
        assert_eq!(extract_proxy_target(&php), None);
    }

    /// One tenant's broken site is found from `nginx -t`
    /// output and only that site is taken offline; the panel's own site,
    /// webmail and http-level files never are.
    #[test]
    fn broken_site_is_found_in_nginx_test_output() {
        let se = "/etc/nginx/sites-enabled";
        let sn = "/etc/nginx/amira.d";
        let out = "nginx: [emerg] host not found in upstream \"qar6l_test_qalb\" in /etc/nginx/sites-enabled/qar6l.test.conf:14\n\
                   nginx: configuration file /etc/nginx/nginx.conf test failed\n";
        assert_eq!(broken_site_from_test_output(out, se, sn), None);
        let own = "nginx: [emerg] invalid number of arguments in \"root\" directive in /etc/nginx/sites-enabled/qar6l.test.conf:14\n";
        assert_eq!(broken_site_from_test_output(own, se, sn).as_deref(), Some("qar6l.test"));
        let snip = "nginx: [emerg] unknown directive \"bogus\" in /etc/nginx/amira.d/shop.example.com/custom.conf:3\n";
        assert_eq!(broken_site_from_test_output(snip, se, sn).as_deref(), Some("shop.example.com"));
        // Errors about something outside the site's own content (a removed
        // upstream, a missing include) may be someone else's doing: never
        // a reason to take this site offline.
        let missing = "nginx: [emerg] open() \"/etc/nginx/x.inc\" failed (2: No such file or directory) in /etc/nginx/sites-enabled/a.example.conf:20\n";
        assert_eq!(broken_site_from_test_output(missing, se, sn), None);
        for never in [
            "nginx: [emerg] bad in /etc/nginx/sites-enabled/amira-solo-panel.conf:3\n",
            "nginx: [emerg] bad in /etc/nginx/sites-enabled/webmail.conf:3\n",
            "nginx: [emerg] bad in /etc/nginx/sites-enabled/default:3\n",
            "nginx: [emerg] bad in /etc/nginx/conf.d/amira-guard.conf:3\n",
            "nginx: [emerg] bad in /etc/nginx/sites-enabled/../nginx.conf:3\n",
            "nginx: [warn] something in /etc/nginx/sites-enabled/a.example.conf:3\n",
        ] {
            assert_eq!(broken_site_from_test_output(never, se, sn), None, "{never}");
        }
    }

    #[test]
    fn parked_upstream_answers_without_backends() {
        let p = render_parked_upstream("example_com_lb1");
        assert!(p.contains("upstream example_com_lb1 {\n    server 127.0.0.1:9 down;\n}"), "{p}");
        assert_eq!(upstream_block_path("example_com_lb1"), "/etc/nginx/conf.d/upstream-example_com_lb1.conf");
    }

    /// A load balancer site proxies to its upstream block (the
    /// authorized backends), never to 127.0.0.1:<first backend's port>;
    /// SSL regeneration keeps that target.
    #[test]
    fn load_balancer_sites_proxy_to_their_upstream() {
        let lb = generate_proxy_server_block("example.com", "example_com_lb1", "/etc/nginx/amira.d", "/acme", Some("/c.pem"), Some("/k.pem"), false);
        assert_eq!(lb.matches("proxy_pass http://example_com_lb1;").count(), 2, "{lb}");
        assert!(!lb.contains("127.0.0.1"));
        assert_eq!(extract_proxy_target(&lb).as_deref(), Some("example_com_lb1"));
        // Anything else after proxy_pass is not taken over.
        assert_eq!(extract_proxy_target("proxy_pass http://10.0.0.1:80;"), None);
        assert_eq!(extract_proxy_target("proxy_pass http://127.0.0.1:x;"), None);
    }

    #[test]
    fn upgrade_script_writes_the_same_forwarded_proto_maps() {
        let upgrade = include_str!("../../../../installer/solo/upgrade.sh");
        assert!(
            upgrade.contains(FORWARDED_PROTO_CONF),
            "installer/solo/upgrade.sh must write FORWARDED_PROTO_CONF verbatim"
        );
    }

    #[test]
    fn installer_writes_the_same_log_format() {
        let nginx_sh = include_str!("../../../../installer/solo/lib/nginx.sh");
        assert!(
            nginx_sh.contains(LOG_FORMAT_CONF),
            "installer/solo/lib/nginx.sh must write LOG_FORMAT_CONF verbatim"
        );
        // A 404 is not an error line (one per request filled the disk).
        assert!(LOG_FORMAT_CONF.lines().any(|l| l == "log_not_found off;"));
    }

    /// A server whose http context sets
    /// log_not_found already gets the file without ours (no duplicate).
    #[test]
    fn an_http_level_log_not_found_elsewhere_is_found() {
        let conf = "user www-data;\nevents { worker_connections 1024; }\nhttp {\n    sendfile on;\n    log_not_found off; # mine\n    include /etc/nginx/conf.d/*.conf;\n}\n";
        assert!(sets_log_not_found_in_http(conf, true));
        // In a server or location block, in a comment, quoted in a map: not http-level.
        for not in [
            "http {\n    server { log_not_found off; }\n}\n",
            "http {\n    # log_not_found off;\n}\n",
            "http {\n    map $uri $x { log_not_found 1; }\n}\n",
            "log_not_found off;\nhttp { }\n",
            "http {\n    access_log off; error_log /x;\n}\n",
        ] {
            assert!(!sets_log_not_found_in_http(not, true), "{not}");
        }
        // A conf.d file is included inside http: its top level counts.
        assert!(sets_log_not_found_in_http("log_not_found   off ;\n", false));
        assert!(sets_log_not_found_in_http("'log_not_found' off;", false));
        assert!(!sets_log_not_found_in_http("server { log_not_found off; }", false));
        assert!(sets_log_not_found_in_http(LOG_FORMAT_CONF, false));
        assert!(!sets_log_not_found_in_http(LOG_FORMAT_CONF_BASE, false));
    }

    #[test]
    fn the_log_format_file_without_log_not_found_is_its_first_part() {
        let rest = LOG_FORMAT_CONF.strip_prefix(LOG_FORMAT_CONF_BASE).expect("the base is a prefix");
        // upgrade.sh cuts the file at this line to get the base.
        assert!(rest.starts_with("# A request for a file that does not exist"), "{rest}");
        assert!(!LOG_FORMAT_CONF_BASE.contains("# A request for a file that does not exist"));
        let upgrade = include_str!("../../../../installer/solo/upgrade.sh");
        assert!(upgrade.contains("sed '/^# A request for a file that does not exist/,$d'"));
    }

    #[tokio::test]
    async fn a_log_not_found_in_another_conf_d_file_or_nginx_conf_counts() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_str().unwrap();
        std::fs::create_dir_all(d.path().join("conf.d")).unwrap();
        std::fs::write(d.path().join("nginx.conf"), "http {\n include conf.d/*.conf;\n}\n").unwrap();
        std::fs::write(d.path().join("conf.d/amira-log-format.conf"), LOG_FORMAT_CONF).unwrap();
        assert!(!http_sets_log_not_found_elsewhere(dir).await, "our own file does not count");
        std::fs::write(d.path().join("conf.d/admin.conf"), "log_not_found off;\n").unwrap();
        assert!(http_sets_log_not_found_elsewhere(dir).await);
        std::fs::remove_file(d.path().join("conf.d/admin.conf")).unwrap();
        std::fs::write(d.path().join("nginx.conf"), "http {\n log_not_found off;\n}\n").unwrap();
        assert!(http_sets_log_not_found_elsewhere(dir).await);
    }

    #[test]
    fn upgrade_script_writes_the_same_log_format() {
        let upgrade = include_str!("../../../../installer/solo/upgrade.sh");
        assert!(
            upgrade.contains(LOG_FORMAT_CONF),
            "installer/solo/upgrade.sh (nginx_log_not_found_step) must write LOG_FORMAT_CONF verbatim"
        );
    }

    #[test]
    fn templates_log_with_the_analytics_format() {
        let php = generate_http_server_block("example.com", "/home/u/public_html/example.com", "u", "8.3", "/etc/nginx/amira.d", "/acme", "", false);
        assert!(php.contains("access_log /var/log/nginx/example.com.access.log amira;"));
        assert!(!php.contains(" combined;"));
        let proxy = generate_proxy_server_block("example.com", "127.0.0.1:3000", "/etc/nginx/amira.d", "/acme", None, None, false);
        assert!(proxy.contains("access_log /var/log/nginx/example.com.access.log amira;"));
    }

    #[test]
    fn existing_site_blocks_switch_to_the_analytics_format() {
        let old = "server {\n    access_log /var/log/nginx/a.example.access.log combined;\n}\nserver {\n    access_log /var/log/nginx/a.example.access.log  combined ;\n    access_log /var/log/other.log combined;\n}\n";
        let new = switch_access_log_format(old).unwrap();
        assert_eq!(new.matches("a.example.access.log amira;").count(), 2);
        assert!(new.contains("access_log /var/log/other.log combined;"), "only site access logs");
        assert_eq!(switch_access_log_format(&new), None, "no-op when current");
    }

    #[test]
    fn php_and_proxy_templates_use_the_forwarded_scheme() {
        let inc = php_fastcgi_body("usr_test", "8.3", "");
        assert!(inc.contains("fastcgi_param HTTPS $amira_https if_not_empty;"));
        assert!(inc.contains("fastcgi_param REQUEST_SCHEME $amira_scheme;"));
        let proxy = generate_proxy_server_block("example.com", "127.0.0.1:3000", "/etc/nginx/amira.d", "/acme", None, None, false);
        assert!(proxy.contains("X-Forwarded-Proto $amira_scheme;"));
        assert!(!proxy.contains("X-Forwarded-Proto $scheme;"));
    }

    #[test]
    fn test_validate_config_safe() {
        assert!(validate_config_safe("example.com", "test").is_ok());
        assert!(validate_config_safe("my-site.example.com", "test").is_ok());
        assert!(validate_config_safe("usr_admin", "test").is_ok());
        assert!(validate_config_safe("domain with spaces", "test").is_err());
        assert!(validate_config_safe("evil;rm -rf /", "test").is_err());
        assert!(validate_config_safe("../../../etc/passwd", "test").is_err());
    }

    #[test]
    fn http2_only_on_fixed_nginx() {
        for v in ["1.24.0", "1.18.0", "1.30.6", "1.31.8", "1.9.5", ""] {
            assert!(!nginx_version_has_http2_fix(v), "{v}");
        }
        for v in ["1.30.7", "1.31.9", "1.32.0", "1.33.1", "2.0.0"] {
            assert!(nginx_version_has_http2_fix(v), "{v}");
        }
    }

    #[test]
    fn test_extract_ssl_paths() {
        let config = r#"
server {
    listen 443 ssl http2;
    ssl_certificate /opt/amira-solo/ssl/certs/example.com/fullchain.pem;
    ssl_certificate_key /opt/amira-solo/ssl/certs/example.com/privkey.pem;
}
"#;
        let (cert, key) = extract_ssl_paths(config);
        assert_eq!(
            cert.as_deref(),
            Some("/opt/amira-solo/ssl/certs/example.com/fullchain.pem")
        );
        assert_eq!(
            key.as_deref(),
            Some("/opt/amira-solo/ssl/certs/example.com/privkey.pem")
        );
    }

    #[test]
    fn test_extract_ssl_paths_no_ssl() {
        let config = "server {\n    listen 80;\n}\n";
        let (cert, key) = extract_ssl_paths(config);
        assert!(cert.is_none());
        assert!(key.is_none());
    }

    #[test]
    fn suspended_server_block_preserves_tls_and_is_idempotent() {
        let current = r#"server {
    listen 443 ssl;
    ssl_certificate /cert.pem;
    location / { try_files $uri /index.php; }
}
"#;
        let suspended = render_suspended_server_block(current, "example.test").unwrap();
        assert!(suspended.contains(ACCOUNT_SUSPEND_MARKER));
        assert!(suspended.contains("return 503"));
        assert!(suspended.contains("ssl_certificate /cert.pem"));
        assert_eq!(
            render_suspended_server_block(&suspended, "example.test").unwrap(),
            suspended
        );
        assert!(render_suspended_server_block("not a server", "example.test").is_err());
    }

    /// nginx's syntax, not line shapes.
    #[test]
    fn every_valid_server_block_layout_is_suspended() {
        for block in [
            "server { listen 443 ssl; }",
            "server\n{\n    listen 443 ssl;\n}",
            "server # HTTPS\n  # more\n{ listen 443 ssl;\n}",
            "server\t\t{\t# x\n listen 443 ssl;\n}",
            "server{listen 443 ssl;}",
            "\"server\" { listen 443 ssl; }",
            "'server'\n{\n listen 443 ssl;\n}",
            "server {\r\n    listen 443 ssl;\r\n}",
        ] {
            let site = format!("map $a ${{b}} {{ default \"server {{\"; '}}' 1; }}\nupstream u {{ server 127.0.0.1:1; server unix:/x; }}\n# server {{\nserver {{\n    listen 80;\n    location / {{ proxy_pass http://u${{uri}}; }}\n}}\n{block}\n");
            let out = render_suspended_server_block(&site, "a.test").unwrap();
            assert_eq!(out.matches(ACCOUNT_SUSPEND_MARKER).count(), 2, "{block}:\n{out}");
            assert_eq!(render_suspended_server_block(&out, "a.test").unwrap(), out, "idempotent: {block}");
            let tail = &out[out.rfind(ACCOUNT_SUSPEND_MARKER).unwrap()..];
            assert!(tail.contains("listen 443 ssl"), "inside the second block:\n{out}");
            let without: String = out
                .lines()
                .filter(|l| l.trim() != ACCOUNT_SUSPEND_MARKER && !l.contains("hosting account has been suspended"))
                .collect::<Vec<_>>()
                .join("\n");
            let squash = |t: &str| t.chars().filter(|c| !c.is_whitespace()).collect::<String>();
            assert_eq!(squash(&without), squash(&site), "nothing else changed: {block}");
        }
        assert!(render_suspended_server_block("upstream u { server 1.2.3.4; }", "a.test").is_err());
    }

    /// A site with a certificate has a
    /// port-80 and a port-443 block; BOTH answer 503 while suspended.
    /// Every writer of a site's block
    /// goes through write_site_conf (a suspended site stays 503); only the
    /// suspend/unsuspend functions write `<site>.conf` themselves.
    #[test]
    fn site_blocks_are_written_through_write_site_conf() {
        let src = include_str!("nginx.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        assert_eq!(body.matches("sudo_write(&available_path").count(), 0, "a site block written past write_site_conf");
        for f in ["create_server_block", "regenerate_server_block", "write_proxy_server_block"] {
            let start = body.find(&format!("fn {f}(")).unwrap_or_else(|| panic!("{f}"));
            let rest = &body[start..];
            let end = rest[1..].find("\nasync fn ").or_else(|| rest[1..].find("\npub async fn ")).unwrap_or(rest.len() - 1);
            assert!(rest[..end].contains("write_site_conf(&available_path"), "{f} writes through write_site_conf");
        }
    }

    #[test]
    fn a_suspended_site_with_a_certificate_answers_503_on_both_blocks() {
        let root = "/home/usr_admin/public_html/example.com";
        let ssl = format!(
            "{}\n{}",
            generate_http_server_block("example.com", root, "usr_admin", "8.3", "/etc/nginx/amira.d", "/opt/amira-solo/acme-challenges", "", true),
            generate_ssl_server_block("example.com", root, "usr_admin", "8.3", "/opt/amira-solo/ssl/certs/example.com/fullchain.pem",
                "/opt/amira-solo/ssl/certs/example.com/privkey.pem", "/etc/nginx/amira.d", "")
        );
        let blocks = server_block_starts(&ssl).len();
        assert_eq!(blocks, 2, "{ssl}");
        let suspended = render_suspended_server_block(&ssl, "example.com").unwrap();
        assert_eq!(suspended.matches("return 503 \"This hosting account has been suspended").count(), 2, "{suspended}");
        // Each block's first statement is the 503, the 443 one included.
        let after_443 = &suspended[suspended.find("listen 443").map_or(0, |i| suspended[..i].rfind("server {").unwrap())..];
        assert!(after_443.trim_start_matches("server {").trim_start().starts_with(ACCOUNT_SUSPEND_MARKER), "{after_443}");
        assert_eq!(render_suspended_server_block(&suspended, "example.com").unwrap(), suspended);
        // Suspended by an older version (first block only): the second gets it now.
        let old = ssl.replacen("server {", &format!("server {{\n    {ACCOUNT_SUSPEND_MARKER}\n    return 503 \"This hosting account has been suspended.\\n\";"), 1);
        assert_eq!(render_suspended_server_block(&old, "example.com").unwrap().matches(ACCOUNT_SUSPEND_MARKER).count(), 2);
    }

    #[test]
    fn every_server_block_is_found_whatever_its_spacing_or_comment() {
        for opener in ["server {", "server  {", "server\t{", "\tserver {  ", "server{", "server { # HTTPS", "  server\t{\t# 443", "server {\t\t# HTTPS"] {
            assert_eq!(server_block_starts(opener).len(), 1, "{opener:?}");
        }
        for not in ["server_name a.test;", "# server {", "servers {", "location / {"] {
            assert!(server_block_starts(not).is_empty(), "{not:?}");
        }
        // `server {<TAB><TAB># HTTPS`.
        let site = "server {\n    listen 80;\n}\nserver {\t\t# HTTPS\n    listen 443 ssl;\n}\n";
        let s = render_suspended_server_block(site, "a.test").unwrap();
        assert_eq!(s.matches(ACCOUNT_SUSPEND_MARKER).count(), 2, "{s}");
        assert_eq!(render_suspended_server_block(&s, "a.test").unwrap(), s, "idempotent");
    }

    #[test]
    fn test_generate_http_server_block_contains_key_directives() {
        let block = generate_http_server_block(
            "example.com",
            "/home/usr_web/public_html/example.com",
            "usr_web",
            "8.3",
            "/etc/nginx/amira.d",
            "/opt/amira-solo/acme-challenges",
            "        fastcgi_param PHP_VALUE \"upload_max_filesize=64M\";\n",
            false,
        );
        assert!(block.contains("server_name example.com www.example.com"));
        assert!(block.contains("root /home/usr_web/public_html/example.com"));
        assert!(block.contains("php8.3-fpm-usr_web.sock"));
        assert!(block.contains("include /etc/nginx/amira.d/example.com/*.conf"));
        assert!(block.contains("acme-challenge"));
        // PHP settings must be injected into the PHP location.
        assert!(block.contains("fastcgi_param PHP_VALUE"));
        assert!(block.contains("upload_max_filesize=64M"));
    }

    #[test]
    fn php_include_matches_the_server_block_php_location() {
        let body = php_fastcgi_body("usr_web", "8.3", "        fastcgi_param PHP_VALUE \"memory_limit=256M\";\n");
        assert!(body.contains("fastcgi_pass unix:/run/php/php8.3-fpm-usr_web.sock;"));
        assert!(body.contains("SCRIPT_FILENAME $document_root$fastcgi_script_name"));
        assert!(body.contains("fastcgi_param PHP_VALUE \"memory_limit=256M\";"));
        let paths = PathsConfig { nginx_snippets_dir: "/etc/nginx/amira.d".into(), ..PathsConfig::default() };
        assert_eq!(php_fastcgi_include_path(&paths, "example.com"), "/etc/nginx/amira.d/example.com/php-fastcgi.inc");
    }

    #[test]
    fn acme_challenge_is_never_password_protected() {
        for ssl in [false, true] {
            let block = generate_http_server_block(
                "example.com",
                "/home/usr_web/public_html/example.com",
                "usr_web",
                "8.3",
                "/etc/nginx/amira.d",
                "/opt/amira-solo/acme-challenges",
                "",
                ssl,
            );
            let acme = block.split("location /.well-known/acme-challenge/").nth(1).unwrap();
            assert!(acme.split('}').next().unwrap().contains("auth_basic off;"));
        }
    }

    #[test]
    fn test_http_block_redirects_when_ssl_active() {
        let block = generate_http_server_block(
            "example.com",
            "/home/usr_web/public_html/example.com",
            "usr_web",
            "8.3",
            "/etc/nginx/amira.d",
            "/opt/amira-solo/acme-challenges",
            "",
            true,
        );
        // Redirect mode: ACME still served, everything else 301s, no PHP served.
        assert!(block.contains("return 301 https://$host$request_uri"));
        assert!(block.contains("acme-challenge"));
        assert!(!block.contains("fastcgi_pass"));
    }

    // --- validate_write_path tests ---

    #[test]
    fn test_validate_write_path_allowed_prefixes() {
        use std::path::Path;

        // All allowed prefixes should pass.
        assert!(validate_write_path(Path::new("/etc/nginx/sites-available/example.conf")).is_ok());
        assert!(validate_write_path(Path::new("/etc/php/8.3/fpm/pool.d/usr_web.conf")).is_ok());
        assert!(validate_write_path(Path::new("/etc/modsecurity/modsecurity.conf")).is_ok());
        assert!(validate_write_path(Path::new("/run/php/php8.3-fpm-usr_web.sock")).is_ok());
        assert!(validate_write_path(Path::new(
            "/opt/amira-solo/ssl/certs/example.com/fullchain.pem"
        ))
        .is_ok());
        assert!(validate_write_path(Path::new("/var/cache/nginx/example.com")).is_ok());
    }

    #[test]
    fn test_validate_write_path_rejects_disallowed() {
        use std::path::Path;

        // Arbitrary system paths must be rejected.
        assert!(validate_write_path(Path::new("/etc/passwd")).is_err());
        assert!(validate_write_path(Path::new("/etc/shadow")).is_err());
        assert!(validate_write_path(Path::new("/root/.ssh/authorized_keys")).is_err());
        assert!(validate_write_path(Path::new("/tmp/evil")).is_err());
        assert!(validate_write_path(Path::new("/var/log/nginx/hack")).is_err());
    }

    #[test]
    fn test_validate_write_path_rejects_traversal() {
        use std::path::Path;

        // Path traversal with .. must be rejected even if prefix matches.
        assert!(validate_write_path(Path::new("/etc/nginx/../../etc/passwd")).is_err());
        assert!(validate_write_path(Path::new("/etc/php/../shadow")).is_err());
        assert!(validate_write_path(Path::new("/opt/amira-solo/../../root")).is_err());
    }

    // --- upstream host/port validation tests ---

    #[test]
    fn test_validate_upstream_host_valid() {
        assert!(validate_upstream_host("localhost").is_ok());
        assert!(validate_upstream_host("127.0.0.1").is_ok());
        assert!(validate_upstream_host("::1").is_ok());
        assert!(validate_upstream_host("[::1]").is_ok());
        assert!(validate_upstream_host("my-backend.example.com").is_ok());
        assert!(validate_upstream_host("10.0.0.1").is_ok());
    }

    #[test]
    fn test_validate_upstream_host_rejects_injection() {
        // Semicolons could terminate an Nginx directive.
        assert!(validate_upstream_host("127.0.0.1;").is_err());
        // Braces could open/close Nginx blocks.
        assert!(validate_upstream_host("127.0.0.1}").is_err());
        assert!(validate_upstream_host("{evil").is_err());
        // Quotes could break out of string context.
        assert!(validate_upstream_host("\"evil\"").is_err());
        // Spaces are not valid in hostnames.
        assert!(validate_upstream_host("evil host").is_err());
        // A newline would start a new directive.
        assert!(validate_upstream_host("127.0.0.1\n").is_err());
        // Empty host.
        assert!(validate_upstream_host("").is_err());
    }

    #[test]
    fn test_validate_upstream_port_valid() {
        assert!(validate_upstream_port(1).is_ok());
        assert!(validate_upstream_port(80).is_ok());
        assert!(validate_upstream_port(8080).is_ok());
        assert!(validate_upstream_port(65535).is_ok());
    }

    #[test]
    fn test_validate_upstream_port_rejects_zero() {
        assert!(validate_upstream_port(0).is_err());
    }

    #[test]
    fn test_php_fpm_pool_path() {
        assert_eq!(
            php_fpm_pool_path("usr_admin", "8.3"),
            "/etc/php/8.3/fpm/pool.d/usr_admin.conf"
        );
    }

    #[test]
    fn test_pool_limits_for_memory() {
        // Without host facts: the plan (one worker per 128 MB), 2..=64.
        assert_eq!(pool_limits_for(64, None), (2, 64));
        assert_eq!(pool_limits_for(256, None), (2, 256));
        assert_eq!(pool_limits_for(1024, None), (8, 1024));
        assert_eq!(pool_limits_for(8192, None), (64, 8192));
        assert_eq!(pool_limits_for(65536, None), (64, 65536));
        // On this server: never more than the plan and the bounds allow.
        let (n, m) = pool_limits_for_memory(8192);
        assert!((2..=64).contains(&n) && m <= 8192 && m >= 128, "{n} {m}");
    }

    #[test]
    fn pool_size_follows_the_servers_ram_and_cpus() {
        let host = |ram_mb, cpus| Some(HostResources { ram_mb, cpus });
        // The default admin plan (8192 MB) on a 1 GB / 1 CPU VPS: 4 workers
        // (CPU), memory_limit 256 MB (a quarter of the RAM).
        assert_eq!(pool_limits_for(8192, host(1024, 1)), (4, 256));
        // 2 GB / 2 CPUs: 8 workers (CPU; RAM would allow 16), 512 MB.
        assert_eq!(pool_limits_for(8192, host(2048, 2)), (8, 512));
        // 2 GB / 8 CPUs: RAM decides (1024 MB / 64 MB = 16).
        assert_eq!(pool_limits_for(8192, host(2048, 8)), (16, 512));
        // 8 GB / 4 CPUs: 16 workers, 2 GB memory_limit.
        assert_eq!(pool_limits_for(8192, host(8192, 4)), (16, 2048));
        // A big server: the plan and the cap of 64 decide.
        assert_eq!(pool_limits_for(8192, host(65536, 32)), (64, 8192));
        assert_eq!(pool_limits_for(1024, host(65536, 32)), (8, 1024));
        // A tiny box still gets 2 workers; a small plan's memory_limit is
        // never raised; the floor is 128 MB.
        assert_eq!(pool_limits_for(64, host(256, 1)), (2, 64));
        assert_eq!(pool_limits_for(512, host(256, 1)), (2, 128));
        // Odd facts (0 CPUs) do not break the bounds.
        assert_eq!(pool_limits_for(8192, host(4096, 0)), (4, 1024));
    }

    /// Only the old plan-only default is
    /// lowered, in place; a value an admin set is never touched or raised.
    #[test]
    fn only_the_old_default_pool_size_is_lowered_in_place() {
        // A 1.28 pool of the admin plan (8192 MB: 64 workers, 8192M), with a
        // line the admin added.
        let old = php_fpm_pool_config("usr_web", "8.3", 64, 8192, true).replace("catch_workers_output = yes\n", "catch_workers_output = yes\nenv[APP_MODE] = live\n");
        let new = shrink_default_pool_size(&old, 8192, 8, 512).expect("lowered");
        assert!(pool_size_is(&new, 8, 512), "{new}");
        assert!(new.contains("pm.start_servers = 2\npm.min_spare_servers = 2\npm.max_spare_servers = 4\n"), "{new}");
        assert!(new.contains("env[APP_MODE] = live\n"), "the admin's line stays");
        // Exactly the sizing lines changed, nothing else.
        let diff: Vec<_> = old.lines().zip(new.lines()).filter(|(a, b)| a != b).collect();
        assert_eq!(diff.len(), 5, "{diff:?}");
        assert_eq!(old.lines().count(), new.lines().count());
        // Once lowered, nothing more to do.
        assert_eq!(shrink_default_pool_size(&new, 8192, 8, 512), None);
        // Never raised: a bigger server leaves the old default alone.
        assert_eq!(shrink_default_pool_size(&php_fpm_pool_config("usr_web", "8.3", 8, 1024, true), 1024, 16, 1024), None);
        // A value the admin chose (16 workers on an 8192 plan): untouched; the
        // memory line, still the old default, is lowered alone.
        let tuned = php_fpm_pool_config("usr_web", "8.3", 16, 8192, true);
        let t = shrink_default_pool_size(&tuned, 8192, 8, 512).expect("memory only");
        assert!(t.contains("pm.max_children = 16\n") && t.contains("php_value[memory_limit] = 512M\n"), "{t}");
        // Spare servers edited by hand: the sizing stays as it is.
        let spares = old.replace("pm.max_spare_servers = 32", "pm.max_spare_servers = 40");
        assert!(shrink_default_pool_size(&spares, 8192, 8, 8192).is_none());
        // A second max_children line, or a file the panel does not manage: untouched.
        assert!(shrink_default_pool_size(&format!("{old}pm.max_children = 64\n"), 8192, 8, 8192).is_none());
        assert!(shrink_default_pool_size(&old.replacen("; Managed by Amira Solo", "; mine", 1), 8192, 8, 512).is_none());
        // The memory limit the admin set (1024M on an 8192 plan): untouched.
        let mem = php_fpm_pool_config("usr_web", "8.3", 64, 1024, true);
        let m = shrink_default_pool_size(&mem, 8192, 8, 512).expect("workers only");
        assert!(m.contains("php_value[memory_limit] = 1024M\n") && m.contains("pm.max_children = 8\n"), "{m}");
        assert_eq!(pool_size_of(&m), (Some(8), Some(1024)));
    }

    #[test]
    fn mem_total_is_read_in_mb_and_a_pool_knows_its_size() {
        assert_eq!(mem_total_mb("MemTotal:        2014252 kB\nMemFree:  10 kB\n"), Some(1967));
        assert_eq!(mem_total_mb("MemFree: 1 kB\n"), None);
        assert_eq!(mem_total_mb("MemTotal: x kB\n"), None);
        let pool = php_fpm_pool_config("usr_web", "8.3", 8, 512, true);
        assert!(pool_size_is(&pool, 8, 512));
        assert!(!pool_size_is(&pool, 16, 512));
        assert!(!pool_size_is(&pool, 8, 8192));
        // Any spaces, comments ignored.
        assert_eq!(pool_size_of("pm.max_children=16\nphp_value[memory_limit]=512M\n"), (Some(16), Some(512)));
        assert_eq!(pool_size_of("; pm.max_children = 99\npm.max_children   =   12 ; tuned\n"), (Some(12), None));
        assert_eq!(pool_size_of("pm.max_children = 4\npm.max_children = 8\n"), (None, None), "two lines: unknown");
        assert_eq!(pool_size_of("pm.max_spare_servers = 4\n"), (None, None));
        // max_children below 2 is written as 2.
        assert!(pool_size_is(&php_fpm_pool_config("usr_web", "8.3", 1, 64, false), 1, 64));
    }

    #[tokio::test]
    async fn ensure_pool_rejects_unsupported_version() {
        let err = ensure_php_fpm_pool_with_limits("usr_admin", "7.4", 2, 256, true)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "{err}");
    }

    #[tokio::test]
    async fn ensure_pool_rejects_unsafe_username() {
        let err = ensure_php_fpm_pool_with_limits("usr;admin", "8.3", 2, 256, true)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "{err}");
    }
}

#[cfg(test)]
mod recorded_shapes {
    //! The real write path runs with sudo recorded; every argv it
    //! builds must be one the root helper accepts (dovecot's
    //! `chown root:dovecot` included, which a hand-written list misses).
    #[tokio::test]
    async fn nginx_site_and_snippet_writes() {
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let (r, calls) = crate::sudo::record_sudo(async { async { super::sudo_write_config("/etc/nginx/sites-available/example.com.conf", "").await?; super::sudo_write_config("/etc/nginx/amira.d/example.com/custom.conf", "").await?; super::sudo_write_config("/etc/php/8.3/fpm/pool.d/usr_admin.conf", &super::php_fpm_pool_config("usr_admin", "8.3", 4, 256, true)).await?; super::sudo_mkdir("/etc/nginx/amira.d/example.com").await?; super::sudo_rm("/etc/nginx/amira.d/example.com/custom.conf").await?; Ok::<(), crate::error::AppError>(()) }.await }).await;
        assert!(r.is_ok(), "{:?}", r.err().map(|e| e.to_string()));
        crate::sudo::assert_helper_accepts_all(&calls);
    }
}
