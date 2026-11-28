//! MCP WordPress tools — 15 tools for AI-driven WordPress site building and management.
//!
//! Replaces the need for Divi Builder by letting AI agents write themes, plugins,
//! content, and configuration directly via WP-CLI wrappers.

use std::net::IpAddr;
use std::path::{Component, Path};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::wpcli;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::deploy::{extract_archive_pub, resolve_domain_context, write_files_pub};
use super::{bool_type, int_type, schema, str_map_type, str_type};

/// Maximum base64 archive size (100 MB encoded).
const MAX_ARCHIVE_SIZE: usize = 100 * 1024 * 1024;
const MAX_MEDIA_DOWNLOAD_SIZE: usize = 50 * 1024 * 1024;

// ── Helpers ─────────────────────────────────────────────────────────

/// WordPress context: system user and WP root directory.
struct WpContext {
    sys_user: String,
    wp_root: String,
    domain: crate::models::Domain,
}

fn in_ipv4_prefix(value: u32, network: u32, prefix: u32) -> bool {
    let mask = u32::MAX << (32 - prefix);
    value & mask == network & mask
}

fn in_ipv6_prefix(value: u128, network: u128, prefix: u32) -> bool {
    let mask = u128::MAX << (128 - prefix);
    value & mask == network & mask
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let value = u32::from(ip);
            ![
                (0x0000_0000, 8),
                (0x0a00_0000, 8),
                (0x6440_0000, 10),
                (0x7f00_0000, 8),
                (0xa9fe_0000, 16),
                (0xac10_0000, 12),
                (0xc000_0000, 24),
                (0xc000_0200, 24),
                (0xc058_6300, 24),
                (0xc0a8_0000, 16),
                (0xc612_0000, 15),
                (0xc633_6400, 24),
                (0xcb00_7100, 24),
                (0xe000_0000, 4),
                (0xf000_0000, 4),
            ]
            .into_iter()
            .any(|(network, prefix)| in_ipv4_prefix(value, network, prefix))
        }
        IpAddr::V6(ip) => {
            if let Some(ipv4) = ip.to_ipv4() {
                return is_public_ip(IpAddr::V4(ipv4));
            }
            let value = u128::from(ip);
            ![
                (0x0000_0000_0000_0000_0000_0000_0000_0000, 96),
                (0x0064_ff9b_0000_0000_0000_0000_0000_0000, 32),
                (0x0100_0000_0000_0000_0000_0000_0000_0000, 64),
                (0x2001_0000_0000_0000_0000_0000_0000_0000, 23),
                (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32),
                (0x2002_0000_0000_0000_0000_0000_0000_0000, 16),
                (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20),
                (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),
                (0xfe80_0000_0000_0000_0000_0000_0000_0000, 9),
                (0xff00_0000_0000_0000_0000_0000_0000_0000, 8),
            ]
            .into_iter()
            .any(|(network, prefix)| in_ipv6_prefix(value, network, prefix))
        }
    }
}

async fn download_public_media(raw_url: &str) -> Result<(Vec<u8>, String), AppError> {
    let parsed = url::Url::parse(raw_url)
        .map_err(|e| AppError::Validation(format!("Invalid media URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(AppError::Validation(
            "Media URL must be HTTP(S) and must not contain credentials".to_owned(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::Validation("Media URL has no hostname".to_owned()))?;
    let port = parsed.port_or_known_default().ok_or_else(|| {
        AppError::Validation("Media URL has no usable destination port".to_owned())
    })?;

    let (pin_host, address) = if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(AppError::Validation(
                "Media URL must resolve only to public addresses".to_owned(),
            ));
        }
        (None, std::net::SocketAddr::new(ip, port))
    } else {
        let addresses: Vec<_> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| AppError::Validation(format!("Media URL DNS lookup failed: {e}")))?
            .collect();
        if addresses.is_empty() || addresses.iter().any(|addr| !is_public_ip(addr.ip())) {
            return Err(AppError::Validation(
                "Media URL must resolve only to public addresses".to_owned(),
            ));
        }
        (Some(host.to_owned()), addresses[0])
    };

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));
    if let Some(host) = pin_host {
        builder = builder.resolve(&host, address);
    }
    let client = builder
        .build()
        .map_err(|e| AppError::Internal(format!("Failed to create media client: {e}")))?;
    let mut response = client
        .get(parsed.clone())
        .send()
        .await
        .map_err(|e| AppError::SystemCommand(format!("Media download failed: {e}")))?;
    if response.status().is_redirection() {
        return Err(AppError::Validation(
            "Media download redirects are not allowed".to_owned(),
        ));
    }
    if !response.status().is_success() {
        return Err(AppError::SystemCommand(format!(
            "Media download returned HTTP {}",
            response.status()
        )));
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_MEDIA_DOWNLOAD_SIZE as u64)
    {
        return Err(AppError::Validation(
            "Media download exceeds 50 MB".to_owned(),
        ));
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| AppError::SystemCommand(format!("Media download failed: {e}")))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_MEDIA_DOWNLOAD_SIZE {
            return Err(AppError::Validation(
                "Media download exceeds 50 MB".to_owned(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    let filename = parsed
        .path_segments()
        .and_then(|segments| segments.filter(|segment| !segment.is_empty()).next_back())
        .map(|segment| {
            segment
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .take(128)
                .collect::<String>()
        })
        .filter(|name| !name.is_empty() && name != "." && name != "..")
        .unwrap_or_else(|| "imported-media".to_owned());
    Ok((bytes, filename))
}

async fn write_wp_temp_file(
    system_user: &str,
    filename: &str,
    bytes: &[u8],
) -> Result<(String, String), AppError> {
    crate::services::system_user::validate_username(system_user)?;
    let temp_dir = format!("/tmp/amira-wp-{}", Uuid::new_v4());
    let mkdir = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(system_user)
        .arg("--")
        .arg("mkdir")
        .args(["-m", "700", "--"])
        .arg(&temp_dir)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("Failed to create media temp dir: {e}")))?;
    if !mkdir.status.success() {
        return Err(AppError::SystemCommand(format!(
            "Failed to create media temp dir: {}",
            String::from_utf8_lossy(&mkdir.stderr).trim()
        )));
    }

    let local_path = format!("{temp_dir}/{filename}");
    let mut child = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(system_user)
        .arg("--")
        .arg("tee")
        .arg("--")
        .arg(&local_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("Failed to write media temp file: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AppError::Io("Failed to open media temp writer".to_owned()))?;
    let write_result = stdin.write_all(bytes).await;
    drop(stdin);
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("Failed to write media temp file: {e}")))?;
    write_result.map_err(|e| AppError::Io(format!("Failed to write media temp file: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "Failed to write media temp file: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok((temp_dir, local_path))
}

async fn remove_wp_temp_dir(system_user: &str, temp_dir: &str) {
    if temp_dir.starts_with("/tmp/amira-wp-") {
        let _ = crate::sudo::Sudo::new()
            .arg("-u")
            .arg(system_user)
            .arg("--")
            .arg("rm")
            .args(["-rf", "--"])
            .arg(temp_dir)
            .output()
            .await;
    }
}

/// Resolve domain → docroot → wp_root, verify wp-config.php exists.
async fn resolve_wp_context(
    domain_name: &str,
    path: Option<&str>,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<WpContext, AppError> {
    let (docroot, sys_user, domain) = resolve_domain_context(domain_name, user, state).await?;

    let requested_root = match path {
        Some(p) if p != "/" && !p.trim_matches('/').is_empty() => {
            let sub = p.trim_matches('/');
            if sub.chars().any(char::is_control)
                || Path::new(sub)
                    .components()
                    .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
            {
                return Err(AppError::Validation(
                    "WordPress path must be a safe relative path".into(),
                ));
            }
            Path::new(&docroot).join(sub)
        }
        _ => Path::new(&docroot).to_path_buf(),
    };

    let resolved = crate::sudo::Sudo::new()
        .args(["realpath", "-e", "--"])
        .arg(&requested_root)
        .output()
        .await
        .map_err(|e| AppError::Io(format!("Failed to resolve WordPress path: {e}")))?;
    if !resolved.status.success() {
        return Err(AppError::BadRequest(
            "WordPress path does not exist".to_owned(),
        ));
    }
    let wp_root = String::from_utf8(resolved.stdout)
        .map_err(|_| AppError::Io("WordPress path is not valid UTF-8".to_owned()))?
        .trim_end_matches(['\r', '\n'])
        .to_owned();
    if !Path::new(&wp_root).starts_with(Path::new(&docroot)) {
        return Err(AppError::Forbidden);
    }

    // Verify wp-config.php exists
    let wp_config = format!("{wp_root}/wp-config.php");
    let exists = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(&sys_user)
        .arg("--")
        .arg("test")
        .arg("-f")
        .arg(&wp_config)
        .status()
        .await
        .map(|status| status.success())
        .unwrap_or(false);
    if !exists {
        return Err(AppError::BadRequest(format!(
            "WordPress not found at {wp_root} (wp-config.php missing)"
        )));
    }

    Ok(WpContext { sys_user, wp_root, domain })
}

/// Validate a slug: lowercase alphanumeric + hyphens, max 64 chars, no traversal.
fn validate_slug(slug: &str) -> Result<(), AppError> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(AppError::Validation("Slug must be 1-64 characters".into()));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(AppError::Validation(
            "Slug must contain only lowercase letters, digits, and hyphens".into(),
        ));
    }
    if slug.starts_with('-') || slug.ends_with('-') {
        return Err(AppError::Validation(
            "Slug must not start or end with a hyphen".into(),
        ));
    }
    if slug.contains("..") || slug.contains('/') {
        return Err(AppError::Validation(
            "Slug must not contain '..' or '/'".into(),
        ));
    }
    Ok(())
}

fn validate_wp_positional(value: &str, label: &str, max_len: usize) -> Result<(), AppError> {
    if value.is_empty()
        || value.len() > max_len
        || value.starts_with('-')
        || value.chars().any(char::is_control)
    {
        return Err(AppError::Validation(format!(
            "{label} is invalid or could be interpreted as a WP-CLI option"
        )));
    }
    Ok(())
}

fn validate_wp_value(value: &str, label: &str, max_len: usize) -> Result<(), AppError> {
    if value.len() > max_len || value.starts_with('-') || value.chars().any(char::is_control) {
        return Err(AppError::Validation(format!(
            "{label} is invalid or could be interpreted as a WP-CLI option"
        )));
    }
    Ok(())
}

fn validate_positive_id(value: &str, label: &str) -> Result<(), AppError> {
    if value.parse::<u64>().is_err() || value == "0" {
        return Err(AppError::Validation(format!(
            "{label} must be a positive integer"
        )));
    }
    Ok(())
}

fn validate_menu_url(value: &str) -> Result<(), AppError> {
    validate_wp_positional(value, "Menu URL", 2048)?;
    if value.starts_with('/') && !value.starts_with("//") {
        return Ok(());
    }
    let parsed = url::Url::parse(value)
        .map_err(|_| AppError::Validation("Menu URL must be HTTP(S) or site-relative".into()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::Validation(
            "Menu URL must be HTTP(S) or site-relative".into(),
        ));
    }
    Ok(())
}

/// Extract a required string argument.
fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, AppError> {
    args.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest(format!("{key} is required")))
}

/// Extract an optional string argument.
fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}

/// Extract an optional bool argument.
fn opt_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(|v| v.as_bool())
}

/// Extract an optional integer argument.
fn opt_i64(args: &Value, key: &str) -> Option<i64> {
    args.get(key).and_then(|v| v.as_i64())
}

/// Purge caches (best-effort, non-fatal).
async fn purge_caches(sys_user: &str, wp_root: &str) {
    let _ = crate::services::wpcli::cache_flush(sys_user, wp_root).await;
}

// ── Tool definitions ────────────────────────────────────────────────

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        // Tool 1: wp_install
        ToolDef {
            name: "wp_install".into(),
            description: "Install WordPress on a domain. Creates the database, downloads core, \
                          runs the installer, applies security hardening, and installs Nginx Cache plugin."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Target domain name (must be owned by you)", str_type()),
                    ("title", "Site title", str_type()),
                    ("admin_user", "WordPress admin username", str_type()),
                    ("admin_password", "WordPress admin password (min 8 chars)", str_type()),
                    ("admin_email", "WordPress admin email address", str_type()),
                ],
                &[
                    ("path", "Sub-path for WP install (default '/')", str_type()),
                    ("table_prefix", "Database table prefix (default 'wp_')", str_type()),
                ],
            ),
        },
        // Tool 2: wp_info
        ToolDef {
            name: "wp_info".into(),
            description: "Read-only overview of a WordPress installation — version, active theme, \
                          plugins, post counts, site URL, users. Use this to understand the current \
                          state before making changes."
                .into(),
            input_schema: schema(
                &[("domain", "Domain name", str_type())],
                &[("path", "Sub-path if WP not at root", str_type())],
            ),
        },
        // Tool 3: wp_deploy_theme — THE KEY DIVI REPLACER
        ToolDef {
            name: "wp_deploy_theme".into(),
            description: "Deploy a custom WordPress theme by writing files directly. \
                          AI writes style.css, functions.php, templates, CSS, JS — everything. \
                          This is how you build custom designs without Divi or page builders. \
                          Provide files as a map of relative_path → content, or a base64 tar.gz archive."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Target domain name", str_type()),
                    ("theme_slug", "Theme directory name (e.g. 'example-restaurant')", str_type()),
                ],
                &[
                    ("files", "Map of relative_path → file_content (e.g. 'style.css' → content)", str_map_type()),
                    ("archive", "Base64-encoded tar.gz archive (alternative to files)", str_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                    ("activate", "Activate theme after deploy (default: true)", bool_type()),
                ],
            ),
        },
        // Tool 4: wp_deploy_plugin
        ToolDef {
            name: "wp_deploy_plugin".into(),
            description: "Deploy a custom WordPress plugin by writing files directly. \
                          AI writes the main plugin PHP file and any supporting files. \
                          The main PHP file must contain a 'Plugin Name:' header."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Target domain name", str_type()),
                    ("plugin_slug", "Plugin directory name", str_type()),
                ],
                &[
                    ("files", "Map of relative_path → file_content", str_map_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                    ("activate", "Activate plugin after deploy (default: true)", bool_type()),
                ],
            ),
        },
        // Tool 5: wp_content
        ToolDef {
            name: "wp_content".into(),
            description: "Create, update, delete, get, or list WordPress posts, pages, and custom \
                          post types. Content accepts full HTML, Gutenberg blocks, or shortcodes."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'create', 'update', 'delete', 'get', 'list'", str_type()),
                ],
                &[
                    ("post_id", "Post ID (for update/delete/get)", int_type()),
                    ("post_type", "Post type: 'post', 'page', or custom (default: 'post')", str_type()),
                    ("title", "Post title (create/update)", str_type()),
                    ("content", "HTML body content (create/update)", str_type()),
                    ("status", "Status: 'publish', 'draft', 'private' (default: 'publish')", str_type()),
                    ("excerpt", "Post excerpt (create/update)", str_type()),
                    ("slug", "URL slug", str_type()),
                    ("template", "Page template file (e.g. 'page-home.php')", str_type()),
                    ("meta", "Custom fields as key-value object", str_map_type()),
                    ("parent_id", "Parent page ID", int_type()),
                    ("menu_order", "Sort order for pages", int_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                    ("count", "Items per list (default 20, max 100)", int_type()),
                ],
            ),
        },
        // Tool 6: wp_theme
        ToolDef {
            name: "wp_theme".into(),
            description: "Manage themes from the WordPress.org repository — list installed themes, \
                          install new ones, activate, delete, update, or check status."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'list', 'install', 'activate', 'delete', 'update', 'status'", str_type()),
                ],
                &[
                    ("theme", "Theme slug (required for install/activate/delete/update/status)", str_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                    ("activate", "Activate after install (default: false)", bool_type()),
                ],
            ),
        },
        // Tool 7: wp_plugin
        ToolDef {
            name: "wp_plugin".into(),
            description: "Manage plugins from the WordPress.org repository — list, install, \
                          activate, deactivate, delete, or update plugins."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'list', 'install', 'activate', 'deactivate', 'delete', 'update'", str_type()),
                ],
                &[
                    ("plugin", "Plugin slug (required for most actions)", str_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                    ("activate", "Activate after install (default: true)", bool_type()),
                ],
            ),
        },
        // Tool 8: wp_menu
        ToolDef {
            name: "wp_menu".into(),
            description: "Create and manage WordPress navigation menus. Create menus, add items \
                          (posts, pages, custom links, categories), remove items, assign to theme locations."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'create', 'delete', 'list', 'add_item', 'remove_item', 'assign', 'list_locations'", str_type()),
                ],
                &[
                    ("menu_name", "Menu name (create)", str_type()),
                    ("menu_id", "Menu ID (most actions)", str_type()),
                    ("item_type", "Item type: 'post', 'page', or 'custom' (add_item)", str_type()),
                    ("item_object_id", "Post/page/category ID (add_item)", int_type()),
                    ("item_title", "Display title (add_item)", str_type()),
                    ("item_url", "URL for custom links (add_item)", str_type()),
                    ("item_id", "Menu item ID (remove_item)", str_type()),
                    ("location", "Theme location slug (assign)", str_type()),
                    ("parent_item_id", "Parent item for nesting", int_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                ],
            ),
        },
        // Tool 9: wp_option
        ToolDef {
            name: "wp_option".into(),
            description: "Get or set WordPress options (site settings, permalinks, etc.). \
                          Use this to configure site title, tagline, permalink structure, front page, \
                          and other settings."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'get', 'set', 'list', 'delete'", str_type()),
                ],
                &[
                    ("key", "Option name (required for get/set/delete)", str_type()),
                    ("value", "Option value (required for set)", str_type()),
                    ("search", "Pattern filter for list", str_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                ],
            ),
        },
        // Tool 10: wp_media
        ToolDef {
            name: "wp_media".into(),
            description: "Import media from URLs, list media items, or delete media. \
                          Imported media is added to the WordPress media library."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'import', 'list', 'delete'", str_type()),
                ],
                &[
                    ("url", "URL to import media from (import)", str_type()),
                    ("media_id", "Attachment ID (delete)", int_type()),
                    ("post_id", "Attach to this post (import)", int_type()),
                    ("title", "Media title (import)", str_type()),
                    ("alt", "Alt text (import)", str_type()),
                    ("featured", "Set as featured image for post_id (import)", bool_type()),
                    ("count", "Items to list (default 20, max 100)", int_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                ],
            ),
        },
        // Tool 11: wp_user
        ToolDef {
            name: "wp_user".into(),
            description: "Manage WordPress users — create, update, delete, list, or get user info."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'create', 'update', 'delete', 'list', 'get'", str_type()),
                ],
                &[
                    ("user_id", "WordPress user ID", int_type()),
                    ("username", "Login name (create)", str_type()),
                    ("email", "Email address (create/update)", str_type()),
                    ("password", "Password (create/update)", str_type()),
                    ("role", "Role: 'subscriber', 'contributor', 'author', 'editor', 'administrator'", str_type()),
                    ("display_name", "Display name", str_type()),
                    ("reassign", "Reassign posts to this user ID on delete", int_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                ],
            ),
        },
        // Tool 12: wp_config
        ToolDef {
            name: "wp_config".into(),
            description: "Manage wp-config.php constants — get, set, list constants, or shuffle salts. \
                          DB credentials and path constants are blocked for security."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'get', 'set', 'list', 'shuffle_salts'", str_type()),
                ],
                &[
                    ("key", "Constant name (get/set)", str_type()),
                    ("value", "Constant value (set)", str_type()),
                    ("raw", "Treat value as PHP expression (set)", bool_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                ],
            ),
        },
        // Tool 13: wp_database
        ToolDef {
            name: "wp_database".into(),
            description: "WordPress database operations — search-replace (e.g. domain migration), \
                          export to SQL file, import from SQL file, or optimize tables."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'search_replace', 'export', 'import', 'optimize'", str_type()),
                ],
                &[
                    ("old_value", "Find string (search_replace)", str_type()),
                    ("new_value", "Replace string (search_replace)", str_type()),
                    ("dry_run", "Preview only, no changes (default: false)", bool_type()),
                    ("file", "Filename for export/import (stays within wp_root)", str_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                ],
            ),
        },
        // Tool 14: wp_maintenance
        ToolDef {
            name: "wp_maintenance".into(),
            description: "WordPress maintenance — toggle maintenance mode, verify core checksums, \
                          update core/plugins/themes, flush cache/rewrite rules, manage cron events."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'maintenance_on', 'maintenance_off', 'verify_checksums', \
                               'update_core', 'update_all_plugins', 'update_all_themes', \
                               'flush_cache', 'flush_rewrite', 'delete_transients', \
                               'cron_list', 'cron_run'", str_type()),
                ],
                &[
                    ("hook", "Cron hook name (cron_run)", str_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                ],
            ),
        },
        // Tool 15: wp_export_import
        ToolDef {
            name: "wp_export_import".into(),
            description: "Export or import WordPress content in WXR (WordPress eXtended RSS) format. \
                          Useful for site migration or content backup/restore."
                .into(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("action", "Action: 'export', 'import'", str_type()),
                ],
                &[
                    ("post_type", "Filter by post type for export (default: 'all')", str_type()),
                    ("file", "Filename (default: 'wp-export.xml')", str_type()),
                    ("path", "Sub-path if WP not at root", str_type()),
                ],
            ),
        },
    ]
}

// ── Tool 1: wp_install ──────────────────────────────────────────────

pub async fn wp_install(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    use crate::models::wordpress::InstallWordPressRequest;

    let domain_name = req_str(&args, "domain")?;
    let title = req_str(&args, "title")?;
    let admin_user = req_str(&args, "admin_user")?;
    let admin_password = req_str(&args, "admin_password")?;
    let admin_email = req_str(&args, "admin_email")?;
    let path = opt_str(&args, "path").unwrap_or("/");
    let table_prefix = opt_str(&args, "table_prefix").unwrap_or("wp_");

    // Verify domain ownership
    let domain = sqlx::query_as::<_, crate::models::Domain>(
        "SELECT * FROM domains WHERE domain = $1 AND (account_id = $2 OR $3)",
    )
    .bind(domain_name)
    .bind(user.id)
    .bind(user.role == "admin")
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)?;

    let req = InstallWordPressRequest {
        title: title.to_owned(),
        admin_user: admin_user.to_owned(),
        admin_password: admin_password.to_owned(),
        admin_email: admin_email.to_owned(),
        path: path.to_owned(),
        table_prefix: table_prefix.to_owned(),
    };

    let mysql_config = state
        .config
        .mysql
        .as_ref()
        .ok_or_else(|| AppError::Internal("MySQL not configured".into()))?;

    let install = crate::services::wordpress::install_wordpress(
        &state.db,
        domain.account_id,
        domain.id,
        req,
        mysql_config,
        &state.config.paths,
    )
    .await?;

    let ssl = domain.ssl_enabled.unwrap_or(false);
    let scheme = if ssl { "https" } else { "http" };
    let path_suffix = if path == "/" {
        String::new()
    } else {
        format!("/{}", path.trim_matches('/'))
    };

    Ok(ToolsCallResult::json(&json!({
        "status": "installed",
        "domain": domain_name,
        "path": path,
        "version": install.version,
        "admin_url": format!("{scheme}://{domain_name}{path_suffix}/wp-admin/"),
        "db_name": install.db_name,
    })))
}

// ── Tool 2: wp_info ─────────────────────────────────────────────────

pub async fn wp_info(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    // Parallel fetch all WP info in one go (7 independent calls)
    let (version, active_theme, plugins, site_url, blog_name, users, posts) = tokio::join!(
        wpcli::get_version(&ctx.sys_user, &ctx.wp_root),
        wpcli::get_active_theme(&ctx.sys_user, &ctx.wp_root),
        wpcli::list_plugins(&ctx.sys_user, &ctx.wp_root),
        wpcli::get_option(&ctx.sys_user, &ctx.wp_root, "siteurl"),
        wpcli::get_option(&ctx.sys_user, &ctx.wp_root, "blogname"),
        wpcli::list_users(&ctx.sys_user, &ctx.wp_root),
        wpcli::list_posts(&ctx.sys_user, &ctx.wp_root, &[]),
    );

    let version = version.unwrap_or_else(|_| "unknown".into());
    // WordPress updates itself; keep the panel's list in line with the site.
    crate::services::wordpress::note_version(&state.db, &ctx.domain, &ctx.wp_root, &version).await;
    let active_theme = active_theme.unwrap_or_else(|_| "[]".into());
    let plugins = plugins.unwrap_or_else(|_| "[]".into());
    let site_url = site_url.unwrap_or_default();
    let blog_name = blog_name.unwrap_or_default();
    let users = users.unwrap_or_else(|_| "[]".into());
    let posts = posts.unwrap_or_else(|_| "[]".into());

    // Parse JSON strings to embed as proper JSON
    let theme_val: Value = serde_json::from_str(&active_theme).unwrap_or(json!([]));
    let plugins_val: Value = serde_json::from_str(&plugins).unwrap_or(json!([]));
    let users_val: Value = serde_json::from_str(&users).unwrap_or(json!([]));
    let posts_val: Value = serde_json::from_str(&posts).unwrap_or(json!([]));

    Ok(ToolsCallResult::json(&json!({
        "domain": domain_name,
        "wp_root": ctx.wp_root,
        "version": version,
        "site_url": site_url,
        "blog_name": blog_name,
        "active_theme": theme_val,
        "plugins": plugins_val,
        "users": users_val,
        "recent_posts": posts_val,
    })))
}

// ── Tool 3: wp_deploy_theme ─────────────────────────────────────────

pub async fn wp_deploy_theme(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let theme_slug = req_str(&args, "theme_slug")?;
    let path = opt_str(&args, "path");
    let activate = opt_bool(&args, "activate").unwrap_or(true);

    validate_slug(theme_slug)?;

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;
    let theme_dir = format!("{}/wp-content/themes/{theme_slug}", ctx.wp_root);

    // Enforce mutual exclusivity of files and archive
    let has_files = args.get("files").and_then(|v| v.as_object()).is_some();
    let has_archive = opt_str(&args, "archive").is_some();

    if has_files && has_archive {
        return Err(AppError::BadRequest(
            "Provide either 'files' or 'archive', not both".into(),
        ));
    }
    if !has_files && !has_archive {
        return Err(AppError::BadRequest(
            "Provide either 'files' or 'archive' to deploy the theme".into(),
        ));
    }

    let mut file_count = 0u32;

    // Option 1: files map
    if let Some(files) = args.get("files").and_then(|v| v.as_object()) {
        // Validate style.css is included
        if !files.contains_key("style.css") {
            return Err(AppError::Validation(
                "Theme must include a 'style.css' file".into(),
            ));
        }
        file_count = write_files_pub(files, &theme_dir, &ctx.sys_user).await?;
    }

    // Option 2: archive
    if let Some(archive_b64) = opt_str(&args, "archive") {
        if archive_b64.len() > MAX_ARCHIVE_SIZE {
            return Err(AppError::Validation(format!(
                "Archive exceeds maximum size of {} MB",
                MAX_ARCHIVE_SIZE / (1024 * 1024)
            )));
        }

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(archive_b64.trim())
            .map_err(|e| AppError::BadRequest(format!("Invalid base64 archive: {e}")))?;

        extract_archive_pub(bytes, &theme_dir, &ctx.sys_user).await?;

        file_count += 1;
    }

    // Activate if requested
    if activate {
        crate::services::wpcli::activate_theme(&ctx.sys_user, &ctx.wp_root, theme_slug).await?;
    }

    // Purge caches
    purge_caches(&ctx.sys_user, &ctx.wp_root).await;

    Ok(ToolsCallResult::json(&json!({
        "status": "deployed",
        "theme_slug": theme_slug,
        "files_written": file_count,
        "activated": activate,
        "theme_dir": theme_dir,
    })))
}

// ── Tool 4: wp_deploy_plugin ────────────────────────────────────────

pub async fn wp_deploy_plugin(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let plugin_slug = req_str(&args, "plugin_slug")?;
    let path = opt_str(&args, "path");
    let activate = opt_bool(&args, "activate").unwrap_or(true);

    validate_slug(plugin_slug)?;

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;
    let plugin_dir = format!("{}/wp-content/plugins/{plugin_slug}", ctx.wp_root);

    let files = args
        .get("files")
        .and_then(|v| v.as_object())
        .ok_or_else(|| AppError::BadRequest("files map is required".into()))?;

    // Validate: at least one PHP file must contain "Plugin Name:" header
    let has_plugin_header = files.iter().any(|(name, content)| {
        name.ends_with(".php")
            && content
                .as_str()
                .map(|s| s.contains("Plugin Name:"))
                .unwrap_or(false)
    });
    if !has_plugin_header {
        return Err(AppError::Validation(
            "At least one PHP file must contain a 'Plugin Name:' header".into(),
        ));
    }

    let file_count = write_files_pub(files, &plugin_dir, &ctx.sys_user).await?;

    // Activate if requested
    if activate {
        crate::services::wpcli::activate_plugin(&ctx.sys_user, &ctx.wp_root, plugin_slug).await?;
    }

    Ok(ToolsCallResult::json(&json!({
        "status": "deployed",
        "plugin_slug": plugin_slug,
        "files_written": file_count,
        "activated": activate,
        "plugin_dir": plugin_dir,
    })))
}

// ── Tool 5: wp_content ──────────────────────────────────────────────

pub async fn wp_content(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "create" => {
            let mut cmd_args: Vec<String> = Vec::new();

            let post_type = opt_str(&args, "post_type").unwrap_or("post");
            cmd_args.push(format!("--post_type={post_type}"));

            if let Some(title) = opt_str(&args, "title") {
                cmd_args.push(format!("--post_title={title}"));
            }

            let status = opt_str(&args, "status").unwrap_or("publish");
            cmd_args.push(format!("--post_status={status}"));

            if let Some(excerpt) = opt_str(&args, "excerpt") {
                cmd_args.push(format!("--post_excerpt={excerpt}"));
            }
            if let Some(slug) = opt_str(&args, "slug") {
                cmd_args.push(format!("--post_name={slug}"));
            }
            if let Some(parent) = opt_i64(&args, "parent_id") {
                cmd_args.push(format!("--post_parent={parent}"));
            }
            if let Some(order) = opt_i64(&args, "menu_order") {
                cmd_args.push(format!("--menu_order={order}"));
            }

            // Handle content — write to temp file for large content
            let tmp_content = if let Some(content) = opt_str(&args, "content") {
                let (temp_dir, temp_path) =
                    write_wp_temp_file(&ctx.sys_user, "content.txt", content.as_bytes()).await?;
                cmd_args.push(temp_path);
                Some(temp_dir)
            } else {
                None
            };

            let result = wpcli::create_post(&ctx.sys_user, &ctx.wp_root, &cmd_args).await;
            if let Some(temp_dir) = &tmp_content {
                remove_wp_temp_dir(&ctx.sys_user, temp_dir).await;
            }
            let post_id = result?;

            // Set template if specified
            if let Some(template) = opt_str(&args, "template") {
                validate_wp_positional(template, "Page template", 255)?;
                wpcli::update_post(
                    &ctx.sys_user,
                    &ctx.wp_root,
                    post_id.trim(),
                    &[format!("--page_template={template}")],
                )
                .await?;
            }

            // Set custom meta fields via wp post meta update
            if let Some(meta) = args.get("meta").and_then(|v| v.as_object()) {
                for (key, val) in meta {
                    if let Some(v) = val.as_str() {
                        validate_wp_positional(key, "Meta key", 191)?;
                        validate_wp_value(v, "Meta value", 1_000_000)?;
                        wpcli::update_post_meta(
                            &ctx.sys_user,
                            &ctx.wp_root,
                            post_id.trim(),
                            key,
                            v,
                        )
                        .await?;
                    }
                }
            }

            Ok(ToolsCallResult::json(&json!({
                "status": "created",
                "post_id": post_id.trim(),
                "post_type": post_type,
            })))
        }

        "update" => {
            let post_id = opt_i64(&args, "post_id")
                .ok_or_else(|| AppError::BadRequest("post_id is required for update".into()))?;
            let pid = post_id.to_string();

            let mut cmd_args: Vec<String> = Vec::new();

            if let Some(title) = opt_str(&args, "title") {
                cmd_args.push(format!("--post_title={title}"));
            }
            if let Some(status) = opt_str(&args, "status") {
                cmd_args.push(format!("--post_status={status}"));
            }
            if let Some(excerpt) = opt_str(&args, "excerpt") {
                cmd_args.push(format!("--post_excerpt={excerpt}"));
            }
            if let Some(slug) = opt_str(&args, "slug") {
                cmd_args.push(format!("--post_name={slug}"));
            }
            if let Some(parent) = opt_i64(&args, "parent_id") {
                cmd_args.push(format!("--post_parent={parent}"));
            }
            if let Some(order) = opt_i64(&args, "menu_order") {
                cmd_args.push(format!("--menu_order={order}"));
            }
            if let Some(template) = opt_str(&args, "template") {
                cmd_args.push(format!("--page_template={template}"));
            }

            // Handle content via temp file (wp post update <id> <file> reads content from file)
            let tmp_path = if let Some(content) = opt_str(&args, "content") {
                let (temp_dir, temp_path) =
                    write_wp_temp_file(&ctx.sys_user, "content.txt", content.as_bytes()).await?;
                cmd_args.push(temp_path);
                Some(temp_dir)
            } else {
                None
            };

            let result = wpcli::update_post(&ctx.sys_user, &ctx.wp_root, &pid, &cmd_args).await;

            if let Some(temp_dir) = &tmp_path {
                remove_wp_temp_dir(&ctx.sys_user, temp_dir).await;
            }

            result?;

            Ok(ToolsCallResult::json(&json!({
                "status": "updated",
                "post_id": post_id,
            })))
        }

        "delete" => {
            let post_id = opt_i64(&args, "post_id")
                .ok_or_else(|| AppError::BadRequest("post_id is required for delete".into()))?;
            wpcli::delete_post(&ctx.sys_user, &ctx.wp_root, &post_id.to_string(), true).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "deleted",
                "post_id": post_id,
            })))
        }

        "get" => {
            let post_id = opt_i64(&args, "post_id")
                .ok_or_else(|| AppError::BadRequest("post_id is required for get".into()))?;
            let output = wpcli::get_post(&ctx.sys_user, &ctx.wp_root, &post_id.to_string()).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!({"raw": output}));
            Ok(ToolsCallResult::json(&val))
        }

        "list" => {
            let count = opt_i64(&args, "count").unwrap_or(20).min(100);
            let post_type = opt_str(&args, "post_type").unwrap_or("post");

            let mut cmd_args: Vec<String> = vec![
                format!("--post_type={post_type}"),
                format!("--posts_per_page={count}"),
            ];

            if let Some(status) = opt_str(&args, "status") {
                cmd_args.push(format!("--post_status={status}"));
            }

            let output = wpcli::list_posts(&ctx.sys_user, &ctx.wp_root, &cmd_args).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_content action: {action}"
        ))),
    }
}

// ── Tool 6: wp_theme ────────────────────────────────────────────────

pub async fn wp_theme(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "list" => {
            let output = wpcli::list_themes(&ctx.sys_user, &ctx.wp_root).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        "install" => {
            let theme = req_str(&args, "theme")?;
            validate_slug(theme)?;
            let activate = opt_bool(&args, "activate").unwrap_or(false);
            let output = wpcli::install_theme(&ctx.sys_user, &ctx.wp_root, theme, activate).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "installed",
                "theme": theme,
                "activated": activate,
                "output": output,
            })))
        }

        "activate" => {
            let theme = req_str(&args, "theme")?;
            validate_slug(theme)?;
            wpcli::activate_theme(&ctx.sys_user, &ctx.wp_root, theme).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "activated",
                "theme": theme,
            })))
        }

        "delete" => {
            let theme = req_str(&args, "theme")?;
            validate_slug(theme)?;
            wpcli::delete_theme(&ctx.sys_user, &ctx.wp_root, theme).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "deleted",
                "theme": theme,
            })))
        }

        "update" => {
            let theme = req_str(&args, "theme")?;
            validate_slug(theme)?;
            wpcli::update_theme(&ctx.sys_user, &ctx.wp_root, theme).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "updated",
                "theme": theme,
            })))
        }

        "status" => {
            let themes = wpcli::list_themes(&ctx.sys_user, &ctx.wp_root).await?;
            let val: Value = serde_json::from_str(&themes).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_theme action: {action}"
        ))),
    }
}

// ── Tool 7: wp_plugin ───────────────────────────────────────────────

pub async fn wp_plugin(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "list" => {
            let output = wpcli::list_plugins(&ctx.sys_user, &ctx.wp_root).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        "install" => {
            let plugin = req_str(&args, "plugin")?;
            validate_slug(plugin)?;
            let activate = opt_bool(&args, "activate").unwrap_or(true);
            wpcli::install_plugin(&ctx.sys_user, &ctx.wp_root, plugin, activate).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "installed",
                "plugin": plugin,
                "activated": activate,
            })))
        }

        "activate" => {
            let plugin = req_str(&args, "plugin")?;
            validate_slug(plugin)?;
            wpcli::activate_plugin(&ctx.sys_user, &ctx.wp_root, plugin).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "activated",
                "plugin": plugin,
            })))
        }

        "deactivate" => {
            let plugin = req_str(&args, "plugin")?;
            validate_slug(plugin)?;
            wpcli::deactivate_plugin(&ctx.sys_user, &ctx.wp_root, plugin).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "deactivated",
                "plugin": plugin,
            })))
        }

        "delete" => {
            let plugin = req_str(&args, "plugin")?;
            validate_slug(plugin)?;
            wpcli::delete_plugin(&ctx.sys_user, &ctx.wp_root, plugin).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "deleted",
                "plugin": plugin,
            })))
        }

        "update" => {
            let plugin = req_str(&args, "plugin")?;
            validate_slug(plugin)?;
            wpcli::update_plugin(&ctx.sys_user, &ctx.wp_root, plugin).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "updated",
                "plugin": plugin,
            })))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_plugin action: {action}"
        ))),
    }
}

// ── Tool 8: wp_menu ─────────────────────────────────────────────────

pub async fn wp_menu(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "create" => {
            let menu_name = req_str(&args, "menu_name")?;
            validate_wp_positional(menu_name, "Menu name", 255)?;
            let menu_id = wpcli::create_menu(&ctx.sys_user, &ctx.wp_root, menu_name).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "created",
                "menu_id": menu_id.trim(),
                "menu_name": menu_name,
            })))
        }

        "delete" => {
            let menu_id = req_str(&args, "menu_id")?;
            validate_positive_id(menu_id, "Menu ID")?;
            wpcli::delete_menu(&ctx.sys_user, &ctx.wp_root, menu_id).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "deleted",
                "menu_id": menu_id,
            })))
        }

        "list" => {
            let output = wpcli::list_menus(&ctx.sys_user, &ctx.wp_root).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        "add_item" => {
            let menu_id = req_str(&args, "menu_id")?;
            validate_positive_id(menu_id, "Menu ID")?;
            let item_type = opt_str(&args, "item_type").unwrap_or("custom");

            let mut extra_flags: Vec<String> = Vec::new();
            if let Some(parent) = opt_i64(&args, "parent_item_id") {
                extra_flags.push(format!("--parent-id={parent}"));
            }

            let item_id = match item_type {
                "custom" => {
                    // wp menu item add-custom <menu> <title> <link> [flags]
                    let url = req_str(&args, "item_url")?;
                    let title = opt_str(&args, "item_title").unwrap_or("Link");
                    validate_menu_url(url)?;
                    validate_wp_positional(title, "Menu title", 255)?;
                    let mut custom_args: Vec<String> = vec![title.into(), url.into()];
                    custom_args.extend(extra_flags);
                    wpcli::add_menu_custom_item(&ctx.sys_user, &ctx.wp_root, menu_id, &custom_args)
                        .await?
                }
                "post" | "page" => {
                    // wp menu item add-post <menu> <post-id> [--title=<title>] [flags]
                    let object_id = opt_i64(&args, "item_object_id").ok_or_else(|| {
                        AppError::BadRequest(
                            "item_object_id is required for post/page items".into(),
                        )
                    })?;
                    let mut item_args = vec![object_id.to_string()];
                    if let Some(title) = opt_str(&args, "item_title") {
                        item_args.push(format!("--title={title}"));
                    }
                    item_args.extend(extra_flags);
                    wpcli::add_menu_item(&ctx.sys_user, &ctx.wp_root, menu_id, &item_args).await?
                }
                _ => {
                    return Err(AppError::BadRequest(format!(
                        "Unsupported item_type: {item_type}. Use 'custom', 'post', or 'page'"
                    )));
                }
            };

            Ok(ToolsCallResult::json(&json!({
                "status": "added",
                "item_id": item_id.trim(),
                "menu_id": menu_id,
            })))
        }

        "remove_item" => {
            let item_id = req_str(&args, "item_id")?;
            validate_positive_id(item_id, "Menu item ID")?;
            wpcli::remove_menu_item(&ctx.sys_user, &ctx.wp_root, item_id).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "removed",
                "item_id": item_id,
            })))
        }

        "assign" => {
            let menu_id = req_str(&args, "menu_id")?;
            let location = req_str(&args, "location")?;
            validate_positive_id(menu_id, "Menu ID")?;
            validate_wp_positional(location, "Menu location", 128)?;
            wpcli::assign_menu_location(&ctx.sys_user, &ctx.wp_root, menu_id, location).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "assigned",
                "menu_id": menu_id,
                "location": location,
            })))
        }

        "list_locations" => {
            let output = wpcli::list_menu_locations(&ctx.sys_user, &ctx.wp_root).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_menu action: {action}"
        ))),
    }
}

// ── Tool 9: wp_option ───────────────────────────────────────────────

/// Options that cannot be set via wp_option (must use dedicated tools).
const BLOCKED_OPTIONS: &[&str] = &["active_plugins", "template", "stylesheet", "default_role"];

pub async fn wp_option(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "get" => {
            let key = req_str(&args, "key")?;
            validate_wp_positional(key, "Option key", 191)?;
            let value = wpcli::get_option(&ctx.sys_user, &ctx.wp_root, key).await?;
            Ok(ToolsCallResult::json(&json!({
                "key": key,
                "value": value,
            })))
        }

        "set" => {
            let key = req_str(&args, "key")?;
            let value = req_str(&args, "value")?;
            validate_wp_positional(key, "Option key", 191)?;
            validate_wp_value(value, "Option value", 1_000_000)?;

            // Block protected options
            if BLOCKED_OPTIONS.contains(&key) {
                return Err(AppError::Validation(format!(
                    "Option '{key}' cannot be set directly. Use wp_plugin or wp_theme tools instead."
                )));
            }

            wpcli::update_option(&ctx.sys_user, &ctx.wp_root, key, value).await?;

            // Auto-flush rewrite rules after permalink change
            if key == "permalink_structure" {
                let _ = wpcli::flush_rewrite(&ctx.sys_user, &ctx.wp_root).await;
            }

            Ok(ToolsCallResult::json(&json!({
                "status": "updated",
                "key": key,
                "value": value,
            })))
        }

        "list" => {
            let search = opt_str(&args, "search");
            let output = wpcli::list_options(&ctx.sys_user, &ctx.wp_root, search).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        "delete" => {
            let key = req_str(&args, "key")?;
            validate_wp_positional(key, "Option key", 191)?;
            if BLOCKED_OPTIONS.contains(&key) {
                return Err(AppError::Validation(format!(
                    "Option '{key}' cannot be deleted directly."
                )));
            }
            wpcli::delete_option(&ctx.sys_user, &ctx.wp_root, key).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "deleted",
                "key": key,
            })))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_option action: {action}"
        ))),
    }
}

// ── Tool 10: wp_media ───────────────────────────────────────────────

pub async fn wp_media(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "import" => {
            let url = req_str(&args, "url")?;

            let mut cmd_args: Vec<String> = Vec::new();

            if let Some(title) = opt_str(&args, "title") {
                cmd_args.push(format!("--title={title}"));
            }
            if let Some(alt) = opt_str(&args, "alt") {
                cmd_args.push(format!("--alt={alt}"));
            }
            if let Some(post_id) = opt_i64(&args, "post_id") {
                cmd_args.push(format!("--post_id={post_id}"));
            }
            if opt_bool(&args, "featured").unwrap_or(false) {
                cmd_args.push("--featured_image".into());
            }

            let (media_bytes, filename) = download_public_media(url).await?;
            let (temp_dir, local_path) =
                write_wp_temp_file(&ctx.sys_user, &filename, &media_bytes).await?;

            let attachment_id =
                wpcli::media_import(&ctx.sys_user, &ctx.wp_root, &local_path, &cmd_args).await;

            remove_wp_temp_dir(&ctx.sys_user, &temp_dir).await;

            let attachment_id = attachment_id?;

            Ok(ToolsCallResult::json(&json!({
                "status": "imported",
                "attachment_id": attachment_id.trim(),
                "url": url,
            })))
        }

        "list" => {
            let count = opt_i64(&args, "count").unwrap_or(20).min(100);
            let output = wpcli::list_media(&ctx.sys_user, &ctx.wp_root, count).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        "delete" => {
            let media_id = opt_i64(&args, "media_id")
                .ok_or_else(|| AppError::BadRequest("media_id is required for delete".into()))?;
            wpcli::delete_media(&ctx.sys_user, &ctx.wp_root, &media_id.to_string()).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "deleted",
                "media_id": media_id,
            })))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_media action: {action}"
        ))),
    }
}

// ── Tool 11: wp_user ────────────────────────────────────────────────

pub async fn wp_user(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "create" => {
            let username = req_str(&args, "username")?;
            let email = req_str(&args, "email")?;
            validate_wp_positional(username, "Username", 60)?;
            validate_wp_positional(email, "Email", 254)?;

            let mut cmd_args: Vec<String> = Vec::new();
            // The password is handed to WP-CLI on stdin, never as `--user_pass=`
            // (argv is world-readable via /proc/<pid>/cmdline).
            let password = opt_str(&args, "password");
            if let Some(role) = opt_str(&args, "role") {
                if !matches!(
                    role,
                    "administrator" | "editor" | "author" | "contributor" | "subscriber"
                ) {
                    return Err(AppError::Validation("Unsupported WordPress role".into()));
                }
                cmd_args.push(format!("--role={role}"));
            }
            if let Some(display_name) = opt_str(&args, "display_name") {
                cmd_args.push(format!("--display_name={display_name}"));
            }

            let user_id = wpcli::create_user(
                &ctx.sys_user,
                &ctx.wp_root,
                username,
                email,
                &cmd_args,
                password,
            )
            .await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "created",
                "user_id": user_id.trim(),
                "username": username,
            })))
        }

        "update" => {
            let user_id = opt_i64(&args, "user_id")
                .ok_or_else(|| AppError::BadRequest("user_id is required for update".into()))?;
            let uid = user_id.to_string();

            let mut cmd_args: Vec<String> = Vec::new();
            if let Some(email) = opt_str(&args, "email") {
                cmd_args.push(format!("--user_email={email}"));
            }
            // Password via stdin (`--prompt=user_pass`), not argv.
            let password = opt_str(&args, "password");
            if let Some(role) = opt_str(&args, "role") {
                cmd_args.push(format!("--role={role}"));
            }
            if let Some(display_name) = opt_str(&args, "display_name") {
                cmd_args.push(format!("--display_name={display_name}"));
            }

            wpcli::update_user(
                &ctx.sys_user,
                &ctx.wp_root,
                &uid,
                &cmd_args,
                password,
            )
            .await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "updated",
                "user_id": user_id,
            })))
        }

        "delete" => {
            let user_id = opt_i64(&args, "user_id")
                .ok_or_else(|| AppError::BadRequest("user_id is required for delete".into()))?;
            let reassign = opt_i64(&args, "reassign").map(|r| r.to_string());
            wpcli::delete_user(
                &ctx.sys_user,
                &ctx.wp_root,
                &user_id.to_string(),
                reassign.as_deref(),
            )
            .await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "deleted",
                "user_id": user_id,
            })))
        }

        "list" => {
            let output = wpcli::list_users(&ctx.sys_user, &ctx.wp_root).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        "get" => {
            let user_id = opt_i64(&args, "user_id")
                .ok_or_else(|| AppError::BadRequest("user_id is required for get".into()))?;
            let output = wpcli::get_user(&ctx.sys_user, &ctx.wp_root, &user_id.to_string()).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!({"raw": output}));
            Ok(ToolsCallResult::json(&val))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_user action: {action}"
        ))),
    }
}

// ── Tool 12: wp_config ──────────────────────────────────────────────

/// Constants that cannot be changed via wp_config (security).
const BLOCKED_CONSTANTS: &[&str] = &[
    "DB_NAME",
    "DB_USER",
    "DB_PASSWORD",
    "DB_HOST",
    "DB_CHARSET",
    "DB_COLLATE",
    "ABSPATH",
    "WP_CONTENT_DIR",
    "WP_PLUGIN_DIR",
    "WPMU_PLUGIN_DIR",
    "WP_TEMP_DIR",
    "COOKIE_DOMAIN",
    "ADMIN_COOKIE_PATH",
    "COOKIEPATH",
    "SITECOOKIEPATH",
    "CUSTOM_USER_TABLE",
    "CUSTOM_USER_META_TABLE",
];

pub async fn wp_config(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "get" => {
            let key = req_str(&args, "key")?;
            validate_wp_positional(key, "Configuration key", 191)?;
            let value = wpcli::config_get(&ctx.sys_user, &ctx.wp_root, key).await?;
            Ok(ToolsCallResult::json(&json!({
                "key": key,
                "value": value,
            })))
        }

        "set" => {
            let key = req_str(&args, "key")?;
            let value = req_str(&args, "value")?;
            let raw = opt_bool(&args, "raw").unwrap_or(false);
            validate_wp_positional(key, "Configuration key", 191)?;
            validate_wp_value(value, "Configuration value", 65_536)?;

            if BLOCKED_CONSTANTS.contains(&key) {
                return Err(AppError::Validation(format!(
                    "Constant '{key}' cannot be changed for security reasons."
                )));
            }

            wpcli::config_set(&ctx.sys_user, &ctx.wp_root, key, value, raw).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "set",
                "key": key,
                "value": value,
            })))
        }

        "list" => {
            let output = wpcli::config_list(&ctx.sys_user, &ctx.wp_root).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        "shuffle_salts" => {
            wpcli::shuffle_salts(&ctx.sys_user, &ctx.wp_root).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "salts_shuffled",
            })))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_config action: {action}"
        ))),
    }
}

// ── Tool 13: wp_database ────────────────────────────────────────────

pub async fn wp_database(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "search_replace" => {
            let old_value = req_str(&args, "old_value")?;
            let new_value = req_str(&args, "new_value")?;
            let dry_run = opt_bool(&args, "dry_run").unwrap_or(false);
            validate_wp_positional(old_value, "Search value", 65_536)?;
            validate_wp_value(new_value, "Replacement value", 65_536)?;

            let output =
                wpcli::search_replace(&ctx.sys_user, &ctx.wp_root, old_value, new_value, dry_run)
                    .await?;

            Ok(ToolsCallResult::json(&json!({
                "status": if dry_run { "dry_run" } else { "replaced" },
                "old_value": old_value,
                "new_value": new_value,
                "output": output,
            })))
        }

        "export" => {
            let filename = opt_str(&args, "file").unwrap_or("wp-database.sql");
            // Ensure file stays within wp_root and is a .sql file
            if filename.contains("..") || filename.contains('/') {
                return Err(AppError::Validation(
                    "Filename must not contain '..' or '/'".into(),
                ));
            }
            if !filename.ends_with(".sql") {
                return Err(AppError::Validation(
                    "Export filename must end with .sql".into(),
                ));
            }
            let file_path = format!("{}/{filename}", ctx.wp_root);
            let output = wpcli::db_export(&ctx.sys_user, &ctx.wp_root, &file_path).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "exported",
                "file": file_path,
                "output": output,
            })))
        }

        "import" => {
            let filename = req_str(&args, "file")?;
            if filename.contains("..") || filename.contains('/') {
                return Err(AppError::Validation(
                    "Filename must not contain '..' or '/'".into(),
                ));
            }
            let file_path = format!("{}/{filename}", ctx.wp_root);
            let output = wpcli::db_import(&ctx.sys_user, &ctx.wp_root, &file_path).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "imported",
                "file": file_path,
                "output": output,
            })))
        }

        "optimize" => {
            let output = wpcli::db_optimize(&ctx.sys_user, &ctx.wp_root).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "optimized",
                "output": output,
            })))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_database action: {action}"
        ))),
    }
}

// ── Tool 14: wp_maintenance ─────────────────────────────────────────

pub async fn wp_maintenance(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "maintenance_on" => {
            wpcli::maintenance_mode(&ctx.sys_user, &ctx.wp_root, true).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "maintenance_enabled",
            })))
        }

        "maintenance_off" => {
            wpcli::maintenance_mode(&ctx.sys_user, &ctx.wp_root, false).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "maintenance_disabled",
            })))
        }

        "verify_checksums" => {
            let output = wpcli::verify_checksums(&ctx.sys_user, &ctx.wp_root).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "verified",
                "output": output,
            })))
        }

        "update_core" => {
            wpcli::update_core(&ctx.sys_user, &ctx.wp_root).await?;
            wpcli::update_db(&ctx.sys_user, &ctx.wp_root).await?;
            let version = wpcli::get_version(&ctx.sys_user, &ctx.wp_root)
                .await
                .unwrap_or_else(|_| "unknown".into());
            Ok(ToolsCallResult::json(&json!({
                "status": "updated",
                "version": version,
            })))
        }

        "update_all_plugins" => {
            let output = wpcli::update_all_plugins(&ctx.sys_user, &ctx.wp_root).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "updated",
                "output": output,
            })))
        }

        "update_all_themes" => {
            let output = wpcli::update_all_themes(&ctx.sys_user, &ctx.wp_root).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "updated",
                "output": output,
            })))
        }

        "flush_cache" => {
            purge_caches(&ctx.sys_user, &ctx.wp_root).await;
            Ok(ToolsCallResult::json(&json!({
                "status": "cache_flushed",
            })))
        }

        "flush_rewrite" => {
            wpcli::flush_rewrite(&ctx.sys_user, &ctx.wp_root).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "rewrite_flushed",
            })))
        }

        "delete_transients" => {
            wpcli::transient_delete_all(&ctx.sys_user, &ctx.wp_root).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "transients_deleted",
            })))
        }

        "cron_list" => {
            let output = wpcli::cron_event_list(&ctx.sys_user, &ctx.wp_root).await?;
            let val: Value = serde_json::from_str(&output).unwrap_or(json!([]));
            Ok(ToolsCallResult::json(&val))
        }

        "cron_run" => {
            let hook = req_str(&args, "hook")?;
            validate_wp_positional(hook, "Cron hook", 191)?;
            let output = wpcli::cron_event_run(&ctx.sys_user, &ctx.wp_root, hook).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "cron_executed",
                "hook": hook,
                "output": output,
            })))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_maintenance action: {action}"
        ))),
    }
}

// ── Tool 15: wp_export_import ───────────────────────────────────────

pub async fn wp_export_import(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = req_str(&args, "domain")?;
    let action = req_str(&args, "action")?;
    let path = opt_str(&args, "path");

    let ctx = resolve_wp_context(domain_name, path, user, state).await?;

    match action {
        "export" => {
            let filename = opt_str(&args, "file").unwrap_or("wp-export.xml");
            if filename.contains("..") || filename.contains('/') {
                return Err(AppError::Validation(
                    "Filename must not contain '..' or '/'".into(),
                ));
            }
            let file_path = format!("{}/{filename}", ctx.wp_root);

            let mut cmd_args: Vec<String> = vec![format!("--dir={}", ctx.wp_root)];

            if let Some(post_type) = opt_str(&args, "post_type") {
                if post_type != "all" {
                    cmd_args.push(format!("--post_type={post_type}"));
                }
            }

            // WP-CLI export uses --dir for output directory and generates filename
            // We'll use --filename_format to control the output name
            cmd_args.push(format!("--filename_format={filename}"));

            let output = wpcli::export_content(&ctx.sys_user, &ctx.wp_root, &cmd_args).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "exported",
                "file": file_path,
                "output": output,
            })))
        }

        "import" => {
            let filename = opt_str(&args, "file").unwrap_or("wp-export.xml");
            if filename.contains("..") || filename.contains('/') {
                return Err(AppError::Validation(
                    "Filename must not contain '..' or '/'".into(),
                ));
            }
            let file_path = format!("{}/{filename}", ctx.wp_root);

            // Ensure the WordPress importer plugin is available
            crate::services::wpcli::install_plugin(
                &ctx.sys_user,
                &ctx.wp_root,
                "wordpress-importer",
                true,
            )
            .await
            .map_err(|e| {
                AppError::SystemCommand(format!(
                    "Failed to install wordpress-importer plugin (required for WXR import): {e}"
                ))
            })?;

            let output = wpcli::import_content(&ctx.sys_user, &ctx.wp_root, &file_path).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "imported",
                "file": file_path,
                "output": output,
            })))
        }

        _ => Err(AppError::BadRequest(format!(
            "Unknown wp_export_import action: {action}"
        ))),
    }
}
