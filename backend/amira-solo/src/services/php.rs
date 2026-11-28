//! PHP settings and extension management service.
//!
//! Manages per-domain PHP INI overrides (stored in the database and applied
//! to the PHP-FPM pool config) and lists loaded extensions for a given PHP
//! version.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::php::{
    DomainPhpSettings, PhpExtension, PhpExtensionsResponse, PhpVersionInfo, PhpVersionsResponse,
    UpdatePhpSettingsRequest,
};
use crate::services::nginx;

/// Dangerous PHP directives that must not be set via custom_settings.
const BLOCKED_DIRECTIVES: &[&str] = &[
    "disable_functions",
    "disable_classes",
    "open_basedir",
    "doc_root",
    "extension_dir",
    "extension",
    "zend_extension",
    "include_path",
    "sendmail_path",
    "auto_prepend_file",
    "auto_append_file",
];

/// The php.ini settings a site may set: an ALLOWLIST of per-directory /
/// per-script settings. On MiraServe
/// a site's settings are a `[PATH=...]` section of PHP-FPM's php.ini, read
/// with system rights, so only settings known to be safe per site are
/// taken. installer/solo/lib/sudoers.sh
/// (PHP_VALUE_ALLOWED) checks the same list.
pub const ALLOWED_SETTINGS: &[&str] = &[
    "memory_limit",
    "max_execution_time",
    "max_input_time",
    "max_input_vars",
    "max_input_nesting_level",
    "post_max_size",
    "upload_max_filesize",
    "max_file_uploads",
    "display_errors",
    "display_startup_errors",
    "log_errors",
    "error_reporting",
    "html_errors",
    "date.timezone",
    "default_charset",
    "default_socket_timeout",
    "short_open_tag",
    "output_buffering",
    "implicit_flush",
    "zlib.output_compression",
    "zlib.output_compression_level",
    "session.gc_maxlifetime",
    "session.gc_probability",
    "session.gc_divisor",
    "session.cookie_lifetime",
    "session.cookie_secure",
    "session.cookie_httponly",
    "session.cookie_samesite",
    "session.cookie_path",
    "session.cookie_domain",
    "session.use_strict_mode",
    "session.use_only_cookies",
    "session.use_cookies",
    "session.name",
    "session.cache_limiter",
    "session.cache_expire",
    "session.sid_length",
    "session.sid_bits_per_character",
    "session.save_path",
    "upload_tmp_dir",
    "sys_temp_dir",
    "soap.wsdl_cache_dir",
    "soap.wsdl_cache_enabled",
    "soap.wsdl_cache_ttl",
    "arg_separator.output",
    "arg_separator.input",
    "precision",
    "serialize_precision",
    "ignore_user_abort",
    "user_agent",
    "pcre.backtrack_limit",
    "pcre.recursion_limit",
    "pcre.jit",
    "allow_url_fopen",
    "expose_php",
    "intl.default_locale",
    "mbstring.language",
    "mbstring.substitute_character",
    "mail.add_x_header",
    "auto_detect_line_endings",
    "opcache.enable",
];

/// The settings the page sets with their own, checked fields: never also
/// as a custom setting (the checked field is the only source of its value).
pub const STRUCTURED_SETTINGS: &[&str] = &[
    "memory_limit",
    "max_execution_time",
    "max_input_time",
    "post_max_size",
    "upload_max_filesize",
    "max_file_uploads",
    "max_input_vars",
    "display_errors",
    "error_reporting",
    "date.timezone",
    "session.gc_maxlifetime",
];

/// Validate a PHP memory/size value like "256M", "1G", "64K".
fn validate_memory_value(v: &str) -> Result<(), AppError> {
    let re = regex_lite::Regex::new(r"^\d+[KMG]$").unwrap();
    if !re.is_match(v) {
        return Err(AppError::Validation(format!(
            "Invalid memory value '{v}'. Expected format like '256M', '1G', or '64K'."
        )));
    }
    Ok(())
}

/// php.ini settings that name a folder: only the account's own home (the
/// root helper refuses anything else in the site's configuration). Not
/// /tmp: every account of a PHP version shares it.
const PATH_SETTINGS: &[&str] = &["upload_tmp_dir", "session.save_path", "sys_temp_dir", "soap.wsdl_cache_dir"];

/// Characters that cannot appear in a value (they would end or interpolate
/// the quoted nginx `fastcgi_param PHP_VALUE` string). Refused with 422,
/// never stripped and saved.
const UNSAFE_VALUE_CHARS: &[char] = &['"', ';', '$', '{', '}', '\\', '\n', '\r'];

/// One PHP setting as the site's configuration may carry it (save time and
/// when the configuration is written), for the account `system_user`.
pub fn php_setting_problem(key: &str, value: &str, system_user: Option<&str>) -> Option<String> {
    let k = key.to_lowercase();
    if k.is_empty() || k.len() > 64 || !k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.') {
        return Some(format!("PHP setting name '{key}' is not valid"));
    }
    if BLOCKED_DIRECTIVES.contains(&k.as_str()) || matches!(k.as_str(), "error_log" | "user_dir" | "mail.log" | "session.save_handler") {
        return Some(format!("PHP directive '{key}' cannot be set per site"));
    }
    if !ALLOWED_SETTINGS.contains(&k.as_str()) {
        return Some(format!("PHP directive '{key}' cannot be set per site (not one of the settings a site may change)"));
    }
    if value.contains(UNSAFE_VALUE_CHARS) || value.chars().any(char::is_control) {
        return Some(format!("PHP setting '{key}' contains a character that is not allowed (\" ; $ {{ }} \\ or a line break)"));
    }
    if PATH_SETTINGS.contains(&k.as_str()) {
        let own = system_user.map(|u| format!("/home/{u}/"));
        let v = format!("{}/", value.trim_end_matches('/'));
        let ok = !value.split('/').any(|c| c == "..") && own.as_deref().is_some_and(|o| v.starts_with(o));
        if !ok {
            return Some(format!("PHP setting '{key}' must be a folder in the account's own home"));
        }
    }
    None
}

/// Validate custom_settings keys against the blocklist and values for injection.
/// (Temporary folders, 1.28.5: `php_setting_problem` with the account, at the
/// caller.)
fn validate_custom_settings(settings: &serde_json::Value) -> Result<(), AppError> {
    let obj = settings
        .as_object()
        .ok_or_else(|| AppError::Validation("custom_settings must be a JSON object".to_owned()))?;

    for (key, value) in obj {
        let key_lower = key.to_lowercase();
        for blocked in BLOCKED_DIRECTIVES {
            if key_lower == *blocked {
                return Err(AppError::Validation(format!(
                    "PHP directive '{key}' cannot be set via custom settings"
                )));
            }
        }
        // Values must be strings.
        if !value.is_string() {
            return Err(AppError::Validation(format!(
                "custom_settings value for '{key}' must be a string"
            )));
        }
        // Reject newlines / config injection.
        if let Some(s) = value.as_str() {
            if s.contains('\n') || s.contains('\r') {
                return Err(AppError::Validation(format!(
                    "custom_settings value for '{key}' contains invalid characters"
                )));
            }
        }
    }

    Ok(())
}

/// Fetch PHP settings for a domain, returning DB defaults if no row exists.
pub async fn get_php_settings(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<DomainPhpSettings, AppError> {
    let settings = sqlx::query_as::<_, DomainPhpSettings>(
        "SELECT * FROM domain_php_settings WHERE domain_id = $1",
    )
    .bind(domain_id)
    .fetch_optional(db)
    .await?;

    Ok(settings.unwrap_or_else(|| default_settings(domain_id, account_id)))
}

/// Build a default DomainPhpSettings (mirrors the DB column defaults).
pub fn default_settings(domain_id: Uuid, account_id: Uuid) -> DomainPhpSettings {
    let now = chrono::Utc::now();
    DomainPhpSettings {
        id: Uuid::nil(),
        domain_id,
        account_id,
        memory_limit: "256M".to_owned(),
        max_execution_time: 300,
        max_input_time: 120,
        post_max_size: "64M".to_owned(),
        upload_max_filesize: "64M".to_owned(),
        max_file_uploads: 20,
        max_input_vars: 1000,
        display_errors: false,
        error_reporting: "E_ALL & ~E_DEPRECATED & ~E_STRICT".to_owned(),
        date_timezone: "UTC".to_owned(),
        session_gc_maxlifetime: 1440,
        custom_settings: serde_json::json!({}),
        created_at: now,
        updated_at: now,
    }
}

/// Update (upsert) PHP settings for a domain, regenerate server block, reload Nginx.
/// [`update_php_settings_held`] under the domain's lock, so two saves, or a
/// save during an .htaccess import, write the database and PHP's
/// configuration in the same order.
pub async fn update_php_settings(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    req: UpdatePhpSettingsRequest,
    paths: &PathsConfig,
) -> Result<DomainPhpSettings, AppError> {
    let _lock = crate::services::web_apply::domain_lock_db(domain_id).await?;
    update_php_settings_held(db, domain_id, account_id, req, paths).await
}

/// For a caller that holds the domain's lock (the .htaccess import). When the
/// new settings cannot be put into effect, the row goes back and the previous
/// settings are applied again: never new settings in the database with old
/// ones running.
pub async fn update_php_settings_held(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    req: UpdatePhpSettingsRequest,
    paths: &PathsConfig,
) -> Result<DomainPhpSettings, AppError> {
    // Validate memory values.
    if let Some(ref v) = req.memory_limit {
        validate_memory_value(v)?;
    }
    if let Some(ref v) = req.post_max_size {
        validate_memory_value(v)?;
    }
    if let Some(ref v) = req.upload_max_filesize {
        validate_memory_value(v)?;
    }

    // Validate numeric ranges.
    if let Some(v) = req.max_execution_time {
        if v < 0 || v > 86400 {
            return Err(AppError::Validation(
                "max_execution_time must be 0-86400".to_owned(),
            ));
        }
    }
    if let Some(v) = req.max_input_time {
        if v < -1 || v > 86400 {
            return Err(AppError::Validation(
                "max_input_time must be -1 to 86400".to_owned(),
            ));
        }
    }
    if let Some(v) = req.max_file_uploads {
        if v < 0 || v > 10000 {
            return Err(AppError::Validation(
                "max_file_uploads must be 0-10000".to_owned(),
            ));
        }
    }
    if let Some(v) = req.max_input_vars {
        if v < 0 || v > 100000 {
            return Err(AppError::Validation(
                "max_input_vars must be 0-100000".to_owned(),
            ));
        }
    }
    if let Some(v) = req.session_gc_maxlifetime {
        if v < 0 || v > 604800 {
            return Err(AppError::Validation(
                "session_gc_maxlifetime must be 0-604800".to_owned(),
            ));
        }
    }

    // Validate custom_settings (the same rules the site's configuration
    // is held to, at save time, with the key named).
    if let Some(ref cs) = req.custom_settings {
        validate_custom_settings(cs)?;
        let user = crate::services::accounts::get_account(db, account_id).await?.system_username;
        if let Some(obj) = cs.as_object() {
            for (k, v) in obj {
                if STRUCTURED_SETTINGS.contains(&k.to_ascii_lowercase().as_str()) {
                    return Err(AppError::Validation(format!("'{k}' has its own field on this page; it is not a custom setting")));
                }
                if let Some(problem) = php_setting_problem(k, v.as_str().unwrap_or_default(), user.as_deref()) {
                    return Err(AppError::Validation(problem));
                }
            }
        }
    }
    for (k, v) in [("error_reporting", req.error_reporting.as_deref()), ("date.timezone", req.date_timezone.as_deref())] {
        if let Some(v) = v {
            if let Some(problem) = php_setting_problem(k, v, None) {
                return Err(AppError::Validation(problem));
            }
        }
    }

    // The row as it is, for the way back when the new settings cannot be
    // put into effect.
    let before = crate::services::web_apply::copy_rows_held(db, crate::services::web_apply::RuleTable::PhpSettings, domain_id).await?;

    // Get existing settings or defaults.
    let existing = get_php_settings(db, domain_id, account_id).await?;

    let memory_limit = req.memory_limit.unwrap_or(existing.memory_limit);
    let max_execution_time = req
        .max_execution_time
        .unwrap_or(existing.max_execution_time);
    let max_input_time = req.max_input_time.unwrap_or(existing.max_input_time);
    let post_max_size = req.post_max_size.unwrap_or(existing.post_max_size);
    let upload_max_filesize = req
        .upload_max_filesize
        .unwrap_or(existing.upload_max_filesize);
    let max_file_uploads = req.max_file_uploads.unwrap_or(existing.max_file_uploads);
    let max_input_vars = req.max_input_vars.unwrap_or(existing.max_input_vars);
    let display_errors = req.display_errors.unwrap_or(existing.display_errors);
    let error_reporting = req.error_reporting.unwrap_or(existing.error_reporting);
    let date_timezone = req.date_timezone.unwrap_or(existing.date_timezone);
    let session_gc_maxlifetime = req
        .session_gc_maxlifetime
        .unwrap_or(existing.session_gc_maxlifetime);
    let custom_settings = req.custom_settings.unwrap_or(existing.custom_settings);

    let settings = sqlx::query_as::<_, DomainPhpSettings>(
        r#"
        INSERT INTO domain_php_settings (
            domain_id, account_id,
            memory_limit, max_execution_time, max_input_time,
            post_max_size, upload_max_filesize, max_file_uploads,
            max_input_vars, display_errors, error_reporting,
            date_timezone, session_gc_maxlifetime, custom_settings
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
        ON CONFLICT (domain_id) DO UPDATE SET
            memory_limit = EXCLUDED.memory_limit,
            max_execution_time = EXCLUDED.max_execution_time,
            max_input_time = EXCLUDED.max_input_time,
            post_max_size = EXCLUDED.post_max_size,
            upload_max_filesize = EXCLUDED.upload_max_filesize,
            max_file_uploads = EXCLUDED.max_file_uploads,
            max_input_vars = EXCLUDED.max_input_vars,
            display_errors = EXCLUDED.display_errors,
            error_reporting = EXCLUDED.error_reporting,
            date_timezone = EXCLUDED.date_timezone,
            session_gc_maxlifetime = EXCLUDED.session_gc_maxlifetime,
            custom_settings = EXCLUDED.custom_settings,
            updated_at = NOW()
        RETURNING *
        "#,
    )
    .bind(domain_id)
    .bind(account_id)
    .bind(&memory_limit)
    .bind(max_execution_time)
    .bind(max_input_time)
    .bind(&post_max_size)
    .bind(&upload_max_filesize)
    .bind(max_file_uploads)
    .bind(max_input_vars)
    .bind(display_errors)
    .bind(&error_reporting)
    .bind(&date_timezone)
    .bind(session_gc_maxlifetime)
    .bind(&custom_settings)
    .fetch_one(db)
    .await?;

    // Regenerate server block + reload Nginx + reload PHP-FPM.
    if let Err(e) = regenerate_domain_vhost(db, domain_id, &settings, paths).await {
        restore_php_row(db, &before, domain_id, paths).await;
        return Err(e);
    }

    Ok(settings)
}

/// Reset PHP settings for a domain to defaults.
pub async fn reset_php_settings(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    paths: &PathsConfig,
) -> Result<DomainPhpSettings, AppError> {
    let _lock = crate::services::web_apply::domain_lock_db(domain_id).await?;
    let before = crate::services::web_apply::copy_rows_held(db, crate::services::web_apply::RuleTable::PhpSettings, domain_id).await?;
    // Delete the row — DB defaults apply.
    sqlx::query("DELETE FROM domain_php_settings WHERE domain_id = $1")
        .bind(domain_id)
        .execute(db)
        .await?;

    let defaults = default_settings(domain_id, account_id);

    // Regenerate server block with empty overrides + reload Nginx + reload PHP-FPM.
    if let Err(e) = regenerate_domain_vhost(db, domain_id, &defaults, paths).await {
        restore_php_row(db, &before, domain_id, paths).await;
        return Err(e);
    }

    Ok(defaults)
}

/// The domain's PHP settings row back as it was, and those settings applied
/// again (logged when that fails too).
async fn restore_php_row(db: &PgPool, before: &crate::services::web_apply::RowCopy, domain_id: Uuid, paths: &PathsConfig) {
    if let Err(e) = crate::services::web_apply::restore_rows(db, before).await {
        tracing::error!(%domain_id, error = %e, "PHP settings could not be put back after a failed apply");
        return;
    }
    if let Err(e) = reapply_php_settings(db, domain_id, paths).await {
        tracing::error!(%domain_id, error = %e, "the previous PHP settings were put back but could not be applied again");
    }
}

/// Build the nginx `fastcgi_param PHP_VALUE "...";` block that applies a
/// domain's PHP settings to its PHP-FPM requests. Returns an indented block
/// with a trailing newline, ready to inject into the `location ~ \.php$` of a
/// generated server config, or an empty string if there is nothing to set.
///
/// These are per-DOMAIN and go through nginx (not the per-USER FPM pool), so
/// the pool must NOT lock these keys with `php_admin_value` or they'd override
/// what we set here — that was the bug that pinned upload_max_filesize at 64M.
pub fn build_php_value_param(settings: &DomainPhpSettings) -> String {
    build_php_value_param_for(settings, None)
}

/// [`build_php_value_param`] for the site's account `owner` (folder
/// settings are kept only when they are the account's own; unknown owner:
/// left out).
pub fn build_php_value_param_for(settings: &DomainPhpSettings, owner: Option<&str>) -> String {
    // Sanitize: values are already validated, but never let a newline or quote
    // break out of the fastcgi_param string.
    // Strip every character that could break out of / interpolate inside a
    // quoted nginx directive value: a `$` in error_reporting or a timezone
    // became an unknown-variable directive, failing the GLOBAL `nginx -t` and
    // blocking every later reload for every tenant.
    let clean = |s: &str| s.replace(['"', '\n', '\r', '$', '\\', ';', '{', '}'], "");

    let mut entries = vec![
        format!("memory_limit={}", clean(&settings.memory_limit)),
        format!("max_execution_time={}", settings.max_execution_time),
        format!("max_input_time={}", settings.max_input_time),
        format!("post_max_size={}", clean(&settings.post_max_size)),
        format!(
            "upload_max_filesize={}",
            clean(&settings.upload_max_filesize)
        ),
        format!("max_file_uploads={}", settings.max_file_uploads),
        format!("max_input_vars={}", settings.max_input_vars),
        format!(
            "display_errors={}",
            if settings.display_errors { "On" } else { "Off" }
        ),
        format!("error_reporting={}", clean(&settings.error_reporting)),
        format!("date.timezone={}", clean(&settings.date_timezone)),
        format!("session.gc_maxlifetime={}", settings.session_gc_maxlifetime),
    ];

    if let Some(obj) = settings.custom_settings.as_object() {
        for (key, value) in obj {
            if let Some(v) = value.as_str() {
                // A stored value that the current rules refuse is left
                // out (with a warning), never stripped into something else,
                // and never blocks the site's other settings.
                if let Some(problem) = php_setting_problem(key, v, owner) {
                    tracing::warn!(domain_id = %settings.domain_id, %problem, "PHP custom setting skipped");
                    continue;
                }
                if STRUCTURED_SETTINGS.contains(&key.to_ascii_lowercase().as_str()) {
                    tracing::warn!(domain_id = %settings.domain_id, key, "PHP custom setting skipped: it has its own field");
                    continue;
                }
                entries.push(format!("{key}={v}"));
            }
        }
    }

    // PHP-FPM reads newline-separated key=value pairs from a single PHP_VALUE.
    format!(
        "        fastcgi_param PHP_VALUE \"{}\";\n",
        entries.join("\n")
    )
}

/// MiraServe variant: write (or move to the site's PHP version) the file
/// with the site's PHP settings and reload that PHP-FPM. Called when the
/// site is created — so the values the PHP page shows are the ones PHP
/// really uses from the first request, as on Nginx where the site block
/// carries them — and whenever they are saved or reset.
pub async fn write_site_ini(domain: &str, docroot: &str, php_version: &str, php_value_params: &str) -> Result<(), AppError> {
    // The file name is the site's name, lower case, a plain host name
    // (the same form on writing and on removal).
    let domain = domain.to_ascii_lowercase();
    let domain = domain.as_str();
    if domain.is_empty() || domain.len() > 253 || !domain.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-') || domain.starts_with('.') || domain.contains("..") {
        return Err(AppError::Validation(format!("{domain:?} is not a site name")));
    }
    if !docroot.starts_with('/') || docroot.contains(['\n', ']', '"']) {
        return Err(AppError::Validation("the document root cannot be used in a PHP configuration section".to_owned()));
    }
    let ini = site_ini(domain, docroot, php_value_params);
    if !nginx::is_php_version_installed(php_version) {
        return Err(AppError::Validation(format!("PHP {php_version} is not installed: the site's PHP settings cannot be applied")));
    }
    for version in nginx::PHP_VERSIONS {
        let path = site_ini_path(version, domain);
        if *version == php_version {
            // Same content: not written again, but PHP-FPM is still
            // reloaded below (a retry after a failed reload must reload,
            // although the file matches).
            if !tokio::fs::read_to_string(&path).await.is_ok_and(|current| current == ini) {
                nginx::sudo_write_config(&path, &ini).await?;
            }
        } else if std::path::Path::new(&path).exists() {
            // The site moved to another PHP version.
            remove_site_ini_file(version, domain).await;
            let _ = nginx::reload_php_fpm(version).await;
        }
    }
    // `reload` (SIGUSR2), never a restart: with `process_control_timeout`
    // set (the installer does it on the variant) running requests finish.
    let reloaded = nginx::reload_php_fpm(php_version).await;
    // The PHP route's timeout follows max_execution_time:
    // MiraServe's configuration is written again soon.
    crate::services::webserver::miraserve::schedule_reload();
    reloaded
}

/// MiraServe variant: the site is gone, so is its PHP settings file.
pub async fn remove_site_ini(domain: &str) {
    // The file's name is the lower-case site name (as write_site_ini writes it).
    let domain = domain.to_ascii_lowercase();
    let domain = domain.as_str();
    for version in nginx::PHP_VERSIONS {
        let path = site_ini_path(version, domain);
        if std::path::Path::new(&path).exists() {
            remove_site_ini_file(version, domain).await;
            let _ = nginx::reload_php_fpm(version).await;
        }
    }
    // A reset of the site's PHP settings: its route timeout follows php.ini.
    crate::services::webserver::miraserve::schedule_reload();
}

/// The call that removes one site's settings file: `rm -f` through the root
/// helper (`rootfs`, crate::sudo), which accepts exactly this file name in
/// /etc/php (no `.`/`..`, a managed name).
fn site_ini_remove_command(php_version: &str, domain: &str) -> [String; 4] {
    ["rm".to_owned(), "-f".to_owned(), "--".to_owned(), site_ini_path(php_version, &domain.to_ascii_lowercase())]
}

async fn remove_site_ini_file(php_version: &str, domain: &str) {
    let out = crate::sudo::Sudo::new().args(site_ini_remove_command(php_version, domain)).output().await;
    match out {
        Ok(o) if o.status.success() => {}
        Ok(o) => tracing::warn!(domain, php_version, error = %String::from_utf8_lossy(&o.stderr).trim(), "the site's PHP settings file was not removed"),
        Err(e) => tracing::warn!(domain, php_version, error = %e, "the site's PHP settings file was not removed"),
    }
}

/// MiraServe variant: file that holds one site's PHP settings.
#[must_use]
pub fn site_ini_path(php_version: &str, domain: &str) -> String {
    format!("/etc/php/{php_version}/fpm/conf.d/90-amira-site-{domain}.ini")
}

/// MiraServe variant: the site's PHP settings as a per-folder section of
/// PHP-FPM's configuration. `php_value_params` is [`build_php_value_param`]'s
/// output (already cleaned); its `key=value` lines are taken over.
#[must_use]
pub fn site_ini(domain: &str, docroot: &str, php_value_params: &str) -> String {
    let body = php_value_params.split_once('"').and_then(|(_, rest)| rest.rsplit_once('"')).map_or("", |(inner, _)| inner);
    let mut out = format!("; Managed by Amira Solo (MiraServe variant) - PHP settings of {domain}\n; Rewritten when the settings are saved in the panel.\n[PATH={docroot}]\n");
    for line in body.lines() {
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            let ok_key = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'));
            // No section header, comment or line break can be smuggled in.
            let value = value.trim().replace(['[', ']', ';', '\r'], "");
            if ok_key && !value.is_empty() {
                out.push_str(&format!("{key} = \"{value}\"\n"));
            }
        }
    }
    out
}

/// Build PHP-FPM INI override lines from PHP settings.
pub fn build_ini_overrides(settings: &DomainPhpSettings) -> Vec<String> {
    let mut lines = vec![
        format!("php_value memory_limit {}", settings.memory_limit),
        format!(
            "php_value max_execution_time {}",
            settings.max_execution_time
        ),
        format!("php_value max_input_time {}", settings.max_input_time),
        format!("php_value post_max_size {}", settings.post_max_size),
        format!(
            "php_value upload_max_filesize {}",
            settings.upload_max_filesize
        ),
        format!("php_value max_file_uploads {}", settings.max_file_uploads),
        format!("php_value max_input_vars {}", settings.max_input_vars),
        format!(
            "php_flag display_errors {}",
            if settings.display_errors { "On" } else { "Off" }
        ),
        format!("php_value error_reporting {}", settings.error_reporting),
        format!("php_value date.timezone {}", settings.date_timezone),
        format!(
            "php_value session.gc_maxlifetime {}",
            settings.session_gc_maxlifetime
        ),
    ];

    // Append custom settings.
    if let Some(obj) = settings.custom_settings.as_object() {
        for (key, value) in obj {
            if let Some(v) = value.as_str() {
                // (The same rules as the site's configuration; a folder
                // setting needs the account, which is not known here: left out.)
                if php_setting_problem(key, v, None).is_none() && !STRUCTURED_SETTINGS.contains(&key.to_ascii_lowercase().as_str()) {
                    lines.push(format!("php_value {key} {v}"));
                }
            }
        }
    }

    lines
}

/// Helper to load INI overrides for a domain (returns empty vec on error / no settings).
pub async fn load_ini_overrides(db: &PgPool, domain_id: Uuid) -> Vec<String> {
    let row = sqlx::query_as::<_, DomainPhpSettings>(
        "SELECT * FROM domain_php_settings WHERE domain_id = $1",
    )
    .bind(domain_id)
    .fetch_optional(db)
    .await;

    match row {
        Ok(Some(settings)) => build_ini_overrides(&settings),
        _ => Vec::new(),
    }
}

/// List loaded PHP extensions for a given PHP version.
pub async fn list_extensions(php_version: &str) -> Result<PhpExtensionsResponse, AppError> {
    let compact = php_version.replace('.', "");
    let php_bin = format!("/usr/bin/php{compact}");

    if !std::path::Path::new(&php_bin).exists() {
        // Fall back to system php binary
        let alt_bin = format!("/usr/bin/php{php_version}");
        if !std::path::Path::new(&alt_bin).exists() {
            return Err(AppError::BadRequest(format!(
                "PHP binary not found for version {php_version}"
            )));
        }
    }

    let php_bin = format!("/usr/bin/php{php_version}");

    let output = tokio::process::Command::new(&php_bin)
        .args(["-m"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute php -m: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!("php -m failed: {stderr}")));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Parse: skip header lines like "[PHP Modules]" and "[Zend Modules]", deduplicate.
    let mut seen = std::collections::HashSet::new();
    let extensions: Vec<PhpExtension> = stdout
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('[')
        })
        .filter(|line| seen.insert(line.trim().to_owned()))
        .map(|line| PhpExtension {
            name: line.trim().to_owned(),
        })
        .collect();

    Ok(PhpExtensionsResponse {
        php_version: php_version.to_owned(),
        extensions,
    })
}

// ── PHP Version Management ──────────────────────────────────────────

/// Known PHP versions that can be managed (ondrej PPA).
const KNOWN_PHP_VERSIONS: &[&str] = &["8.1", "8.2", "8.3", "8.4"];

/// Validate a version string is in our known list.
fn validate_php_version(version: &str) -> Result<(), AppError> {
    if !KNOWN_PHP_VERSIONS.contains(&version) {
        return Err(AppError::Validation(format!(
            "Unknown PHP version '{version}'. Supported: {}",
            KNOWN_PHP_VERSIONS.join(", ")
        )));
    }
    Ok(())
}

/// Check if a PHP version is installed by looking for its binary.
fn is_php_installed(version: &str) -> bool {
    std::path::Path::new(&format!("/usr/bin/php{version}")).exists()
}

/// Get the default PHP CLI version by running `php -v`.
async fn get_default_php_version() -> String {
    let output = tokio::process::Command::new("php")
        .args(["-v"])
        .output()
        .await;
    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = stdout.lines().next() {
                if let Some(ver) = line.strip_prefix("PHP ") {
                    let parts: Vec<&str> = ver.split('.').collect();
                    if parts.len() >= 2 {
                        return format!("{}.{}", parts[0], parts[1]);
                    }
                }
            }
            "8.3".to_owned()
        }
        _ => "8.3".to_owned(),
    }
}

/// Build a JSON array string of currently installed PHP versions.
fn get_installed_versions_json() -> String {
    let installed: Vec<&str> = KNOWN_PHP_VERSIONS
        .iter()
        .copied()
        .filter(|v| is_php_installed(v))
        .collect();
    serde_json::to_string(&installed).unwrap_or_else(|_| "[]".to_owned())
}

/// List all known PHP versions with their install/active/default status.
pub async fn list_php_versions() -> Result<PhpVersionsResponse, AppError> {
    let default_ver = get_default_php_version().await;
    let mut versions = Vec::new();

    for &ver in KNOWN_PHP_VERSIONS {
        let installed = is_php_installed(ver);
        let active = if installed {
            let status = crate::sudo::Sudo::new()
                .args(["systemctl", "is-active", &format!("php{ver}-fpm")])
                .output()
                .await;
            matches!(status, Ok(out) if out.status.success())
        } else {
            false
        };

        versions.push(PhpVersionInfo {
            version: ver.to_owned(),
            installed,
            active,
            is_default: ver == default_ver,
        });
    }

    Ok(PhpVersionsResponse {
        default_version: default_ver,
        versions,
    })
}

/// Install a PHP version with common extensions.
pub async fn install_php_version(version: &str, db: &PgPool) -> Result<(), AppError> {
    validate_php_version(version)?;

    if is_php_installed(version) {
        return Err(AppError::Validation(format!(
            "PHP {version} is already installed"
        )));
    }

    let extensions = [
        "fpm", "cli", "common", "mysql", "pgsql", "sqlite3", "curl", "gd", "mbstring", "xml",
        "zip", "bcmath", "soap", "intl", "readline", "ldap", "imap", "imagick", "redis",
    ];

    let packages: Vec<String> = extensions
        .iter()
        .map(|ext| format!("php{version}-{ext}"))
        .collect();

    let mut args = vec![
        "install".to_owned(),
        "-y".to_owned(),
        "--no-install-recommends".to_owned(),
    ];
    args.extend(packages);

    let mut sudo_args = vec!["apt-get".to_owned()];
    sudo_args.extend(args);

    let output = crate::sudo::Sudo::new()
        .args(&sudo_args)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to run apt-get: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "Failed to install PHP {version}: {stderr}"
        )));
    }

    // Enable and start FPM.
    let _ = crate::sudo::Sudo::new()
        .args(["systemctl", "enable", &format!("php{version}-fpm")])
        .output()
        .await;
    let _ = crate::sudo::Sudo::new()
        .args(["systemctl", "start", &format!("php{version}-fpm")])
        .output()
        .await;

    // Update available_php_versions in panel_settings.
    update_available_versions_setting(db).await;

    Ok(())
}

/// Uninstall a PHP version.
pub async fn uninstall_php_version(version: &str, db: &PgPool) -> Result<(), AppError> {
    validate_php_version(version)?;

    if !is_php_installed(version) {
        return Err(AppError::Validation(format!(
            "PHP {version} is not installed"
        )));
    }

    // Don't allow uninstalling the default version.
    let default_ver = get_default_php_version().await;
    if version == default_ver {
        return Err(AppError::Validation(format!(
            "Cannot uninstall PHP {version} -- it is the default CLI version. Change the default first."
        )));
    }

    // Stop and disable FPM first.
    let _ = crate::sudo::Sudo::new()
        .args(["systemctl", "stop", &format!("php{version}-fpm")])
        .output()
        .await;
    let _ = crate::sudo::Sudo::new()
        .args(["systemctl", "disable", &format!("php{version}-fpm")])
        .output()
        .await;

    // Remove packages.
    let output = crate::sudo::Sudo::new()
        .args(["apt-get", "remove", "-y", &format!("php{version}-*")])
        .env("DEBIAN_FRONTEND", "noninteractive")
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to run apt-get: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "Failed to uninstall PHP {version}: {stderr}"
        )));
    }

    // Clean up.
    let _ = crate::sudo::Sudo::new()
        .args(["apt-get", "autoremove", "-y"])
        .env("DEBIAN_FRONTEND", "noninteractive")
        .output()
        .await;

    // Update available_php_versions in panel_settings.
    update_available_versions_setting(db).await;

    Ok(())
}

/// Set the default PHP CLI version via `update-alternatives`.
pub async fn set_default_php_version(version: &str) -> Result<(), AppError> {
    validate_php_version(version)?;

    if !is_php_installed(version) {
        return Err(AppError::Validation(format!(
            "PHP {version} is not installed. Install it first."
        )));
    }

    let output = crate::sudo::Sudo::new()
        .args([
            "update-alternatives",
            "--set",
            "php",
            &format!("/usr/bin/php{version}"),
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to run update-alternatives: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "Failed to set default PHP version: {stderr}"
        )));
    }

    Ok(())
}

/// Update the `available_php_versions` panel setting with currently installed versions.
async fn update_available_versions_setting(db: &PgPool) {
    let versions_json = get_installed_versions_json();
    let result = sqlx::query(
        r#"
        INSERT INTO panel_settings (key, value, category, updated_at)
        VALUES ('available_php_versions', $1, 'php', NOW())
        ON CONFLICT (key) DO UPDATE
            SET value = EXCLUDED.value,
                updated_at = NOW()
        "#,
    )
    .bind(&versions_json)
    .execute(db)
    .await;

    if let Err(e) = result {
        tracing::error!(error = %e, "failed to update available_php_versions setting");
    }
}

/// Update the `default_php_version` panel setting.
pub async fn update_default_version_setting(db: &PgPool, version: &str) {
    let result = sqlx::query(
        r#"
        INSERT INTO panel_settings (key, value, category, updated_at)
        VALUES ('default_php_version', $1, 'php', NOW())
        ON CONFLICT (key) DO UPDATE
            SET value = EXCLUDED.value,
                updated_at = NOW()
        "#,
    )
    .bind(version)
    .execute(db)
    .await;

    if let Err(e) = result {
        tracing::error!(error = %e, "failed to update default_php_version setting");
    }
}

/// MiraServe: the site's PHP settings file again, from the stored settings,
/// for the domain's current PHP version and document root (a new PHP
/// version or document root moves the file with it).
pub async fn refresh_site_ini(db: &PgPool, domain_id: Uuid) -> Result<(), AppError> {
    let domain_row = crate::services::domains::get_domain(db, domain_id).await?;
    let account = crate::services::accounts::get_account(db, domain_row.account_id).await?;
    let settings = get_php_settings(db, domain_id, account.id).await?;
    let sys_username = account.system_username.as_deref();
    let php_version = domain_row.php_version.as_deref().unwrap_or("8.3");
    let Some(docroot) = domain_row.document_root.as_deref() else {
        return Ok(());
    };
    let params = build_php_value_param_for(&settings, sys_username);
    write_site_ini(&domain_row.domain, docroot, php_version, &params).await
}

/// The domain's stored PHP settings into effect again (after a failed
/// change put the row back): the site block on Nginx, PHP-FPM's per-site
/// file on MiraServe.
pub async fn reapply_php_settings(db: &PgPool, domain_id: Uuid, paths: &PathsConfig) -> Result<(), AppError> {
    let domain_row = crate::services::domains::get_domain(db, domain_id).await?;
    let settings = get_php_settings(db, domain_id, domain_row.account_id).await?;
    regenerate_domain_vhost(db, domain_id, &settings, paths).await
}

/// Regenerate the server block config for a domain with the current PHP settings,
/// reload PHP-FPM, and reload Nginx.
async fn regenerate_domain_vhost(
    db: &PgPool,
    domain_id: Uuid,
    settings: &DomainPhpSettings,
    paths: &PathsConfig,
) -> Result<(), AppError> {
    // A change the web server did not take is an error for the
    // request, never a logged 200.
    let domain_row = crate::services::domains::get_domain(db, domain_id).await?;
    let account = crate::services::accounts::get_account(db, domain_row.account_id).await?;
    let sys_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Internal("account has no system user".to_owned()))?;
    let php_version = domain_row.php_version.as_deref().unwrap_or("8.3");
    let php_value_params = build_php_value_param_for(settings, Some(sys_username));
    // MiraServe variant: the web server passes no PHP values. The same
    // settings go into a per-folder section of PHP-FPM's own configuration
    // (`[PATH=<document root>]`), which PHP applies to every script under
    // that folder and which a site cannot override. The root helper checks
    // it like the PHP_VALUE of a site's server block.
    if crate::services::webserver::is_miraserve() {
        let docroot = domain_row
            .document_root
            .as_deref()
            .ok_or_else(|| AppError::Validation(format!("{} has no document root: PHP settings not applied", domain_row.domain)))?;
        return write_site_ini(&domain_row.domain, docroot, php_version, &php_value_params)
            .await
            .map_err(|e| AppError::SystemCommand(format!("The PHP settings were saved but PHP's configuration could not be updated: {e}")));
    }
    nginx::regenerate_server_block(
        paths,
        &domain_row.domain,
        sys_username,
        php_version,
        None,
        None,
        None,
        Some(&php_value_params),
    )
    .await
    .map_err(|e| AppError::SystemCommand(format!(
        "The PHP settings were saved but the web server configuration could not be updated: {e}"
    )))?;
    let _ = nginx::reload_php_fpm(php_version).await;
    nginx::reload_nginx().await
}

#[cfg(test)]
mod php_setting_tests {
    use super::php_setting_problem as p;

    #[test]
    fn php_settings_are_checked_not_stripped() {
        assert!(p("upload_tmp_dir", "/home/usr_other/tmp", Some("usr_a")).is_some());
        assert!(p("upload_tmp_dir", "/home/usr_a/tmp", Some("usr_a")).is_none());
        assert!(p("upload_tmp_dir", "/tmp/x", Some("usr_a")).is_some(), "/tmp is shared by every account");
        // An allowlist.
        for k in ["imap.enable_insecure_rsh", "ffi.enable", "ffi.preload", "session.upload_progress.enabled",
                  "allow_url_include", "mysqli.allow_local_infile", "mysqli.local_infile_directory",
                  "mail.force_extra_parameters", "opcache.file_cache", "phar.readonly", "sqlite3.defensive",
                  "curl.cainfo", "openssl.cafile", "realpath_cache_size"] {
            assert!(p(k, "1", Some("usr_a")).is_some(), "{k}");
        }
        assert!(p("memory_limit", "512M", None).is_none());
        // A custom row with a structured key never reaches
        // PHP_VALUE (the checked field is the only one).
        let mut s = super::default_settings(uuid::Uuid::nil(), uuid::Uuid::nil());
        s.custom_settings = serde_json::json!({ "memory_limit": "-1", "max_execution_time": "0", "zlib.output_compression": "Off" });
        let v = super::build_php_value_param_for(&s, Some("usr_a"));
        assert_eq!(v.matches("memory_limit=").count(), 1, "{v}");
        assert!(!v.contains("memory_limit=-1") && !v.contains("max_execution_time=0\n") && v.contains("zlib.output_compression=Off"), "{v}");
        assert!(p("session.cookie_secure", "1", None).is_none());
        assert!(p("date.timezone", "UTC\nauto_prepend_file=/x", None).is_some());
        assert!(p("date.timezone", "UTC\"", None).is_some());
        assert!(p("auto_prepend_file", "/x", None).is_some());
        assert!(p("max_input_vars", "3000", None).is_none());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn miraserve_site_ini_is_one_folder_section_with_clean_values() {
        let settings = super::default_settings(uuid::Uuid::nil(), uuid::Uuid::nil());
        let ini = super::site_ini("a.example", "/home/usr_a/public_html/a.example", &super::build_php_value_param(&settings));
        assert!(ini.contains("\n[PATH=/home/usr_a/public_html/a.example]\n"), "{ini}");
        assert!(ini.contains(&format!("upload_max_filesize = \"{}\"\n", settings.upload_max_filesize)));
        assert!(ini.contains(&format!("post_max_size = \"{}\"\n", settings.post_max_size)));
        assert_eq!(ini.matches('[').count(), 1, "one section only");
        // A value cannot open another section or a comment.
        let hostile = "        fastcgi_param PHP_VALUE \"memory_limit=64M\n[PATH=/]\nauto_prepend_file=/tmp/x;evil\nbad key=1\";\n";
        let ini = super::site_ini("a.example", "/home/usr_a/public_html/a.example", hostile);
        assert_eq!(ini.matches("[PATH=").count(), 1, "{ini}");
        assert!(ini.contains("auto_prepend_file = \"/tmp/xevil\"") && !ini.contains("bad key"), "{ini}");
        assert_eq!(super::site_ini_path("8.3", "a.example"), "/etc/php/8.3/fpm/conf.d/90-amira-site-a.example.ini");
        // Removed through the root helper (rootfs rm), by its exact name.
        assert_eq!(super::site_ini_remove_command("8.3", "A.Example").join(" "), "rm -f -- /etc/php/8.3/fpm/conf.d/90-amira-site-a.example.ini");
        crate::sudo::helper_accepts_argv(&crate::sudo::rewrite_strs(&super::site_ini_remove_command("8.3", "a.example")).iter().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>()).unwrap();
        // Merge 1.29: the file is written through the root helper's
        // config-put, which checks it like a site's PHP_VALUE (the test
        // context is account usr_admin).
        let ini = super::site_ini("a.example", "/home/usr_admin/public_html/a.example", &super::build_php_value_param(&settings));
        crate::sudo::helper_accepts("/etc/php/8.3/fpm/conf.d/90-amira-site-a.example.ini", &ini).unwrap();
        // Another account's folder, a second section, a blocked key: refused.
        for bad in [
            ini.replace("[PATH=/home/usr_admin/", "[PATH=/home/usr_other/"),
            format!("{ini}[PATH=/home/usr_admin/x]\n"),
            format!("{ini}auto_prepend_file = \"/tmp/x\"\n"),
            format!("{ini}upload_tmp_dir = \"/home/usr_other/tmp\"\n"),
            format!("{ini}error_log = \"${{HOME}}/x\"\n"),
        ] {
            assert!(crate::sudo::helper_accepts("/etc/php/8.3/fpm/conf.d/90-amira-site-a.example.ini", &bad).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod temp_path_tests {
    use super::*;

    const TEMP_PATH_SETTINGS: &[&str] = &["session.save_path", "upload_tmp_dir", "sys_temp_dir", "soap.wsdl_cache_dir"];

    /// 1.28.5: PHP's temporary folders stay in the account's own home.
    #[test]
    fn temporary_folders_stay_in_the_accounts_home() {
        let ok = |k: &str, v: &str| php_setting_problem(k, v, Some("usr_web")).is_none();
        for key in TEMP_PATH_SETTINGS {
            assert!(ok(key, "/home/usr_web/tmp/sessions"), "{key}");
            assert!(!ok(key, "/tmp"), "{key}");
            assert!(!ok(key, "/tmp/"), "{key}");
            assert!(!ok(key, "/var/tmp"), "{key}");
            assert!(!ok(key, "/home/usr_other/tmp"), "{key}");
            assert!(!ok(key, "/home/usr_web/../usr_other/tmp"), "{key}");
        }
        assert!(!ok("Upload_Tmp_Dir", "/tmp"));
        assert!(ok("zlib.output_compression", "Off"));
    }

    /// A stored row may hold /tmp: never written into PHP_VALUE.
    #[test]
    fn saved_tmp_paths_are_left_out_of_php_value() {
        let mut s = default_settings(Uuid::nil(), Uuid::nil());
        s.custom_settings = serde_json::json!({
            "upload_tmp_dir": "/tmp",
            "sys_temp_dir": "/tmp/",
            "session.save_path": "/home/usr_web/tmp/s",
            "open_basedir": "/",
            "zlib.output_compression": "Off",
        });
        let v = build_php_value_param_for(&s, Some("usr_web"));
        assert!(!v.contains("upload_tmp_dir"));
        assert!(!v.contains("sys_temp_dir"));
        assert!(!v.contains("open_basedir"));
        assert!(v.contains("session.save_path=/home/usr_web/tmp/s"));
        assert!(v.contains("zlib.output_compression=Off"));
        let ini = build_ini_overrides(&s).join("\n");
        assert!(!ini.contains("upload_tmp_dir") && !ini.contains("open_basedir"));
    }
}
