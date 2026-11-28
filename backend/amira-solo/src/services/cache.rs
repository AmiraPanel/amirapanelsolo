//! Nginx FastCGI cache management service.
//!
//! Provides functions for managing the Nginx FastCGI cache at both the
//! server-wide (admin) and per-domain (user) levels. Cache settings are stored
//! in the database and applied to Nginx snippet config files.

use std::sync::LazyLock;

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::cache::{
    AccountCacheUsage, DomainCacheSettings, DomainCacheUsage, ServerCacheStats,
    UpdateCacheSettingsRequest,
};
use crate::services::nginx::{purge_cache, reload_nginx};
use crate::services::nginx_includes;

const CACHE_DATA_DIR: &str = "/var/cache/nginx";

static DOMAIN_RE: LazyLock<regex_lite::Regex> =
    LazyLock::new(|| regex_lite::Regex::new(r"^[a-zA-Z0-9._-]+$").unwrap());

/// Validate a domain name is safe to embed in paths (prevents directory traversal).
fn validate_domain_safe(domain: &str) -> Result<(), AppError> {
    if !DOMAIN_RE.is_match(domain) || domain.contains("..") {
        return Err(AppError::Validation(
            "Domain name contains unsafe characters".to_owned(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Server-wide cache operations (admin)
// ---------------------------------------------------------------------------

/// Get server-wide cache statistics.
pub async fn get_server_cache_stats(_paths: &PathsConfig) -> Result<ServerCacheStats, AppError> {
    // Get total size and file count from the Nginx cache directory
    let size = get_dir_size(CACHE_DATA_DIR).await;
    let files = get_file_count(CACHE_DATA_DIR).await;

    // Nginx FastCGI cache is always enabled when configured — report based on directory existence
    let public_enabled = tokio::fs::metadata(CACHE_DATA_DIR).await.is_ok();

    Ok(ServerCacheStats {
        total_size_bytes: size,
        total_files: files,
        public_cache_enabled: public_enabled,
        private_cache_enabled: false, // Nginx FastCGI cache does not have a separate private cache
    })
}

/// Purge the entire server cache by removing all files from the cache directory.
pub async fn purge_all_cache() -> Result<(), AppError> {
    // No page cache on the MiraServe variant: nothing to purge.
    if crate::services::webserver::is_miraserve() {
        return Ok(());
    }
    let output = crate::sudo::Sudo::new()
        .args([
            "find",
            CACHE_DATA_DIR,
            "-mindepth",
            "2",
            "-type",
            "f",
            "-delete",
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to purge cache: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::warn!(stderr = %stderr, "cache purge had warnings (may be expected)");
    }

    Ok(())
}

/// Toggle global cache enable/disable by updating the Nginx cache snippet.
///
/// On Nginx, cache is controlled per-domain via the fastcgi_cache_bypass directive.
/// This function updates a global flag in the cache settings table and then
/// regenerates the per-domain cache snippets for all domains.
pub async fn toggle_global_cache(
    db: &PgPool,
    paths: &PathsConfig,
    enable_public: Option<bool>,
    _enable_private: Option<bool>,
) -> Result<(), AppError> {
    crate::services::webserver::require_nginx("cache")?;
    if let Some(enabled) = enable_public {
        // Update all active domain cache settings to reflect the global toggle
        let rows = sqlx::query_as::<_, DomainCacheSettings>("UPDATE domain_cache_settings SET cache_enabled = $1, updated_at = NOW() RETURNING *")
            .bind(enabled)
            .fetch_all(db)
            .await?;
        // Every site's cache.conf follows its setting, not only the table.
        for settings in &rows {
            let domain: Option<String> = sqlx::query_scalar("SELECT domain FROM domains WHERE id = $1").bind(settings.domain_id).fetch_optional(db).await?;
            if let Some(domain) = domain {
                if let Err(e) = apply_cache_to_nginx_snippet(settings, &domain, paths).await {
                    tracing::warn!(domain, error = %e, "the cache snippet could not be written after the server-wide switch");
                }
            }
        }

        // Reload Nginx to pick up any snippet changes
        reload_nginx().await?;
    }
    Ok(())
}

/// Get per-account cache usage breakdown.
pub async fn get_cache_usage_by_account(db: &PgPool) -> Result<Vec<AccountCacheUsage>, AppError> {
    // Get all accounts with their domains
    let rows = sqlx::query_as::<_, AccountDomainRow>(
        r#"
        SELECT a.id AS account_id, a.username, d.id AS domain_id, d.domain
        FROM accounts a
        JOIN domains d ON d.account_id = a.id
        ORDER BY a.username, d.domain
        "#,
    )
    .fetch_all(db)
    .await?;

    // Parallelize du calls for all domains using JoinSet
    let mut set = tokio::task::JoinSet::new();
    for (i, row) in rows.iter().enumerate() {
        let path = format!("{}/{}", CACHE_DATA_DIR, row.domain);
        set.spawn(async move {
            let size = get_dir_size_owned(path).await;
            (i, size)
        });
    }
    let mut sizes = vec![0u64; rows.len()];
    while let Some(result) = set.join_next().await {
        if let Ok((i, size)) = result {
            sizes[i] = size;
        }
    }

    let mut accounts: Vec<AccountCacheUsage> = Vec::new();
    let mut current_account_id: Option<Uuid> = None;

    for (row, &size) in rows.iter().zip(sizes.iter()) {
        let domain_usage = DomainCacheUsage {
            domain_id: row.domain_id,
            domain: row.domain.clone(),
            size_bytes: size,
        };

        if current_account_id == Some(row.account_id) {
            if let Some(last) = accounts.last_mut() {
                last.total_size_bytes += size;
                last.domains.push(domain_usage);
            }
        } else {
            current_account_id = Some(row.account_id);
            accounts.push(AccountCacheUsage {
                account_id: row.account_id,
                username: row.username.clone(),
                total_size_bytes: size,
                domains: vec![domain_usage],
            });
        }
    }

    Ok(accounts)
}

// ---------------------------------------------------------------------------
// Per-domain cache operations (user)
// ---------------------------------------------------------------------------

/// Get cache settings for a domain, returning defaults if none stored.
pub async fn get_cache_settings(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<DomainCacheSettings, AppError> {
    let settings = sqlx::query_as::<_, DomainCacheSettings>(
        "SELECT * FROM domain_cache_settings WHERE domain_id = $1 AND account_id = $2",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?;

    match settings {
        Some(s) => Ok(s),
        None => Ok(default_cache_settings(domain_id, account_id)),
    }
}

/// Update (upsert) cache settings for a domain and apply to Nginx snippet config.
pub async fn update_cache_settings(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    domain_name: &str,
    req: UpdateCacheSettingsRequest,
    paths: &PathsConfig,
) -> Result<DomainCacheSettings, AppError> {
    crate::services::webserver::require_nginx("cache")?;
    // Get existing or defaults
    let existing = get_cache_settings(db, domain_id, account_id).await?;

    let cache_enabled = req.cache_enabled.unwrap_or(existing.cache_enabled);
    let private_cache_enabled = req
        .private_cache_enabled
        .unwrap_or(existing.private_cache_enabled);
    let expire_in_seconds = req.expire_in_seconds.unwrap_or(existing.expire_in_seconds);
    let private_expire_seconds = req
        .private_expire_seconds
        .unwrap_or(existing.private_expire_seconds);
    let max_cache_obj_size = req
        .max_cache_obj_size
        .unwrap_or(existing.max_cache_obj_size);
    let no_cache_urls = req.no_cache_urls.unwrap_or(existing.no_cache_urls);

    // Validate
    if expire_in_seconds < 0 || expire_in_seconds > 2_592_000 {
        return Err(AppError::Validation(
            "expire_in_seconds must be between 0 and 2592000 (30 days)".to_owned(),
        ));
    }
    if private_expire_seconds < 0 || private_expire_seconds > 2_592_000 {
        return Err(AppError::Validation(
            "private_expire_seconds must be between 0 and 2592000 (30 days)".to_owned(),
        ));
    }
    if max_cache_obj_size < 0 || max_cache_obj_size > 100_000_000 {
        return Err(AppError::Validation(
            "max_cache_obj_size must be between 0 and 100000000 (100 MB)".to_owned(),
        ));
    }
    if no_cache_urls.len() > 100 {
        return Err(AppError::Validation(
            "no_cache_urls cannot contain more than 100 entries".to_owned(),
        ));
    }
    for url in &no_cache_urls {
        // These are interpolated into `if ($request_uri ~* "<url>")`; any of
        // `" ; $ )` breaks out of the quoted regex and fails the GLOBAL
        // `nginx -t`, blocking every later reload for every tenant.
        if url.contains('{')
            || url.contains('}')
            || url.contains('"')
            || url.contains(';')
            || url.contains('$')
            || url.contains(')')
            || url.contains('\\')
            || url.contains('\n')
            || url.contains('\r')
            || url.contains('\0')
            || url.len() > 512
        {
            return Err(AppError::Validation(
                "no_cache_urls entries must not contain braces, quotes, ; $ ) \\ or newlines, or exceed 512 characters"
                    .to_owned(),
            ));
        }
        // A pattern Nginx cannot compile ("[") fails the GLOBAL nginx -t.
        if regex_lite::Regex::new(url).is_err() {
            return Err(AppError::Validation(format!(
                "no_cache_urls entry '{url}' is not a valid pattern"
            )));
        }
    }

    // Upsert into database
    let settings = sqlx::query_as::<_, DomainCacheSettings>(
        r#"
        INSERT INTO domain_cache_settings
            (domain_id, account_id, cache_enabled, private_cache_enabled,
             expire_in_seconds, private_expire_seconds, max_cache_obj_size, no_cache_urls)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (domain_id) DO UPDATE SET
            cache_enabled = EXCLUDED.cache_enabled,
            private_cache_enabled = EXCLUDED.private_cache_enabled,
            expire_in_seconds = EXCLUDED.expire_in_seconds,
            private_expire_seconds = EXCLUDED.private_expire_seconds,
            max_cache_obj_size = EXCLUDED.max_cache_obj_size,
            no_cache_urls = EXCLUDED.no_cache_urls,
            updated_at = NOW()
        RETURNING *
        "#,
    )
    .bind(domain_id)
    .bind(account_id)
    .bind(cache_enabled)
    .bind(private_cache_enabled)
    .bind(expire_in_seconds)
    .bind(private_expire_seconds)
    .bind(max_cache_obj_size)
    .bind(&no_cache_urls)
    .fetch_one(db)
    .await?;

    // Apply to Nginx snippet config
    apply_cache_to_nginx_snippet(&settings, domain_name, paths).await?;
    reload_nginx().await?;

    Ok(settings)
}

/// Purge cache for a specific domain.
pub async fn purge_domain_cache(domain: &str) -> Result<(), AppError> {
    // No page cache on the MiraServe variant: nothing to purge.
    if crate::services::webserver::is_miraserve() {
        return Ok(());
    }
    validate_domain_safe(domain)?;
    purge_cache(domain).await
}

/// Get the cache directory size for a specific domain.
pub async fn get_domain_cache_size(domain: &str) -> u64 {
    if validate_domain_safe(domain).is_err() {
        return 0;
    }
    let path = format!("{}/{}", CACHE_DATA_DIR, domain);
    get_dir_size(&path).await
}

// ---------------------------------------------------------------------------
// Nginx snippet management
// ---------------------------------------------------------------------------

/// Apply cache settings to a domain's Nginx cache snippet.
///
/// Writes a fastcgi_cache_bypass map snippet to the domain's nginx snippets
/// directory. When cache is enabled, this configures bypass rules; when
/// disabled, it sets fastcgi_cache off for the domain.
async fn apply_cache_to_nginx_snippet(
    settings: &DomainCacheSettings,
    domain: &str,
    paths: &PathsConfig,
) -> Result<(), AppError> {
    validate_domain_safe(domain)?;

    let zone_conf = cache_zone_conf_path(domain);
    if settings.cache_enabled || settings.private_cache_enabled {
        // The zone the snippet names must exist in the http context:
        // written first, then the snippet, which runs nginx -t and rolls
        // back.
        crate::services::nginx::sudo_write_config(&zone_conf, &cache_zone_conf(domain)).await?;
        nginx_includes::write_include(paths, domain, "cache", &nginx_cache_text(settings, domain)).await
    } else {
        nginx_includes::write_include(paths, domain, "cache", &nginx_cache_text(settings, domain))
            .await?;
        // The zone goes once no snippet names it.
        crate::services::nginx::sudo_rm(&zone_conf).await
    }
}

/// The nginx cache zone of a domain. Injective (`a.b_c` and `a_b.c` must not
/// share a zone): `_` is escaped first, then `.` and `-`.
pub(crate) fn cache_zone_name(domain: &str) -> String {
    format!("amira_{}", domain.replace('_', "_u").replace('.', "_d").replace('-', "_h"))
}

/// Where the domain's zone is declared (http context, conf.d).
pub(crate) fn cache_zone_conf_path(domain: &str) -> String {
    format!("/etc/nginx/conf.d/amira-cache-{}.conf", cache_zone_name(domain))
}

/// The zone declaration: the cache files live in the domain's own
/// /var/cache/nginx/<domain> (what purge and the usage figures read).
pub(crate) fn cache_zone_conf(domain: &str) -> String {
    format!(
        "# Managed by Amira Solo — page cache zone of {domain}\n\
         fastcgi_cache_path {} levels=1:2 keys_zone={}:10m max_size=1g inactive=60m use_temp_path=off;\n",
        crate::services::nginx::cache_zone_path(domain),
        cache_zone_name(domain)
    )
}

/// The body of `cache.conf` for these settings (on or off; also the
/// switch's check: webserver::foreign).
pub fn nginx_cache_text(settings: &DomainCacheSettings, domain: &str) -> String {
    if settings.cache_enabled || settings.private_cache_enabled {
        build_nginx_cache_snippet(settings, domain)
    } else {
        CACHE_OFF.to_owned()
    }
}

const CACHE_OFF: &str = "# Cache disabled by Amira Panel\nfastcgi_cache off;\n";

/// Build the Nginx FastCGI cache snippet for a domain.
fn build_nginx_cache_snippet(settings: &DomainCacheSettings, domain: &str) -> String {
    let cache_zone = cache_zone_name(domain);
    let expire = settings.expire_in_seconds;

    let mut content = format!(
        "# Nginx FastCGI cache configuration — auto-generated by Amira Panel.\n\
         # Cache zone: {cache_zone}\n\
         fastcgi_cache {cache_zone};\n\
         fastcgi_cache_key \"$scheme$request_method$host$request_uri\";\n\
         fastcgi_cache_valid 200 301 302 {expire}s;\n\
         fastcgi_cache_use_stale error timeout updating http_500 http_503;\n\
         fastcgi_cache_lock on;\n\
         add_header X-Fastcgi-Cache $upstream_cache_status;\n"
    );

    // Never serve or store a personal page. Logged-in and
    // session visitors (WordPress, WooCommerce, PHP and Laravel sessions),
    // any Authorization header, anything but GET/HEAD and the usual admin,
    // login and checkout paths go straight to PHP. Responses that set a
    // cookie are not stored (nginx's default: Set-Cookie is not ignored).
    content.push_str(
        "\n# Personal pages are never cached\n\
         set $skip_cache 0;\n\
         if ($request_method !~ ^(GET|HEAD)$) { set $skip_cache 1; }\n\
         if ($http_cookie ~* \"wordpress_logged_in_|wordpress_sec_|wp-postpass_|comment_author_|woocommerce_|wp_woocommerce_session_|PHPSESSID|laravel_session|XSRF-TOKEN|sessionid\") { set $skip_cache 1; }\n\
         if ($http_authorization != \"\") { set $skip_cache 1; }\n\
         if ($request_uri ~* \"^/(wp-admin|wp-login\\.php|xmlrpc\\.php|admin|login|cart|checkout|my-account|account)\") { set $skip_cache 1; }\n",
    );
    for url in &settings.no_cache_urls {
        let safe_url = url.replace('\n', "").replace('\r', "");
        content.push_str(&format!(
            "if ($request_uri ~* \"{safe_url}\") {{ set $skip_cache 1; }}\n"
        ));
    }
    content.push_str("fastcgi_cache_bypass $skip_cache;\nfastcgi_no_cache $skip_cache;\n");

    content
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Helper struct for account-domain join query.
#[derive(Debug, sqlx::FromRow)]
struct AccountDomainRow {
    account_id: Uuid,
    username: String,
    domain_id: Uuid,
    domain: String,
}

/// Return a default DomainCacheSettings for domains without stored settings.
fn default_cache_settings(domain_id: Uuid, account_id: Uuid) -> DomainCacheSettings {
    DomainCacheSettings {
        id: Uuid::nil(),
        domain_id,
        account_id,
        cache_enabled: false,
        private_cache_enabled: false,
        expire_in_seconds: 3600,
        private_expire_seconds: 3600,
        max_cache_obj_size: 10_000_000,
        no_cache_urls: Vec::new(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    }
}

/// Get the total size of a directory (owned path, for use in spawned tasks).
async fn get_dir_size_owned(path: String) -> u64 {
    get_dir_size(&path).await
}

/// Get the total size of a directory in bytes via sudo du.
async fn get_dir_size(path: &str) -> u64 {
    let output = crate::sudo::Sudo::new()
        .args(["du", "-sb", "--", path])
        .output()
        .await;

    match output {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            stdout
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
        }
        _ => 0,
    }
}

/// Get the file count in a directory.
async fn get_file_count(path: &str) -> u64 {
    let output = crate::sudo::Sudo::new()
        .args(["find", path, "-type", "f"])
        .output()
        .await;

    match output {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            stdout.lines().count() as u64
        }
        _ => 0,
    }
}

#[cfg(test)]
mod page_cache_tests {
    use super::*;

    /// The zone file and the snippet both pass the root helper, and the
    /// snippet names the zone the zone file declares.
    #[test]
    fn page_cache_zone_and_snippet_pass_the_root_helper() {
        let settings = DomainCacheSettings {
            cache_enabled: true,
            no_cache_urls: vec!["^/wp-admin".to_owned()],
            ..default_cache_settings(Uuid::nil(), Uuid::nil())
        };
        let snippet = build_nginx_cache_snippet(&settings, "shop.example-a.la");
        let zone = cache_zone_conf("shop.example-a.la");
        let name = cache_zone_name("shop.example-a.la");
        assert!(zone.contains(&format!("keys_zone={name}:10m")) && snippet.contains(&format!("fastcgi_cache {name};")));
        assert!(snippet.contains("fastcgi_cache_key"));
        // Logged-in / session visitors and non-GET requests bypass and
        // are not stored.
        for needle in ["wordpress_logged_in_", "PHPSESSID", "laravel_session", "$http_authorization",
                       "$request_method !~ ^(GET|HEAD)$", "fastcgi_no_cache $skip_cache"] {
            assert!(snippet.contains(needle), "missing {needle}");
        }
        crate::sudo::helper_accepts(&cache_zone_conf_path("shop.example-a.la"), &zone).unwrap();
        crate::sudo::helper_accepts("/etc/nginx/amira.d/shop.example-a.la/cache.conf", &snippet).unwrap();
    }
}
