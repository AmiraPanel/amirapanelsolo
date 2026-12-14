//! Panel settings CRUD operations.

use std::collections::HashMap;

use axum::http::HeaderMap;
use sqlx::PgPool;
use tokio::sync::RwLock;

use crate::error::AppError;
use crate::middleware::admin_ip_allowlist::ADMIN_ALLOWED_IPS_KEY;

/// Cached panel hostname, refreshed from DB periodically.
pub struct CachedHostname {
    pub hostname: String,
    pub last_refresh: std::time::Instant,
}

impl CachedHostname {
    pub fn new() -> Self {
        Self {
            hostname: "localhost".to_owned(),
            // Set last_refresh to the past so the first call triggers a refresh.
            last_refresh: std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(3600))
                .unwrap_or_else(std::time::Instant::now),
        }
    }
}

/// Row returned from the `panel_settings` table.
#[derive(sqlx::FromRow)]
struct SettingRow {
    key: String,
    value: String,
    category: String,
}

/// Fetch all panel settings, grouped by category.
///
/// Returns a JSON object like:
/// ```json
/// {
///   "general": { "hostname": "...", "panel_port": "..." },
///   "email": { ... },
///   ...
/// }
/// ```
pub async fn get_all_settings(
    db: &PgPool,
) -> Result<HashMap<String, HashMap<String, String>>, AppError> {
    let rows = sqlx::query_as::<_, SettingRow>(
        // Category `secret` (the Wordfence API key) is never listed.
        "SELECT key, value, category FROM panel_settings WHERE category <> 'secret' ORDER BY category, key",
    )
    .fetch_all(db)
    .await?;

    let mut grouped: HashMap<String, HashMap<String, String>> = HashMap::new();
    for row in rows {
        grouped
            .entry(row.category)
            .or_default()
            .insert(row.key, row.value);
    }

    Ok(grouped)
}

/// Fetch settings for a specific category.
pub async fn get_settings_by_category(
    db: &PgPool,
    category: &str,
) -> Result<HashMap<String, String>, AppError> {
    let rows = sqlx::query_as::<_, SettingRow>(
        "SELECT key, value, category FROM panel_settings WHERE category = $1 ORDER BY key",
    )
    .bind(category)
    .fetch_all(db)
    .await?;

    let mut settings = HashMap::with_capacity(rows.len());
    for row in rows {
        settings.insert(row.key, row.value);
    }

    Ok(settings)
}

/// Get the panel hostname from DB settings, falling back to `"localhost"`.
///
/// Used by OAuth metadata endpoints and auth middleware when the `Host` header
/// is missing.
pub async fn get_panel_hostname(db: &PgPool) -> String {
    sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = 'hostname'")
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "localhost".into())
}

/// How many seconds between hostname cache refreshes.
const HOSTNAME_REFRESH_SECS: u64 = 60;

/// Ensure the cached hostname is fresh, refreshing from DB if stale.
async fn ensure_hostname_fresh(cache: &RwLock<CachedHostname>, db: &PgPool) {
    {
        let guard = cache.read().await;
        if guard.last_refresh.elapsed().as_secs() < HOSTNAME_REFRESH_SECS {
            return;
        }
    }

    let hostname = get_panel_hostname(db).await;
    let mut guard = cache.write().await;
    // Double-check after acquiring write lock.
    if guard.last_refresh.elapsed().as_secs() >= HOSTNAME_REFRESH_SECS {
        guard.hostname = hostname;
        guard.last_refresh = std::time::Instant::now();
    }
}

/// Validate the `Host` header against the DB-stored panel hostname.
///
/// Returns the validated host (including port if present) when it matches the
/// configured hostname, or falls back to the DB hostname if the header is
/// missing, malformed, or doesn't match. This prevents Host header injection
/// in OAuth metadata and `WWW-Authenticate` redirect URLs.
pub async fn get_validated_host(
    headers: &HeaderMap,
    cache: &RwLock<CachedHostname>,
    db: &PgPool,
) -> String {
    ensure_hostname_fresh(cache, db).await;
    let db_hostname = cache.read().await.hostname.clone();

    match headers.get("host").and_then(|v| v.to_str().ok()) {
        Some(h) => {
            // Accept the Host header only if the hostname part matches the
            // configured panel hostname (with or without a port suffix).
            let host_part = h.split(':').next().unwrap_or(h);
            if host_part.eq_ignore_ascii_case(&db_hostname) {
                h.to_owned()
            } else {
                db_hostname
            }
        }
        None => db_hostname,
    }
}

/// Upsert one or more settings.
///
/// Each entry in the map is a `key -> value` pair. The key must already exist
/// in the database (we update existing rows). If a key does not exist, it is
/// inserted with category `'general'` as a safe default; in practice the
/// migration seeds all known keys so this is a fallback only.
///
/// `caller_ip` is the address of the admin making the change, used to refuse an
/// `admin_allowed_ips` list that would immediately lock that admin out. Pass
/// `None` only for callers with no HTTP context (e.g. the setup wizard).
pub async fn update_settings(
    db: &PgPool,
    settings: HashMap<String, String>,
    caller_ip: Option<&str>,
) -> Result<(), AppError> {
    if settings.is_empty() {
        return Err(AppError::Validation("no settings provided".to_owned()));
    }

    // Keys that must not be modified through the generic settings endpoint.
    const PROTECTED_KEYS: &[&str] = &["smtp_pass", "setup_completed", "setup_step"];

    for (key, value) in &settings {
        if key.is_empty() || key.len() > 100 {
            return Err(AppError::Validation(format!(
                "setting key must be 1-100 characters, got '{key}'"
            )));
        }
        if PROTECTED_KEYS.contains(&key.as_str()) {
            return Err(AppError::Validation(format!(
                "setting '{key}' cannot be modified through this endpoint"
            )));
        }
        if value.len() > 10_000 {
            return Err(AppError::Validation(format!(
                "setting value for '{key}' exceeds maximum length (10000)"
            )));
        }
    }

    // The admin IP allowlist is enforced by
    // `middleware::admin_ip_allowlist`, so a bad list is a lockout: validate it
    // here and refuse any non-empty list that does not contain the caller.
    let allowlist_changed = settings.contains_key(ADMIN_ALLOWED_IPS_KEY);
    if let Some(raw) = settings.get(ADMIN_ALLOWED_IPS_KEY) {
        validate_admin_allowed_ips(raw, caller_ip)?;
        // MiraServe's exempt list holds it too: saved only when it can.
        let entries = crate::services::ip_filters::admin_allowlist(Some(raw)).map_err(AppError::Validation)?;
        if let Some(why) = crate::services::ip_filters::exempt_refusal("admin_allowed_ips", &entries) {
            return Err(AppError::Validation(why));
        }
        if let Some(why) = crate::services::ip_filters::exempt_total_refusal(db, Some(&entries), None).await? {
            return Err(AppError::Validation(why));
        }
    }

    // Use a transaction so either all updates succeed or none.
    let mut tx = db.begin().await?;

    for (key, value) in settings {
        sqlx::query(
            r#"
            INSERT INTO panel_settings (key, value, updated_at)
            VALUES ($1, $2, NOW())
            ON CONFLICT (key) DO UPDATE
                SET value = EXCLUDED.value,
                    updated_at = NOW()
            "#,
        )
        .bind(&key)
        .bind(&value)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    // Make a new allowlist effective immediately rather than after the cache TTL.
    if allowlist_changed {
        crate::middleware::admin_ip_allowlist::invalidate().await;
        // MiraServe's exempt list holds it too.
        crate::services::web_guard::exempt_inputs_changed().await;
    }

    Ok(())
}

/// Validate an `admin_allowed_ips` value before it is stored.
///
/// Every entry must be a parseable IP address or CIDR range, and a non-empty
/// list must include the caller: saving a list you are not on takes the admin
/// API away from you on the very next request, and (short of editing the
/// database by hand on the box) there is no way back. Loopback callers are
/// exempt because the middleware always lets loopback through.
fn validate_admin_allowed_ips(raw: &str, caller_ip: Option<&str>) -> Result<(), AppError> {
    use crate::middleware::admin_ip_allowlist::{ip_is_allowed, parse_allowlist};

    let networks = parse_allowlist(raw)
        .map_err(|e| AppError::Validation(format!("admin_allowed_ips: {e}")))?;

    // Empty list = feature disabled; always safe to save.
    if networks.is_empty() {
        return Ok(());
    }

    let Some(ip) = caller_ip else {
        return Err(AppError::Validation(
            "admin_allowed_ips: cannot determine your current IP address, so this list \
             cannot be verified as safe to apply"
                .to_owned(),
        ));
    };

    if !ip_is_allowed(ip, &networks) {
        return Err(AppError::Validation(format!(
            "admin_allowed_ips does not include your current IP address ({ip}); saving it \
             would lock you out of the admin API. Add {ip} (or a range containing it) to \
             the list, or save an empty list to disable the allowlist."
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_allowlist_is_always_saveable() {
        for raw in ["[]", "", "  "] {
            assert!(validate_admin_allowed_ips(raw, Some("203.0.113.9")).is_ok());
            // No caller IP needed either: an empty list locks nobody out.
            assert!(validate_admin_allowed_ips(raw, None).is_ok());
        }
    }

    #[test]
    fn a_list_containing_the_caller_is_saveable() {
        assert!(validate_admin_allowed_ips(r#"["203.0.113.9"]"#, Some("203.0.113.9")).is_ok());
        assert!(validate_admin_allowed_ips(r#"["203.0.113.0/24"]"#, Some("203.0.113.9")).is_ok());
    }

    #[test]
    fn a_list_excluding_the_caller_is_refused_and_names_the_ip() {
        let err = validate_admin_allowed_ips(r#"["198.51.100.4"]"#, Some("203.0.113.9"))
            .expect_err("must refuse a self-lockout");
        let AppError::Validation(msg) = err else {
            panic!("expected a Validation error");
        };
        assert!(
            msg.contains("203.0.113.9"),
            "message must name the caller IP"
        );
        assert!(msg.contains("lock you out"));
    }

    #[test]
    fn loopback_callers_are_never_locked_out() {
        // The middleware always admits loopback, so the guard must not block a
        // local operator from configuring the list.
        assert!(validate_admin_allowed_ips(r#"["198.51.100.4"]"#, Some("127.0.0.1")).is_ok());
        assert!(validate_admin_allowed_ips(r#"["198.51.100.4"]"#, Some("::1")).is_ok());
    }

    #[test]
    fn malformed_entries_are_refused() {
        assert!(validate_admin_allowed_ips(r#"["not-an-ip"]"#, Some("203.0.113.9")).is_err());
        assert!(validate_admin_allowed_ips("garbage", Some("203.0.113.9")).is_err());
    }

    #[test]
    fn an_unknown_caller_ip_cannot_enable_the_allowlist() {
        assert!(validate_admin_allowed_ips(r#"["203.0.113.9"]"#, None).is_err());
        assert!(validate_admin_allowed_ips(r#"["203.0.113.9"]"#, Some("unknown")).is_err());
    }
}
