//! Optional bot check (Cloudflare Turnstile) on the panel's password form.
//!
//! The admin enters their own Turnstile keys under Settings → Security. Once
//! set, an address that has failed to sign in [`FAILURES_BEFORE_CHECK`] times
//! in the last [`WINDOW_MINUTES`] minutes must pass the check before its next
//! password is looked at. People who type their password right never see it.
//!
//! * Off by default: panels on a private network cannot reach Cloudflare.
//! * If Cloudflare cannot be reached, the request is let through (logged);
//!   the attempt limit and the account lock still apply.
//! * Passkey sign-in is not affected: a passkey cannot be guessed.
//!
//! The secret key is kept in `panel_settings` under the `secret` category,
//! which the settings API never returns.

use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::state::AppState;

const VERIFY_URL: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const TOKEN_HEADER: &str = "x-turnstile-token";
const SITE_KEY: &str = "turnstile_site_key";
const SECRET_KEY: &str = "turnstile_secret_key";
/// Failed sign-ins from one address before the check is asked for.
const FAILURES_BEFORE_CHECK: i64 = 3;
/// How far back failed sign-ins count.
const WINDOW_MINUTES: i32 = 15;
const RECENT_FAILURES_SQL: &str = "SELECT COUNT(*) FROM audit_log \
     WHERE action IN ('login_failed', 'login_locked') \
       AND created_at > NOW() - make_interval(mins => $2) \
       AND ip_address::inet = $1::inet";

/// Public, nested under `/api/v1/branding`: what the login page needs.
pub fn public_routes() -> Router<Arc<AppState>> {
    Router::new().route("/login-options", get(login_options))
}

/// Admin, nested under `/api/v1/admin/settings`.
pub fn admin_routes() -> Router<Arc<AppState>> {
    Router::new().route("/bot-check", get(get_keys).put(put_keys))
}

struct Keys {
    site: String,
    secret: String,
}

/// The keys, when both are set.
async fn keys(db: &PgPool) -> Option<Keys> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT key, value FROM panel_settings WHERE key IN ($1, $2)",
    )
    .bind(SITE_KEY)
    .bind(SECRET_KEY)
    .fetch_all(db)
    .await
    .ok()?;
    let find = |name: &str| {
        rows.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    Some(Keys { site: find(SITE_KEY)?, secret: find(SECRET_KEY)? })
}

async fn recent_failures(db: &PgPool, client_ip: &str) -> i64 {
    // No known address: the check is asked for (never "no failures").
    if client_ip.trim().parse::<std::net::IpAddr>().is_err() {
        return FAILURES_BEFORE_CHECK;
    }
    sqlx::query_scalar::<_, i64>(RECENT_FAILURES_SQL)
        .bind(client_ip)
        .bind(WINDOW_MINUTES)
        .fetch_one(db)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "could not count recent failed sign-ins");
            0
        })
}

fn must_check(failures: i64) -> bool {
    failures >= FAILURES_BEFORE_CHECK
}

fn failed() -> AppError {
    AppError::BadRequest(
        "Too many failed sign-ins from your address. Complete the security check and try again."
            .to_owned(),
    )
}

fn token_of(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| !t.is_empty() && t.len() <= 2048)
}

#[derive(Deserialize)]
struct VerifyResponse {
    success: bool,
    #[serde(default, rename = "error-codes")]
    error_codes: Vec<String>,
}

/// Called by the password sign-in before the password is looked at.
pub async fn require_if_needed(
    state: &AppState,
    headers: &HeaderMap,
    client_ip: &str,
) -> Result<(), AppError> {
    let Some(keys) = keys(&state.db).await else {
        return Ok(());
    };
    if !must_check(recent_failures(&state.db, client_ip).await) {
        return Ok(());
    }
    let token = token_of(headers).ok_or_else(failed)?;
    let sent = state
        .http_client
        .post(VERIFY_URL)
        .form(&[("secret", keys.secret.as_str()), ("response", token)])
        .timeout(std::time::Duration::from_secs(8))
        .send()
        .await;
    let response = match sent {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            tracing::warn!(status = %r.status(), "bot check unavailable; sign-in let through");
            return Ok(());
        }
        Err(e) => {
            tracing::warn!(error = %e.without_url(), "bot check unreachable; sign-in let through");
            return Ok(());
        }
    };
    match response.json::<VerifyResponse>().await {
        Ok(v) if v.success => Ok(()),
        Ok(v) => {
            tracing::info!(codes = ?v.error_codes, %client_ip, "bot check token refused");
            Err(failed())
        }
        Err(e) => {
            tracing::warn!(error = %e.without_url(), "bot check answer unreadable; sign-in let through");
            Ok(())
        }
    }
}

/// `GET /api/v1/branding/login-options` — public.
///
/// `bot_check_required` is for the caller's address, so the login page shows
/// the widget only to someone who has to pass it.
async fn login_options(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let Some(keys) = keys(&state.db).await else {
        return Json(serde_json::json!({ "turnstile_site_key": null, "bot_check_required": false }));
    };
    let client_ip = super::auth::extract_client_ip(&headers, peer_addr);
    let required = must_check(recent_failures(&state.db, &client_ip).await);
    Json(serde_json::json!({ "turnstile_site_key": keys.site, "bot_check_required": required }))
}

/// `GET /api/v1/admin/settings/bot-check` — the site key and whether a secret
/// key is stored (the secret itself is never returned).
async fn get_keys(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT key, value FROM panel_settings WHERE key IN ($1, $2)",
    )
    .bind(SITE_KEY)
    .bind(SECRET_KEY)
    .fetch_all(&state.db)
    .await?;
    let value = |name: &str| {
        rows.iter().find(|(k, _)| k == name).map(|(_, v)| v.trim().to_owned()).unwrap_or_default()
    };
    let site_key = value(SITE_KEY);
    let secret_set = !value(SECRET_KEY).is_empty();
    Ok(Json(serde_json::json!({
        "site_key": site_key,
        "secret_key_set": secret_set,
        "enabled": !site_key.is_empty() && secret_set,
        "failures_before_check": FAILURES_BEFORE_CHECK,
        "window_minutes": WINDOW_MINUTES,
    })))
}

#[derive(Deserialize)]
struct PutKeys {
    site_key: String,
    /// Omitted or empty = keep the stored secret (unless the site key is
    /// cleared, which turns the check off and forgets both).
    #[serde(default)]
    secret_key: Option<String>,
}

fn valid_key(value: &str) -> bool {
    value.len() <= 200 && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// `PUT /api/v1/admin/settings/bot-check`
async fn put_keys(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(body): Json<PutKeys>,
) -> Result<Json<serde_json::Value>, AppError> {
    let site_key = body.site_key.trim().to_owned();
    let secret_key = body.secret_key.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if !valid_key(&site_key) || secret_key.is_some_and(|s| !valid_key(s)) {
        return Err(AppError::Validation(
            "That does not look like a Turnstile key. Copy both keys from the Cloudflare dashboard."
                .to_owned(),
        ));
    }

    if site_key.is_empty() {
        sqlx::query("DELETE FROM panel_settings WHERE key IN ($1, $2)")
            .bind(SITE_KEY)
            .bind(SECRET_KEY)
            .execute(&state.db)
            .await?;
        tracing::info!(admin = %admin.id, "bot check turned off");
        return Ok(Json(serde_json::json!({ "enabled": false })));
    }

    let stored_secret: Option<String> =
        sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
            .bind(SECRET_KEY)
            .fetch_optional(&state.db)
            .await?;
    if secret_key.is_none() && stored_secret.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err(AppError::Validation(
            "Enter the secret key as well: the check needs both keys.".to_owned(),
        ));
    }
    let upsert = "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, $3, NOW()) \
                  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, category = EXCLUDED.category, updated_at = NOW()";
    sqlx::query(upsert).bind(SITE_KEY).bind(&site_key).bind("security").execute(&state.db).await?;
    if let Some(secret) = secret_key {
        sqlx::query(upsert).bind(SECRET_KEY).bind(secret).bind("secret").execute(&state.db).await?;
    }
    tracing::info!(admin = %admin.id, "bot check keys saved");
    Ok(Json(serde_json::json!({ "enabled": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No known address: the check is asked for, without asking the
    /// database (whose `inet` cast would refuse the text).
    #[tokio::test]
    async fn no_known_address_requires_the_check() {
        let db = PgPool::connect_lazy("postgres://nobody@127.0.0.1:1/none").unwrap();
        for unknown in ["unknown", "", "1.2.3.4, 5.6.7.8"] {
            assert!(must_check(recent_failures(&db, unknown).await), "{unknown:?}");
        }
    }
    use axum::http::HeaderValue;

    #[test]
    fn check_starts_at_the_third_failure() {
        assert!(!must_check(0));
        assert!(!must_check(2));
        assert!(must_check(3));
        assert!(must_check(40));
    }

    #[test]
    fn token_must_be_present_and_sane() {
        let mut headers = HeaderMap::new();
        assert!(token_of(&headers).is_none());
        headers.insert(TOKEN_HEADER, HeaderValue::from_static(" abc.def "));
        assert_eq!(token_of(&headers), Some("abc.def"));
    }

    #[test]
    fn keys_are_plain_tokens() {
        assert!(valid_key("0x4AAAAAAA-abc_DEF.123"));
        assert!(valid_key(""));
        assert!(!valid_key("key with space"));
        assert!(!valid_key("<script>"));
    }
}
