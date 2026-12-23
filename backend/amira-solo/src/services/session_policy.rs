//! Sign-in policy from Settings → Security: enforced two-factor sign-in
//! (`enforce_2fa`) and the idle session timeout (`session_timeout_minutes`).
//! Port of Pro's `services::session_policy` for the single-owner panel.
//!
//! Both apply to browser sessions only — JWTs issued by `/auth/login` and
//! rotated by `/auth/refresh`. API keys and OAuth (MCP connector) tokens are
//! not interactive and are never affected.
//!
//! **Enforced 2FA.** An account without TOTP can still sign in, but every
//! authenticated call except [`two_factor_exempt`] (TOTP setup/verify, the
//! profile read, logout, refresh) answers 403 with
//! `code = "2fa_setup_required"`; the frontend sends it to `/2fa-setup`.
//! Lost the phone? `amira-solo reset-2fa <email>` on the server.
//!
//! **Idle timeout.** A login starts a session id (`refresh_tokens.session_id`,
//! migration 20261031000010) that every rotated refresh token inherits and
//! every access token carries as the `sid` claim. Each authenticated request
//! records `last_active_at` on the session (throttled to
//! [`TOUCH_EVERY_SECS`]); a request or a refresh after more than the timeout
//! of inactivity is refused with 401 `code = "session_idle_timeout"`, and the
//! refresh deletes the session. The timeout is read at request time, so
//! changing it applies to existing sessions. `0` (the default) is off — the
//! refresh-token lifetime alone, as before.

use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::Claims;
use crate::state::AppState;

/// `code` of the 403 an account without TOTP gets while 2FA is enforced.
pub const TWO_FACTOR_REQUIRED_CODE: &str = "2fa_setup_required";
/// `code` of the 401 an idle session gets (request or refresh).
pub const IDLE_TIMEOUT_CODE: &str = "session_idle_timeout";

/// Accepted range of a non-zero `session_timeout_minutes`.
pub const TIMEOUT_MIN: i64 = 5;
pub const TIMEOUT_MAX: i64 = 10_080;

/// `last_active_at` is written at most this often per session.
const TOUCH_EVERY_SECS: i64 = 30;
/// How long a read of the two settings is reused.
const CACHE_SECS: u64 = 10;

/// Whether two-factor sign-in is required (`enforce_2fa`). Solo has one
/// owner, so there is no per-role scope: on means every panel account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwoFactorScope {
    Off,
    Everyone,
}

impl TwoFactorScope {
    /// The stored value. The Settings switch writes `true`/`false`; Pro's
    /// words (`off`, `everyone`, `admins_resellers`) are accepted too so a
    /// value written by an MCP client or an import means the same thing.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "off" | "false" | "" => Some(Self::Off),
            "true" | "everyone" | "admins_resellers" => Some(Self::Everyone),
            _ => None,
        }
    }

    #[must_use]
    pub fn applies_to(self, _role: &str) -> bool {
        matches!(self, Self::Everyone)
    }
}

/// The two settings as currently in force.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub enforce_2fa: TwoFactorScope,
    /// Idle timeout in minutes; `0` = off.
    pub idle_timeout_minutes: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enforce_2fa: TwoFactorScope::Off,
            idle_timeout_minutes: 0,
        }
    }
}

static CACHE: LazyLock<RwLock<Option<(Instant, Policy)>>> = LazyLock::new(|| RwLock::new(None));

/// The policy in force (cached for [`CACHE_SECS`]; [`invalidate`] on save).
pub async fn current(db: &PgPool) -> Policy {
    // The std lock is never held across an await (the future must be Send).
    let cached = CACHE.read().ok().and_then(|guard| *guard);
    if let Some((at, policy)) = cached {
        if at.elapsed() < Duration::from_secs(CACHE_SECS) {
            return policy;
        }
    }
    let policy = load(db).await;
    store(Some((Instant::now(), policy)));
    policy
}

/// Forget the cached policy (Settings saved).
pub fn invalidate() {
    store(None);
}

fn store(value: Option<(Instant, Policy)>) {
    if let Ok(mut guard) = CACHE.write() {
        *guard = value;
    }
}

async fn load(db: &PgPool) -> Policy {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT key, value FROM panel_settings \
         WHERE key IN ('enforce_2fa', 'session_timeout_minutes')",
    )
    .fetch_all(db)
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "could not read the sign-in policy settings");
        Vec::new()
    });
    policy_from_rows(rows.iter().map(|(k, v)| (k.as_str(), v.as_str())))
}

/// The policy the stored `(key, value)` rows describe. Unknown or out-of-range
/// values mean off, so a bad row can never lock the owner out.
#[must_use]
pub fn policy_from_rows<'a>(rows: impl IntoIterator<Item = (&'a str, &'a str)>) -> Policy {
    let mut policy = Policy::default();
    for (key, value) in rows {
        match key {
            "enforce_2fa" => {
                policy.enforce_2fa = TwoFactorScope::parse(value).unwrap_or(TwoFactorScope::Off);
            }
            "session_timeout_minutes" => {
                policy.idle_timeout_minutes = value
                    .trim()
                    .parse::<i64>()
                    .ok()
                    .filter(|m| (TIMEOUT_MIN..=TIMEOUT_MAX).contains(m))
                    .unwrap_or(0);
            }
            _ => {}
        }
    }
    policy
}

/// Validate a value of `enforce_2fa` or `session_timeout_minutes` before it is
/// stored (422 otherwise). Other keys pass.
pub fn validate_setting(key: &str, value: &str) -> Result<(), AppError> {
    match key {
        "enforce_2fa" => match TwoFactorScope::parse(value) {
            Some(_) if !value.trim().is_empty() => Ok(()),
            _ => Err(AppError::Validation(
                "enforce_2fa must be true or false".to_owned(),
            )),
        },
        "session_timeout_minutes" => match value.trim().parse::<i64>() {
            Ok(0) => Ok(()),
            Ok(n) if (TIMEOUT_MIN..=TIMEOUT_MAX).contains(&n) => Ok(()),
            _ => Err(AppError::Validation(format!(
                "session_timeout_minutes must be 0 (off) or a whole number from {TIMEOUT_MIN} to {TIMEOUT_MAX}"
            ))),
        },
        _ => Ok(()),
    }
}

/// Whether `last_active` is more than `timeout_minutes` ago (never when off).
#[must_use]
pub fn is_idle(last_active: DateTime<Utc>, timeout_minutes: i64, now: DateTime<Utc>) -> bool {
    timeout_minutes > 0 && now - last_active > chrono::Duration::minutes(timeout_minutes)
}

/// What the gate decides for one authenticated browser request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwoFactorDecision {
    Allow,
    /// 403 `2fa_setup_required`.
    SetupRequired,
}

/// The enforced-2FA decision: refuse a request from an account without TOTP
/// while enforcement covers it, unless the request is one of the few needed
/// to set TOTP up (or leave).
#[must_use]
pub fn two_factor_decision(
    scope: TwoFactorScope,
    role: &str,
    totp_enabled: bool,
    method: &Method,
    path: &str,
) -> TwoFactorDecision {
    if !scope.applies_to(role) || totp_enabled || two_factor_exempt(method, path) {
        TwoFactorDecision::Allow
    } else {
        TwoFactorDecision::SetupRequired
    }
}

/// Requests an account that still has to set up 2FA may make: the setup
/// itself, the profile and branding reads the app shell needs, and leaving.
#[must_use]
pub fn two_factor_exempt(method: &Method, path: &str) -> bool {
    let rest = path.strip_prefix("/api/v1").unwrap_or(path);
    let rest = rest.trim_end_matches('/');
    match rest {
        "/auth/totp/setup" | "/auth/totp/verify" => *method == Method::POST,
        "/auth/me" => *method == Method::GET,
        "/auth/logout" | "/auth/refresh" => true,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Session id in the access token
// ---------------------------------------------------------------------------

/// A panel access token's claims plus the session id. Kept beside
/// [`Claims`] (flattened) so the shared struct stays as it is; decoding into
/// `Claims` ignores `sid`.
#[derive(Serialize)]
struct WithSession<'a> {
    #[serde(flatten)]
    claims: &'a Claims,
    sid: String,
}

#[derive(Deserialize)]
struct SessionClaim {
    #[serde(default)]
    sid: Option<String>,
}

/// Encode a panel access token that carries `sid`.
pub fn encode_with_session(
    claims: &Claims,
    session_id: Uuid,
    secret: &str,
) -> Result<String, AppError> {
    encode(
        &Header::default(),
        &WithSession {
            claims,
            sid: session_id.to_string(),
        },
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| AppError::Internal(format!("JWT encoding failed: {e}")))
}

/// The `sid` of an (already verified) access token, if it has one. Tokens
/// minted before this release and OAuth tokens have none.
pub(crate) fn session_id_of(token: &str, secret: &str) -> Option<Uuid> {
    decode::<SessionClaim>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )
    .ok()?
    .claims
    .sid?
    .parse()
    .ok()
}

// ---------------------------------------------------------------------------
// Enforcement (auth middleware, JWT path)
// ---------------------------------------------------------------------------

fn internal_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        axum::Json(json!({ "error": "internal server error" })),
    )
        .into_response()
}

/// 401 for a session that sat idle past the timeout.
#[must_use]
pub fn idle_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(json!({
            "error": "You were signed out after a period of inactivity. Please sign in again.",
            "code": IDLE_TIMEOUT_CODE,
        })),
    )
        .into_response()
}

/// The method and client-visible path of a request (`Router::nest` strips
/// the prefix from `uri()`; `OriginalUri` keeps it).
#[must_use]
pub fn method_and_path(req: &Request<Body>) -> (Method, String) {
    let path = req
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| req.uri().path().to_owned(), |uri| uri.path().to_owned());
    (req.method().clone(), path)
}

/// Apply the policy to an authenticated browser-session request. Called by
/// the auth middleware after the account was loaded.
pub async fn enforce(
    state: &AppState,
    token: &str,
    claims: &Claims,
    account_id: Uuid,
    role: &str,
    method: &Method,
    path: &str,
) -> Result<(), Response> {
    // OAuth (MCP connector) tokens are not browser sessions.
    if claims.token_use.is_some() {
        return Ok(());
    }
    let policy = current(&state.db).await;

    // Every browser access token carries its session (`sid`, see
    // issue_access_token); one without it, or whose session is gone (signed
    // out, revoked, password/email changed, account suspended), is refused
    // instead of living on until it expires.
    let Some(session_id) = session_id_of(token, &state.config.jwt.secret) else {
        return Err(session_ended_response());
    };
    touch_session(&state.db, session_id, policy.idle_timeout_minutes).await?;

    if policy.enforce_2fa.applies_to(role) && !two_factor_exempt(method, path) {
        let totp_enabled: bool =
            sqlx::query_scalar("SELECT totp_enabled FROM accounts WHERE id = $1")
                .bind(account_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "database error reading totp_enabled");
                    internal_error()
                })?
                .unwrap_or(false);
        if two_factor_decision(policy.enforce_2fa, role, totp_enabled, method, path)
            == TwoFactorDecision::SetupRequired
        {
            return Err((
                StatusCode::FORBIDDEN,
                axum::Json(json!({
                    "error": "Two-factor authentication is required on this server. Set it up to continue.",
                    "code": TWO_FACTOR_REQUIRED_CODE,
                })),
            )
                .into_response());
        }
    }
    Ok(())
}

/// 401 for an access token whose session no longer exists.
fn session_ended_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(json!({ "error": "This session has ended. Please sign in again." })),
    )
        .into_response()
}

/// Record activity on a session, or refuse it when it has been idle too long
/// or no longer exists (signed out, revoked).
async fn touch_session(db: &PgPool, session_id: Uuid, timeout_minutes: i64) -> Result<(), Response> {
    let last: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
        "SELECT last_active_at FROM refresh_tokens \
         WHERE session_id = $1 AND token_kind = 'session' \
         ORDER BY last_active_at DESC NULLS LAST LIMIT 1",
    )
    .bind(session_id)
    .fetch_optional(db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "database error reading session activity");
        internal_error()
    })?;
    let Some(last) = last else { return Err(session_ended_response()) };

    let now = Utc::now();
    if let Some(last) = last {
        if is_idle(last, timeout_minutes, now) {
            return Err(idle_response());
        }
        if now - last < chrono::Duration::seconds(TOUCH_EVERY_SECS) {
            return Ok(());
        }
    }
    let db = db.clone();
    tokio::spawn(async move {
        let _ = sqlx::query(
            "UPDATE refresh_tokens SET last_active_at = NOW() \
             WHERE session_id = $1 AND token_kind = 'session'",
        )
        .bind(session_id)
        .execute(&db)
        .await;
    });
    Ok(())
}

/// Whether `account_id` (with `role`) may switch `enforce_2fa` to `value`:
/// an account without TOTP of its own may not turn enforcement on — it would
/// be sent to the 2FA setup page the moment it saved.
pub async fn check_enforce_change(
    db: &PgPool,
    account_id: Uuid,
    role: &str,
    value: &str,
) -> Result<(), AppError> {
    let Some(scope) = TwoFactorScope::parse(value) else {
        return Ok(()); // validate_setting reports it
    };
    if !scope.applies_to(role) {
        return Ok(());
    }
    let totp_enabled: bool = sqlx::query_scalar("SELECT totp_enabled FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_optional(db)
        .await?
        .unwrap_or(false);
    if totp_enabled {
        Ok(())
    } else {
        Err(AppError::Validation(
            "Set up two-factor authentication on your own account first (Account → \
             Security), then turn on enforcement."
                .to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_parses_stored_values() {
        assert_eq!(TwoFactorScope::parse("off"), Some(TwoFactorScope::Off));
        assert_eq!(TwoFactorScope::parse("false"), Some(TwoFactorScope::Off));
        assert_eq!(TwoFactorScope::parse(""), Some(TwoFactorScope::Off));
        assert_eq!(TwoFactorScope::parse("true"), Some(TwoFactorScope::Everyone));
        assert_eq!(TwoFactorScope::parse("everyone"), Some(TwoFactorScope::Everyone));
        assert_eq!(
            TwoFactorScope::parse("admins_resellers"),
            Some(TwoFactorScope::Everyone)
        );
        assert_eq!(TwoFactorScope::parse("yes"), None);
    }

    #[test]
    fn scope_covers_every_role_when_on() {
        assert!(!TwoFactorScope::Off.applies_to("admin"));
        assert!(TwoFactorScope::Everyone.applies_to("admin"));
        assert!(TwoFactorScope::Everyone.applies_to("user"));
    }

    #[test]
    fn settings_are_validated() {
        for ok in ["true", "false", "off", "everyone"] {
            assert!(validate_setting("enforce_2fa", ok).is_ok(), "{ok}");
        }
        for bad in ["", "yes", "1", "EVERYONE"] {
            assert!(validate_setting("enforce_2fa", bad).is_err(), "{bad:?}");
        }
        for ok in ["0", "5", "60", "10080"] {
            assert!(validate_setting("session_timeout_minutes", ok).is_ok(), "{ok}");
        }
        for bad in ["", "-1", "1", "4", "10081", "abc", "5.5"] {
            assert!(
                validate_setting("session_timeout_minutes", bad).is_err(),
                "{bad:?}"
            );
        }
        assert!(validate_setting("hostname", "anything").is_ok());
    }

    #[test]
    fn policy_reads_rows_and_ignores_bad_values() {
        let p = policy_from_rows([("enforce_2fa", "true"), ("session_timeout_minutes", "30")]);
        assert_eq!(p.enforce_2fa, TwoFactorScope::Everyone);
        assert_eq!(p.idle_timeout_minutes, 30);
        let p = policy_from_rows([("enforce_2fa", "garbage"), ("session_timeout_minutes", "2")]);
        assert_eq!(p.enforce_2fa, TwoFactorScope::Off);
        assert_eq!(p.idle_timeout_minutes, 0, "below the minimum means off");
        let p = policy_from_rows(std::iter::empty());
        assert_eq!(p.enforce_2fa, TwoFactorScope::Off);
        assert_eq!(p.idle_timeout_minutes, 0);
    }

    #[test]
    fn idle_only_past_the_timeout() {
        let now = Utc::now();
        let ten_ago = now - chrono::Duration::minutes(10);
        assert!(is_idle(ten_ago, 5, now));
        assert!(!is_idle(ten_ago, 15, now));
        assert!(!is_idle(ten_ago, 0, now), "0 is off");
        assert!(!is_idle(now - chrono::Duration::days(6), 0, now));
        assert!(!is_idle(now, 5, now));
    }

    #[test]
    fn two_factor_decision_gates_only_unenrolled_accounts() {
        let on = TwoFactorScope::Everyone;
        let get = Method::GET;
        let post = Method::POST;
        assert_eq!(
            two_factor_decision(on, "admin", false, &get, "/api/v1/domains"),
            TwoFactorDecision::SetupRequired
        );
        assert_eq!(
            two_factor_decision(on, "admin", true, &get, "/api/v1/domains"),
            TwoFactorDecision::Allow
        );
        assert_eq!(
            two_factor_decision(TwoFactorScope::Off, "admin", false, &get, "/api/v1/domains"),
            TwoFactorDecision::Allow
        );
        assert_eq!(
            two_factor_decision(on, "admin", false, &post, "/api/v1/auth/totp/setup"),
            TwoFactorDecision::Allow
        );
        assert_eq!(
            two_factor_decision(on, "admin", false, &get, "/api/v1/auth/me"),
            TwoFactorDecision::Allow
        );
    }

    #[test]
    fn only_setup_profile_and_leaving_are_exempt() {
        assert!(two_factor_exempt(&Method::POST, "/api/v1/auth/totp/setup"));
        assert!(two_factor_exempt(&Method::POST, "/api/v1/auth/totp/verify"));
        assert!(two_factor_exempt(&Method::GET, "/api/v1/auth/me"));
        assert!(two_factor_exempt(&Method::POST, "/api/v1/auth/logout"));
        assert!(two_factor_exempt(&Method::POST, "/api/v1/auth/refresh"));
        assert!(!two_factor_exempt(&Method::PUT, "/api/v1/auth/me"));
        assert!(!two_factor_exempt(&Method::DELETE, "/api/v1/auth/totp"));
        assert!(!two_factor_exempt(&Method::GET, "/api/v1/auth/me/usage"));
        assert!(!two_factor_exempt(&Method::GET, "/api/v1/domains"));
        assert!(!two_factor_exempt(&Method::PUT, "/api/v1/admin/settings"));
    }

    #[test]
    fn sid_round_trips_and_claims_still_decode() {
        let claims: Claims = serde_json::from_value(json!({
            "sub": Uuid::new_v4().to_string(),
            "role": "admin",
            "iat": 1,
            "exp": 4_000_000_000_u64,
        }))
        .unwrap();
        let sid = Uuid::new_v4();
        let token = encode_with_session(&claims, sid, "secret").unwrap();
        assert_eq!(session_id_of(&token, "secret"), Some(sid));
        assert_eq!(session_id_of(&token, "other"), None);
        let back = decode::<Claims>(
            &token,
            &DecodingKey::from_secret(b"secret"),
            &Validation::default(),
        )
        .unwrap();
        assert_eq!(back.claims.sub, claims.sub);
    }
}
