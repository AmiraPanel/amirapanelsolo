use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use uuid::Uuid;

use serde::Deserialize;

use crate::error::AppError;
use crate::models::{
    AuthUser, Claims, LoginRequest, LoginResponse, TotpSetupRequest, TotpSetupResponse,
    TotpVerifyRequest,
};
use crate::services::audit;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Password hashing parameters
// ---------------------------------------------------------------------------

/// bcrypt work factor used for every panel account password.
///
/// `update_me` below hashes at 12 and `services::accounts` hashes at
/// [`bcrypt::DEFAULT_COST`] — which is also 12. The dummy hash used to
/// equalise login timing MUST be generated at the same cost, otherwise the
/// "unknown account" branch is measurably cheaper than the real one.
const PASSWORD_BCRYPT_COST: u32 = 12;

/// A fixed bcrypt hash, generated once at [`PASSWORD_BCRYPT_COST`], that the
/// login handler verifies against when no account matches the submitted login.
///
/// Without it, an unknown email would return before the (deliberately
/// expensive) bcrypt verification runs, and the response time would tell
/// whether an account exists. The value it encodes is irrelevant — only the
/// cost is.
static DUMMY_PASSWORD_HASH: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    bcrypt::hash("amira-solo::no-such-account", PASSWORD_BCRYPT_COST)
        .expect("bcrypt hashing of a constant string cannot fail")
});

/// Burn one bcrypt verification against [`DUMMY_PASSWORD_HASH`].
///
/// Called on the paths where there is no real hash to check, so that
/// "unknown account" costs the same wall-clock time as "wrong password".
async fn burn_password_verification(password: &str) {
    let candidate = password.to_owned();
    let _ = tokio::task::spawn_blocking(move || {
        bcrypt::verify(&candidate, DUMMY_PASSWORD_HASH.as_str())
    })
    .await;
}

// ---------------------------------------------------------------------------
// Route builders
// ---------------------------------------------------------------------------

/// Credential-bearing public route. Wrapped in the strict login rate limiter.
pub fn login_routes() -> Router<Arc<AppState>> {
    Router::new().route("/login", post(login))
}

/// Session-maintenance public routes (no credentials involved). These must
/// NOT share the 5/min login limiter: a cold browser tab issues several
/// `/refresh` + `/logout` calls while it discovers it has no session, and
/// counting those used to exhaust the limiter before the user could submit
/// the login form ("too many requests" on the first sign-in attempt).
pub fn session_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/logout", post(logout))
        .route("/refresh", post(refresh))
}

/// Routes that require authentication (profile).
pub fn protected_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/me", get(me).put(update_me))
        .route("/me/usage", get(me_usage))
}

/// TOTP management: authenticated AND behind the strict code-guessing
/// limiter (`rate_limit::totp_rate_limit`, wired in `routes::build_router`).
pub fn totp_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/totp/setup", post(totp_setup))
        .route("/totp/verify", post(totp_verify))
        .route("/totp", delete(disable_totp))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /api/v1/auth/me`
///
/// Returns the authenticated user's profile. Sensitive fields such as
/// `password_hash` and `totp_secret` are never included.
async fn me(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<serde_json::Value>, AppError> {
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            String,
            bool,
            DateTime<Utc>,
            Option<String>,
        ),
    >(
        "SELECT id, email, role, username, totp_enabled, created_at, system_username \
         FROM accounts WHERE id = $1",
    )
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)?;

    let (id, email, role, username, totp_enabled, created_at, system_username) = row;

    // Fetch plan permission flags (terminal, code-server, docker, email marketing).
    let plan_perms = sqlx::query_as::<_, (bool, bool, bool, bool)>(
        "SELECT p.allow_terminal, p.allow_codeserver, p.allow_docker, p.allow_email_marketing \
         FROM plans p JOIN accounts a ON a.plan_id = p.id \
         WHERE a.id = $1",
    )
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?;

    let (allow_terminal, allow_codeserver, allow_docker, allow_email_marketing) =
        plan_perms.unwrap_or((false, false, false, false));

    Ok(Json(serde_json::json!({
        "id": id,
        "email": email,
        "role": role,
        "username": username,
        "totp_enabled": totp_enabled,
        "created_at": created_at,
        "allow_terminal": allow_terminal,
        "allow_codeserver": allow_codeserver,
        "allow_docker": allow_docker,
        "allow_email_marketing": allow_email_marketing,
        "system_username": system_username,
        // Settings → Security enforces 2FA and this account has none: the
        // app keeps the user on /2fa-setup until it is done.
        "two_factor_setup_required": !totp_enabled
            && !user.is_api_key
            && crate::services::session_policy::current(&state.db)
                .await
                .enforce_2fa
                .applies_to(&role),
    })))
}

// ---------------------------------------------------------------------------
// Self-service request types
// ---------------------------------------------------------------------------

/// Body of `PUT /api/v1/auth/me`.
#[derive(Debug, Deserialize)]
struct UpdateMeRequest {
    email: Option<String>,
    password: Option<String>,
    /// Required whenever `password` **or** `email` is provided. Must match the
    /// user's current password to prevent account takeover (password reset or
    /// address hijack) via a stolen access token.
    current_password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DisableTotpRequest {
    current_password: String,
    code: String,
}

// ---------------------------------------------------------------------------
// Self-service handlers
// ---------------------------------------------------------------------------

/// `PUT /api/v1/auth/me`
///
/// Allows the authenticated user to update their own email and/or password.
/// At least one field must be provided.
async fn update_me(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Json(body): Json<UpdateMeRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_interactive(&user)?;
    if body.email.is_none() && body.password.is_none() {
        return Err(AppError::BadRequest(
            "at least one of 'email' or 'password' must be provided".into(),
        ));
    }

    // Both an email change and a password change are credential changes, so
    // both re-authenticate the caller: a stolen access token alone must not be
    // enough to move the account to an attacker-controlled address.
    let current_password = body.current_password.as_deref().ok_or_else(|| {
        AppError::BadRequest(
            "'current_password' is required when changing email or password".into(),
        )
    })?;
    if current_password.is_empty() || current_password.len() > 128 {
        return Err(AppError::BadRequest("current password is incorrect".into()));
    }
    let (stored_hash,): (String,) =
        sqlx::query_as("SELECT password_hash FROM accounts WHERE id = $1")
            .bind(user.id)
            .fetch_one(&state.db)
            .await?;
    let candidate = current_password.to_owned();
    let current_ok = tokio::task::spawn_blocking(move || {
        bcrypt::verify(&candidate, &stored_hash).unwrap_or(false)
    })
    .await
    .unwrap_or(false);
    if !current_ok {
        return Err(AppError::BadRequest("current password is incorrect".into()));
    }

    // Validate email if provided.
    if let Some(ref email) = body.email {
        let email = email.trim();
        if email.is_empty() || email.len() > 255 || !email.contains('@') {
            return Err(AppError::BadRequest("invalid email format".into()));
        }

        // Check for uniqueness (exclude current user).
        let existing: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM accounts WHERE email = $1 AND id != $2")
                .bind(email)
                .bind(user.id)
                .fetch_optional(&state.db)
                .await?;
        if existing.is_some() {
            return Err(AppError::Conflict("email already in use".into()));
        }
    }

    // Validate and hash password if provided.
    let password_hash = if let Some(ref password) = body.password {
        if password.len() < 8 {
            return Err(AppError::BadRequest(
                "password must be at least 8 characters".into(),
            ));
        }
        if password.len() > 72 {
            return Err(AppError::BadRequest(
                "password must be at most 72 bytes (bcrypt limit)".into(),
            ));
        }
        let pw = password.clone();
        let hash = tokio::task::spawn_blocking(move || bcrypt::hash(&pw, 12))
            .await
            .map_err(|e| AppError::Internal(format!("password hashing task failed: {e}")))?
            .map_err(|e| AppError::Internal(format!("bcrypt hash failed: {e}")))?;
        Some(hash)
    } else {
        None
    };

    // Build the UPDATE dynamically based on which fields were provided.
    match (&body.email, &password_hash) {
        (Some(email), Some(hash)) => {
            sqlx::query(
                "UPDATE accounts SET email = $1, password_hash = $2, password_changed_at = NOW(), updated_at = NOW() \
                 WHERE id = $3",
            )
            .bind(email.trim())
            .bind(hash)
            .bind(user.id)
            .execute(&state.db)
            .await?;
        }
        (Some(email), None) => {
            sqlx::query("UPDATE accounts SET email = $1, password_changed_at = NOW(), updated_at = NOW() WHERE id = $2")
                .bind(email.trim())
                .bind(user.id)
                .execute(&state.db)
                .await?;
        }
        (None, Some(hash)) => {
            sqlx::query("UPDATE accounts SET password_hash = $1, password_changed_at = NOW(), updated_at = NOW() WHERE id = $2")
                .bind(hash)
                .bind(user.id)
                .execute(&state.db)
                .await?;
        }
        (None, None) => unreachable!(), // Guarded above.
    }

    // A password OR sign-in email change invalidates every other session
    // (the email is the login name: someone who took over a session must not
    // keep it after the owner moves the account to a new address). The
    // refresh token of the session issuing this request (if it presented
    // one) is preserved so the user is not logged out of the tab they are
    // working in.
    if password_hash.is_some() || body.email.is_some() {
        let revoked = revoke_other_sessions(&state, user.id, &headers).await?;
        tracing::info!(
            account_id = %user.id,
            revoked_sessions = revoked,
            "revoked refresh tokens after password change"
        );
    }

    // Return the updated profile (same shape as `me`).
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            String,
            bool,
            DateTime<Utc>,
            Option<String>,
        ),
    >(
        "SELECT id, email, role, username, totp_enabled, created_at, system_username \
         FROM accounts WHERE id = $1",
    )
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)?;

    let (id, email, role, username, totp_enabled, created_at, system_username) = row;

    let plan_perms = sqlx::query_as::<_, (bool, bool, bool, bool)>(
        "SELECT p.allow_terminal, p.allow_codeserver, p.allow_docker, p.allow_email_marketing \
         FROM plans p JOIN accounts a ON a.plan_id = p.id \
         WHERE a.id = $1",
    )
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?;

    let (allow_terminal, allow_codeserver, allow_docker, allow_email_marketing) =
        plan_perms.unwrap_or((false, false, false, false));

    Ok(Json(serde_json::json!({
        "id": id,
        "email": email,
        "role": role,
        "username": username,
        "totp_enabled": totp_enabled,
        "created_at": created_at,
        "allow_terminal": allow_terminal,
        "allow_codeserver": allow_codeserver,
        "allow_docker": allow_docker,
        "allow_email_marketing": allow_email_marketing,
        "system_username": system_username,
        // Settings → Security enforces 2FA and this account has none: the
        // app keeps the user on /2fa-setup until it is done.
        "two_factor_setup_required": !totp_enabled
            && !user.is_api_key
            && crate::services::session_policy::current(&state.db)
                .await
                .enforce_2fa
                .applies_to(&role),
    })))
}

/// Delete the account's refresh tokens after a credential change, keeping the
/// caller's own session when it can be identified.
///
/// The current session is recognised by the `__Host-amira_panel_refresh`
/// cookie. A caller that presents no such cookie — an API key, a non-browser
/// client, or a browser whose cookie is not sent with this request — cannot be
/// identified, so **every** refresh token for the account is deleted and all
/// clients (including this one) must log in again. Returns the number of rows
/// removed.
/// A refresh token created before the account's last password or sign-in
/// email change (`password_changed_at`) must not renew anything.
#[must_use]
pub fn refresh_token_predates_change(created_at: DateTime<Utc>, changed: Option<DateTime<Utc>>) -> bool {
    changed.is_some_and(|changed| created_at < changed)
}

async fn revoke_other_sessions(
    state: &AppState,
    account_id: Uuid,
    headers: &HeaderMap,
) -> Result<u64, AppError> {
    let current_hash = super::auth_cookie::refresh_token(headers)
        .ok()
        .map(|token| sha256_hex(&token));

    let result = match current_hash {
        Some(hash) => {
            let deleted = sqlx::query("DELETE FROM refresh_tokens WHERE account_id = $1 AND token_hash <> $2")
                .bind(account_id)
                .bind(&hash)
                .execute(&state.db)
                .await?;
            // The kept session (this tab) is re-issued as of now: refresh
            // refuses tokens created before password_changed_at.
            sqlx::query("UPDATE refresh_tokens SET created_at = NOW() WHERE account_id = $1 AND token_hash = $2")
                .bind(account_id)
                .bind(&hash)
                .execute(&state.db)
                .await?;
            deleted
        }
        None => {
            sqlx::query("DELETE FROM refresh_tokens WHERE account_id = $1")
                .bind(account_id)
                .execute(&state.db)
                .await?
        }
    };

    Ok(result.rows_affected())
}

/// `GET /api/v1/auth/me/usage`
///
/// Returns the authenticated user's resource usage compared to their plan
/// limits. Useful for dashboard widgets and quota indicators.
async fn me_usage(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<serde_json::Value>, AppError> {
    // Fetch plan limits and account usage in parallel where possible.
    let plan_row = sqlx::query_as::<_, (String, i32, i32, i32, i32, i32)>(
        "SELECT p.name, p.max_domains, p.max_email_accounts, p.max_databases, \
                p.disk_mb, p.bandwidth_mb \
         FROM plans p JOIN accounts a ON a.plan_id = p.id \
         WHERE a.id = $1",
    )
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?;

    let (plan_name, max_domains, max_email_accounts, max_databases, disk_mb, bandwidth_mb) =
        match plan_row {
            Some(row) => row,
            None => {
                // Account has no plan assigned.
                return Ok(Json(serde_json::json!({
                    "domains":        { "used": 0, "limit": 0 },
                    "email_accounts": { "used": 0, "limit": 0 },
                    "databases":      { "used": 0, "limit": 0 },
                    "disk_mb":        { "used": 0, "limit": 0 },
                    "bandwidth_mb":   { "used": 0, "limit": 0 },
                    "plan_name": serde_json::Value::Null,
                })));
            }
        };

    // Count resource usage.
    let (domain_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM domains WHERE account_id = $1")
            .bind(user.id)
            .fetch_one(&state.db)
            .await?;

    let (email_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM email_accounts WHERE account_id = $1")
            .bind(user.id)
            .fetch_one(&state.db)
            .await?;

    let (db_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM databases WHERE account_id = $1")
            .bind(user.id)
            .fetch_one(&state.db)
            .await?;

    let (disk_usage, bw_usage): (i64, i64) =
        sqlx::query_as("SELECT disk_usage_mb, bandwidth_usage_mb FROM accounts WHERE id = $1")
            .bind(user.id)
            .fetch_one(&state.db)
            .await?;

    Ok(Json(serde_json::json!({
        "domains":        { "used": domain_count,  "limit": max_domains },
        "email_accounts": { "used": email_count,   "limit": max_email_accounts },
        "databases":      { "used": db_count,      "limit": max_databases },
        "disk_mb":        { "used": disk_usage,    "limit": disk_mb },
        "bandwidth_mb":   { "used": bw_usage,      "limit": bandwidth_mb },
        "plan_name": plan_name,
    })))
}

/// `DELETE /api/v1/auth/totp`
///
/// Disables TOTP 2FA for the authenticated user by clearing the secret and
/// resetting the `totp_enabled` flag.
async fn disable_totp(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Json(body): Json<DisableTotpRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_interactive(&user)?;
    if body.current_password.is_empty() || body.current_password.len() > 128 {
        return Err(AppError::BadRequest(
            "current password is incorrect".to_owned(),
        ));
    }
    if body.code.len() != 6 || !body.code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AppError::BadRequest("invalid TOTP code".to_owned()));
    }

    let row: (String, Option<String>, bool, String) = sqlx::query_as(
        "SELECT password_hash, totp_secret, totp_enabled, email FROM accounts WHERE id = $1",
    )
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)?;

    if !row.2 {
        return Err(AppError::BadRequest("TOTP is not enabled".to_owned()));
    }
    // Settings → Security requires it: turning it off would only send the
    // user straight back to the setup page. `amira-solo reset-2fa` on the
    // server still clears it (lost phone).
    if crate::services::session_policy::current(&state.db)
        .await
        .enforce_2fa
        .applies_to(&user.role)
    {
        return Err(AppError::Validation(
            "Two-factor authentication is required on this server and cannot be turned off. \
             Turn off \"Enforce 2FA\" in Settings → Security first."
                .to_owned(),
        ));
    }

    let password = body.current_password;
    let password_hash = row.0;
    let password_ok = tokio::task::spawn_blocking(move || {
        bcrypt::verify(&password, &password_hash).unwrap_or(false)
    })
    .await
    .unwrap_or(false);
    if !password_ok {
        return Err(AppError::BadRequest(
            "current password is incorrect".to_owned(),
        ));
    }

    let secret_b32 = row
        .1
        .ok_or_else(|| AppError::Internal("totp_secret missing".to_owned()))?;
    let secret_bytes = totp_rs::Secret::Encoded(secret_b32)
        .to_bytes()
        .map_err(|e| AppError::Internal(format!("TOTP secret decode failed: {e}")))?;
    let totp = totp_rs::TOTP::new(
        totp_rs::Algorithm::SHA1,
        6,
        1,
        30,
        secret_bytes,
        Some("AmiraSolo".to_owned()),
        row.3,
    )
    .map_err(|e| AppError::Internal(format!("TOTP init failed: {e}")))?;
    if !totp.check_current(&body.code).unwrap_or(false) {
        return Err(AppError::BadRequest("invalid TOTP code".to_owned()));
    }

    let changed = sqlx::query(
        "UPDATE accounts SET totp_enabled = FALSE, totp_secret = NULL, \
         totp_pending_secret = NULL, updated_at = NOW() \
         WHERE id = $1 AND totp_enabled = TRUE",
    )
    .bind(user.id)
    .execute(&state.db)
    .await?
    .rows_affected();
    if changed > 0 {
        // The AI Security Guard (PB-10, Solo Full) reads "2FA turned off" from here.
        audit::log_action(&state.db, Some(user.id), "two_factor_disabled", Some("account"), Some(user.id), None, None, None).await;
    }

    // Dropping a second factor weakens every session that was established with
    // it, so the other sessions go with it.
    let revoked = revoke_other_sessions(&state, user.id, &headers).await?;
    tracing::info!(
        account_id = %user.id,
        revoked_sessions = revoked,
        "revoked refresh tokens after TOTP disable"
    );

    Ok(Json(serde_json::json!({ "message": "TOTP disabled" })))
}

/// `POST /api/v1/auth/login`
///
/// Validates email + password with bcrypt. Enforces brute-force protection by
/// tracking failed attempts and locking accounts after exceeding the configured
/// maximum. If the account has TOTP enabled and no code was provided, returns
/// `requires_totp: true` without issuing tokens.
async fn login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Result<(HeaderMap, Json<LoginResponse>), AppError> {
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    let client_ip = extract_client_ip(&headers, peer_addr);
    // Optional bot check for an address that keeps failing (Settings → Security).
    super::bot_check::require_if_needed(&state, &headers, &client_ip).await?;

    // Input validation.
    if body.login.len() > 255 || body.password.is_empty() || body.password.len() > 128 {
        return Err(AppError::BadRequest("invalid credentials format".into()));
    }

    // Look up the account by email or username.
    let account = if body.login.contains('@') {
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE email = $1")
            .bind(&body.login)
            .fetch_optional(&state.db)
            .await?
    } else {
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE username = $1")
            .bind(&body.login)
            .fetch_optional(&state.db)
            .await?
    };

    // No such account. Returning here directly skipped the ~250 ms bcrypt
    // verification that a real account pays, turning response latency into an
    // account-enumeration oracle. Spend the same work against a fixed dummy
    // hash of the same cost before returning the identical error.
    let Some(account) = account else {
        burn_password_verification(&body.password).await;
        return Err(AppError::Unauthorized);
    };

    // Check if the account is locked due to too many failed attempts.
    if let Some(locked_until) = account.locked_until {
        if locked_until > Utc::now() {
            audit::log_action(
                &state.db,
                Some(account.id),
                "login_locked",
                Some("account"),
                Some(account.id),
                Some(serde_json::json!({ "login": &body.login })),
                Some(&client_ip),
                None,
            )
            .await;
            return Err(AppError::BadRequest(
                "account is temporarily locked due to too many failed login attempts".into(),
            ));
        }
    }

    // Check account status BEFORE password verification to avoid leaking
    // status via different error codes. Always run bcrypt to prevent timing
    // oracle attacks.
    let account_suspended = account.status != "active";

    // Verify password — offload bcrypt to a blocking thread so we don't stall
    // the Tokio runtime.
    let hash = account.password_hash.clone();
    let pw = body.password.clone();
    let password_ok = match tokio::task::spawn_blocking(move || bcrypt::verify(&pw, &hash)).await {
        Ok(Ok(valid)) => valid,
        Ok(Err(e)) => {
            tracing::error!(error = %e, "bcrypt verify failed");
            false
        }
        Err(e) => {
            tracing::error!(error = %e, "bcrypt task panicked");
            false
        }
    };

    if !password_ok {
        record_failed_login(&state, &account, &client_ip).await;
        return Err(AppError::Unauthorized);
    }

    // Return same error as wrong password to not leak account status.
    if account_suspended {
        return Err(AppError::Unauthorized);
    }
    // The administrator signs in only from an allowed address (after the
    // password, so the response says nothing about unknown accounts).
    ensure_admin_ip(&state, &account.role, &client_ip).await?;

    // TOTP check.
    if account.totp_enabled {
        match &body.totp_code {
            None => {
                // Tell the client a TOTP code is needed. This is NOT a failed
                // attempt — the password was correct.
                return auth_response(
                    LoginResponse {
                        access_token: None,
                        refresh_token: None,
                        requires_totp: true,
                    },
                    None,
                    state.config.jwt.refresh_token_expiry,
                );
            }
            Some(code) => {
                let secret_b32 = account
                    .totp_secret
                    .as_deref()
                    .ok_or_else(|| AppError::Internal("totp_secret missing".to_owned()))?;

                let secret = totp_rs::Secret::Encoded(secret_b32.to_owned());
                let secret_bytes = secret
                    .to_bytes()
                    .map_err(|e| AppError::Internal(format!("TOTP secret decode failed: {e}")))?;

                let totp = totp_rs::TOTP::new(
                    totp_rs::Algorithm::SHA1,
                    6,
                    1,
                    30,
                    secret_bytes,
                    Some("AmiraSolo".to_owned()),
                    account.email.clone(),
                )
                .map_err(|e| AppError::Internal(format!("TOTP init failed: {e}")))?;

                if !totp.check_current(code).unwrap_or(false) {
                    // Bad TOTP code counts as a failed attempt.
                    record_failed_login(&state, &account, &client_ip).await;
                    return Err(AppError::Unauthorized);
                }
            }
        }
    }

    // Successful login — reset failed attempts and record login metadata.
    sqlx::query(
        "UPDATE accounts SET failed_login_attempts = 0, locked_until = NULL, \
         last_login_at = NOW(), last_login_ip = $1, updated_at = NOW() \
         WHERE id = $2",
    )
    .bind(Some(&client_ip))
    .bind(account.id)
    .execute(&state.db)
    .await?;

    audit::log_action(
        &state.db,
        Some(account.id),
        "login_success",
        Some("account"),
        Some(account.id),
        None,
        Some(&client_ip),
        None,
    )
    .await;

    // Capture session metadata for the refresh token.
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned());

    // Issue tokens. A login starts a new session (services::session_policy).
    let session_id = Uuid::new_v4();
    let access_token = issue_access_token(&state, &account.id, &account.role, session_id)?;
    let refresh_token = issue_refresh_token(
        &state,
        account.id,
        session_id,
        user_agent.as_deref(),
        Some(&client_ip),
    )
    .await?;

    auth_response(
        LoginResponse {
            access_token: Some(access_token),
            refresh_token: None,
            requires_totp: false,
        },
        Some(&refresh_token),
        state.config.jwt.refresh_token_expiry,
    )
}

/// Open a login session for `account` after a sign-in that did not go through
/// the password form (`method`, e.g. "passkey"): record the login, issue the
/// tokens, set the refresh cookie. The caller has already proved who it is.
/// Refuse an `admin` sign-in / refresh from outside `admin_allowed_ips`.
async fn ensure_admin_ip(state: &AppState, role: &str, client_ip: &str) -> Result<(), AppError> {
    if role == "admin"
        && !crate::middleware::admin_ip_allowlist::admin_request_allowed(&state.db, client_ip, false).await
    {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

pub(super) async fn start_session(
    state: &AppState,
    account: &crate::models::Account,
    client_ip: &str,
    headers: &HeaderMap,
    method: &str,
) -> Result<(HeaderMap, Json<LoginResponse>), AppError> {
    ensure_admin_ip(state, &account.role, client_ip).await?;
    sqlx::query(
        "UPDATE accounts SET failed_login_attempts = 0, locked_until = NULL, \
         last_login_at = NOW(), last_login_ip = $1, updated_at = NOW() \
         WHERE id = $2",
    )
    .bind(Some(client_ip))
    .bind(account.id)
    .execute(&state.db)
    .await?;

    audit::log_action(
        &state.db,
        Some(account.id),
        "login_success",
        Some("account"),
        Some(account.id),
        Some(serde_json::json!({ "method": method })),
        Some(client_ip),
        None,
    )
    .await;

    let user_agent = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let session_id = Uuid::new_v4();
    let access_token = issue_access_token(state, &account.id, &account.role, session_id)?;
    let refresh_token =
        issue_refresh_token(state, account.id, session_id, user_agent, Some(client_ip)).await?;

    auth_response(
        LoginResponse {
            access_token: Some(access_token),
            refresh_token: None,
            requires_totp: false,
        },
        Some(&refresh_token),
        state.config.jwt.refresh_token_expiry,
    )
}

/// Record a failed login attempt and lock the account if the threshold is exceeded.
///
/// Uses an atomic `UPDATE ... RETURNING` to prevent race conditions where
/// concurrent requests could bypass the lockout threshold.
async fn record_failed_login(state: &AppState, account: &crate::models::Account, client_ip: &str) {
    let max_attempts = state.config.security.max_login_attempts;
    let lockout_minutes = state.config.security.lockout_minutes;

    // Atomically increment and return the new count.
    let row: Option<(i32,)> = sqlx::query_as(
        "UPDATE accounts SET failed_login_attempts = failed_login_attempts + 1, \
         updated_at = NOW() WHERE id = $1 \
         RETURNING failed_login_attempts",
    )
    .bind(account.id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let new_attempts = row.map(|r| r.0).unwrap_or(1);

    if new_attempts >= max_attempts {
        let locked_until = Utc::now() + chrono::Duration::minutes(lockout_minutes);
        let _ =
            sqlx::query("UPDATE accounts SET locked_until = $1, updated_at = NOW() WHERE id = $2")
                .bind(locked_until)
                .bind(account.id)
                .execute(&state.db)
                .await;

        audit::log_action(
            &state.db,
            Some(account.id),
            "account_locked",
            Some("account"),
            Some(account.id),
            Some(serde_json::json!({
                "failed_attempts": new_attempts,
                "locked_until": locked_until.to_rfc3339(),
            })),
            Some(client_ip),
            None,
        )
        .await;
    }

    audit::log_action(
        &state.db,
        Some(account.id),
        "login_failed",
        Some("account"),
        Some(account.id),
        Some(serde_json::json!({ "attempts": new_attempts })),
        Some(client_ip),
        None,
    )
    .await;
}

/// The client IP address (login rate/lockout records, sessions, audit):
/// [`crate::services::real_ip`] — nginx's `X-Real-IP` / last
/// `X-Forwarded-For` hop from a loopback peer, `CF-Connecting-IP` only from
/// Cloudflare (or cloudflared while a tunnel is set up). The previous rule
/// fell back to the FIRST `X-Forwarded-For` entry, which the client chooses.
pub(super) fn extract_client_ip(headers: &HeaderMap, peer_addr: SocketAddr) -> String {
    crate::services::real_ip::client_ip(headers, Some(peer_addr))
}

/// `POST /api/v1/auth/logout`
///
/// Deletes the refresh token from the database so it can no longer be used.
async fn logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<(HeaderMap, Json<serde_json::Value>), AppError> {
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    if let Ok(refresh_token) = super::auth_cookie::refresh_token(&headers) {
        let token_hash = sha256_hex(&refresh_token);
        sqlx::query("DELETE FROM refresh_tokens WHERE token_hash = $1")
            .bind(&token_hash)
            .execute(&state.db)
            .await?;
    }

    let mut response_headers = super::auth_cookie::no_store_headers();
    super::auth_cookie::clear_refresh_cookie(&mut response_headers)?;
    Ok((
        response_headers,
        Json(serde_json::json!({ "message": "logged out" })),
    ))
}

/// `POST /api/v1/auth/refresh`
///
/// Validates the refresh token, atomically consumes it inside a transaction
/// (single-use rotation), and issues a new token pair. Captures session
/// metadata (User-Agent, IP) on the newly issued refresh token.
async fn refresh(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<axum::response::Response, AppError> {
    use axum::response::IntoResponse;
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    let presented_refresh_token = super::auth_cookie::refresh_token(&headers)?;
    let token_hash = sha256_hex(&presented_refresh_token);
    let client_ip = extract_client_ip(&headers, peer_addr);
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_owned());

    // Use a transaction to atomically consume the refresh token, preventing
    // race conditions where two concurrent requests could both use the same
    // token.
    let mut tx = state.db.begin().await?;

    // Atomically delete and return the token row.
    // Only panel-session refresh tokens are accepted here. OAuth refresh
    // tokens are redeemable exclusively at the OAuth token endpoint.
    let stored = sqlx::query_as::<_, crate::models::RefreshToken>(
        "DELETE FROM refresh_tokens WHERE token_hash = $1 AND token_kind = 'session' RETURNING *",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::Unauthorized)?;

    // Check expiry.
    if stored.expires_at < Utc::now() {
        // Token was already deleted above; just commit and reject.
        tx.commit().await?;
        return Err(AppError::Unauthorized);
    }

    // Idle timeout (Settings → Security): a session unused for longer is
    // over — the row is already deleted, and the cookie goes too.
    let idle_timeout = crate::services::session_policy::current(&state.db)
        .await
        .idle_timeout_minutes;
    if crate::services::session_policy::is_idle(
        stored.last_active_at.unwrap_or(stored.created_at),
        idle_timeout,
        Utc::now(),
    ) {
        tx.commit().await?;
        audit::log_action(
            &state.db,
            Some(stored.account_id),
            "session_idle_timeout",
            Some("account"),
            Some(stored.account_id),
            Some(serde_json::json!({ "timeout_minutes": idle_timeout })),
            Some(&client_ip),
            None,
        )
        .await;
        let mut response = crate::services::session_policy::idle_response();
        let mut cookie_headers = super::auth_cookie::no_store_headers();
        super::auth_cookie::clear_refresh_cookie(&mut cookie_headers)?;
        response.headers_mut().extend(cookie_headers);
        return Ok(response);
    }

    // Fetch account to embed role in the new access token.
    let (role, password_changed_at): (String, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT role, password_changed_at FROM accounts WHERE id = $1 AND status = 'active'")
            .bind(stored.account_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(AppError::Unauthorized)?;
    // A token from before the last password or sign-in email change is dead
    // even if a revocation missed it (defence in depth; consumed above).
    if refresh_token_predates_change(stored.created_at, password_changed_at) {
        tx.commit().await?;
        return Err(AppError::Unauthorized);
    }
    if let Err(e) = ensure_admin_ip(&state, &role, &client_ip).await {
        // The refresh token was consumed above: the session ends here.
        tx.commit().await?;
        return Err(e);
    }

    // The rotated token stays in the same session (same session_id).
    let access_token = issue_access_token(&state, &stored.account_id, &role, stored.session_id)?;
    let refresh_token = issue_refresh_token_tx(
        &state,
        stored.account_id,
        stored.session_id,
        &mut tx,
        user_agent.as_deref(),
        Some(&client_ip),
    )
    .await?;

    tx.commit().await?;

    auth_response(
        LoginResponse {
            access_token: Some(access_token),
            refresh_token: None,
            requires_totp: false,
        },
        Some(&refresh_token),
        state.config.jwt.refresh_token_expiry,
    )
    .map(IntoResponse::into_response)
}

fn auth_response(
    body: LoginResponse,
    refresh_token: Option<&str>,
    refresh_max_age_seconds: u64,
) -> Result<(HeaderMap, Json<LoginResponse>), AppError> {
    let mut headers = super::auth_cookie::no_store_headers();
    if let Some(token) = refresh_token {
        super::auth_cookie::set_refresh_cookie(&mut headers, token, refresh_max_age_seconds)?;
    }
    Ok((headers, Json(body)))
}

/// Build a `totp_rs::TOTP` for an account from its base-32 encoded secret.
pub(super) fn totp_for(secret_b32: String, account_label: String) -> Result<totp_rs::TOTP, AppError> {
    let secret_bytes = totp_rs::Secret::Encoded(secret_b32)
        .to_bytes()
        .map_err(|e| AppError::Internal(format!("TOTP secret decode failed: {e}")))?;
    totp_rs::TOTP::new(
        totp_rs::Algorithm::SHA1,
        6,
        1,
        30,
        secret_bytes,
        Some("AmiraSolo".to_owned()),
        account_label,
    )
    .map_err(|e| AppError::Internal(format!("TOTP init failed: {e}")))
}

/// `POST /api/v1/auth/totp/setup`
///
/// Generates a new TOTP secret and returns it along with the `otpauth://` URI
/// for QR code display. The secret is parked in `totp_pending_secret` and only
/// becomes the account's second factor once [`totp_verify`] confirms a code
/// generated from it — the active `totp_secret` is never touched here.
///
/// First-time enrolment (TOTP not yet enabled) needs no request body, exactly
/// as before. **Re-enrolment while TOTP is enabled requires both
/// `current_password` and a valid `code` from the currently enrolled
/// authenticator**, so an access token alone cannot replace the second factor.
/// The setup body is optional: first-time enrolment posts nothing, re-enrolment
/// posts `current_password` + `code`. The panel's API client always sends
/// `Content-Type: application/json`, so an `Option<Json<_>>` extractor rejected
/// the empty first-time request with "EOF while parsing a value" and 2FA
/// could never be switched on from the Account page or the 2FA-setup screen.
fn parse_totp_setup_body(body: &[u8]) -> Result<TotpSetupRequest, AppError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(TotpSetupRequest::default());
    }
    serde_json::from_slice(body)
        .map_err(|e| AppError::BadRequest(format!("invalid request body: {e}")))
}

/// Sign-in factors and the sign-in identity (email, password, TOTP) are
/// changed only from a browser session, never with an API key: a leaked key
/// must not be able to enrol the attacker's authenticator and lock the owner
/// out.
pub(super) fn require_interactive(user: &AuthUser) -> Result<(), AppError> {
    if user.is_api_key {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

async fn totp_setup(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    body: axum::body::Bytes,
) -> Result<Json<TotpSetupResponse>, AppError> {
    require_interactive(&user)?;
    let body = parse_totp_setup_body(&body)?;

    let (password_hash, active_secret, totp_enabled): (String, Option<String>, bool) =
        sqlx::query_as(
            "SELECT password_hash, totp_secret, totp_enabled FROM accounts WHERE id = $1",
        )
        .bind(user.id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    if !totp_enabled {
        // A first enrolment proves the password too: a borrowed session (or
        // a stolen access token) must not be able to put its own
        // authenticator on the account and lock the owner out.
        let current_password = body.current_password.as_deref().unwrap_or("");
        if current_password.is_empty() || current_password.len() > 128 {
            return Err(AppError::BadRequest(
                "'current_password' is required to set up two-factor sign-in".to_owned(),
            ));
        }
        let candidate = current_password.to_owned();
        let hash = password_hash.clone();
        let ok = tokio::task::spawn_blocking(move || bcrypt::verify(&candidate, &hash).unwrap_or(false))
            .await
            .unwrap_or(false);
        if !ok {
            return Err(AppError::BadRequest("current password is incorrect".to_owned()));
        }
    }
    if totp_enabled {
        // Re-enrolment: prove knowledge of the password AND possession of the
        // currently enrolled authenticator.
        let current_password = body.current_password.as_deref().ok_or_else(|| {
            AppError::BadRequest(
                "'current_password' is required to replace an active TOTP secret".to_owned(),
            )
        })?;
        if current_password.is_empty() || current_password.len() > 128 {
            return Err(AppError::BadRequest(
                "current password is incorrect".to_owned(),
            ));
        }
        let code = body.code.as_deref().ok_or_else(|| {
            AppError::BadRequest(
                "'code' from the current authenticator is required to replace an active TOTP secret"
                    .to_owned(),
            )
        })?;
        if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(AppError::BadRequest("invalid TOTP code".to_owned()));
        }

        let candidate = current_password.to_owned();
        let password_ok = tokio::task::spawn_blocking(move || {
            bcrypt::verify(&candidate, &password_hash).unwrap_or(false)
        })
        .await
        .unwrap_or(false);
        if !password_ok {
            return Err(AppError::BadRequest(
                "current password is incorrect".to_owned(),
            ));
        }

        let active_secret =
            active_secret.ok_or_else(|| AppError::Internal("totp_secret missing".to_owned()))?;
        let active_totp = totp_for(active_secret, user.email.clone())?;
        if !active_totp.check_current(code).unwrap_or(false) {
            return Err(AppError::BadRequest("invalid TOTP code".to_owned()));
        }
    }

    let secret = totp_rs::Secret::generate_secret();
    let secret_base32 = secret.to_encoded().to_string();
    let totp = totp_for(secret_base32.clone(), user.email.clone())?;
    let qr_uri = totp.get_url();

    // Stage the new secret. It is inert until `totp_verify` promotes it.
    sqlx::query("UPDATE accounts SET totp_pending_secret = $1, updated_at = NOW() WHERE id = $2")
        .bind(&secret_base32)
        .bind(user.id)
        .execute(&state.db)
        .await?;

    Ok(Json(TotpSetupResponse {
        secret: secret_base32,
        qr_uri,
    }))
}

/// `POST /api/v1/auth/totp/verify`
///
/// Verifies a TOTP code against the pending secret staged by [`totp_setup`] and,
/// on success, promotes it to the account's active secret and sets
/// `totp_enabled = true`. This is the only place a `totp_secret` is replaced.
///
/// Accounts staged before `totp_pending_secret` existed (secret written
/// straight to `totp_secret`, never verified) still verify against
/// `totp_secret`.
async fn totp_verify(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(body): Json<TotpVerifyRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_interactive(&user)?;
    let row: (Option<String>, Option<String>) =
        sqlx::query_as("SELECT totp_pending_secret, totp_secret FROM accounts WHERE id = $1")
            .bind(user.id)
            .fetch_one(&state.db)
            .await?;

    let (pending, active) = row;
    let promoting = pending.is_some();
    let secret_b32 = pending
        .or(active)
        .ok_or_else(|| AppError::BadRequest("TOTP has not been set up yet".to_owned()))?;

    let totp = totp_for(secret_b32.clone(), user.email.clone())?;

    if !totp.check_current(&body.code).unwrap_or(false) {
        return Err(AppError::BadRequest("invalid TOTP code".to_owned()));
    }

    if promoting {
        sqlx::query(
            "UPDATE accounts SET totp_secret = $1, totp_pending_secret = NULL, \
             totp_enabled = TRUE, updated_at = NOW() WHERE id = $2",
        )
        .bind(&secret_b32)
        .bind(user.id)
        .execute(&state.db)
        .await?;
    } else {
        sqlx::query("UPDATE accounts SET totp_enabled = TRUE, updated_at = NOW() WHERE id = $1")
            .bind(user.id)
            .execute(&state.db)
            .await?;
    }

    Ok(Json(serde_json::json!({ "message": "TOTP enabled" })))
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

/// Create a short-lived JWT access token.
///
/// `session_id` (the `sid` claim) ties it to its login session, whose
/// activity the idle timeout watches (services::session_policy).
fn issue_access_token(
    state: &AppState,
    account_id: &Uuid,
    role: &str,
    session_id: Uuid,
) -> Result<String, AppError> {
    let now = Utc::now().timestamp() as usize;
    let exp = now + state.config.jwt.access_token_expiry as usize;

    let claims = Claims {
        sub: account_id.to_string(),
        role: role.to_owned(),
        iat: now,
        exp,
        token_use: None,
        client_id: None,
        scope: None,
    };

    crate::services::session_policy::encode_with_session(
        &claims,
        session_id,
        &state.config.jwt.secret,
    )
}

/// Create a long-lived refresh token, store its SHA-256 hash in the database,
/// and return the raw token string to the client.
///
/// Captures the client's User-Agent and IP address for session management.
async fn issue_refresh_token(
    state: &AppState,
    account_id: Uuid,
    session_id: Uuid,
    user_agent: Option<&str>,
    ip_address: Option<&str>,
) -> Result<String, AppError> {
    let raw_token = generate_refresh_token();
    let token_hash = sha256_hex(&raw_token);
    let expires_at =
        Utc::now() + chrono::Duration::seconds(state.config.jwt.refresh_token_expiry as i64);

    sqlx::query(
        "INSERT INTO refresh_tokens (id, account_id, token_hash, expires_at, user_agent, ip_address, last_active_at, session_id) \
         VALUES ($1, $2, $3, $4, $5, $6, NOW(), $7)",
    )
    .bind(Uuid::new_v4())
    .bind(account_id)
    .bind(&token_hash)
    .bind(expires_at)
    .bind(user_agent)
    .bind(ip_address)
    .bind(session_id)
    .execute(&state.db)
    .await?;

    Ok(raw_token)
}

/// Create a long-lived refresh token within an existing transaction.
///
/// This variant takes a mutable reference to a `PgConnection` (obtained from a
/// transaction) so the insert participates in the same atomic unit of work.
/// Captures the client's User-Agent and IP address for session management.
async fn issue_refresh_token_tx(
    state: &AppState,
    account_id: Uuid,
    session_id: Uuid,
    conn: &mut sqlx::PgConnection,
    user_agent: Option<&str>,
    ip_address: Option<&str>,
) -> Result<String, AppError> {
    let raw_token = generate_refresh_token();
    let token_hash = sha256_hex(&raw_token);
    let expires_at =
        Utc::now() + chrono::Duration::seconds(state.config.jwt.refresh_token_expiry as i64);

    sqlx::query(
        "INSERT INTO refresh_tokens (id, account_id, token_hash, expires_at, user_agent, ip_address, last_active_at, session_id) \
         VALUES ($1, $2, $3, $4, $5, $6, NOW(), $7)",
    )
    .bind(Uuid::new_v4())
    .bind(account_id)
    .bind(&token_hash)
    .bind(expires_at)
    .bind(user_agent)
    .bind(ip_address)
    .bind(session_id)
    .execute(&mut *conn)
    .await?;

    Ok(raw_token)
}

/// Generate a 256-bit opaque refresh token. UUIDv4 only provides about
/// 122 random bits and is intended as an identifier, not an authentication
/// credential.
fn generate_refresh_token() -> String {
    let mut bytes = [0_u8; 32];
    let mut rng = OsRng;
    rng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Compute the hex-encoded SHA-256 digest of a string.
fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let result = hasher.finalize();
    hex_encode(&result)
}

/// Encode bytes as a lowercase hex string.
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A refresh token from before the last password / sign-in email change
    /// renews nothing; a newer one (or no change) does.
    #[test]
    fn refresh_tokens_from_before_a_change_are_dead() {
        let changed = Utc::now();
        let before = changed - chrono::Duration::seconds(1);
        let after = changed + chrono::Duration::seconds(1);
        assert!(refresh_token_predates_change(before, Some(changed)));
        assert!(!refresh_token_predates_change(after, Some(changed)));
        assert!(!refresh_token_predates_change(changed, Some(changed)));
        assert!(!refresh_token_predates_change(before, None));
    }

    #[test]
    fn totp_setup_body_may_be_empty() {
        for empty in [&b""[..], b"  \n"] {
            let b = parse_totp_setup_body(empty).unwrap();
            assert!(b.current_password.is_none() && b.code.is_none());
        }
        let b = parse_totp_setup_body(b"{}").unwrap();
        assert!(b.current_password.is_none());
        let b = parse_totp_setup_body(br#"{"current_password":"x","code":"123456"}"#).unwrap();
        assert_eq!(b.code.as_deref(), Some("123456"));
        assert!(parse_totp_setup_body(b"{nope").is_err());
    }

    #[test]
    fn sha256_hex_deterministic() {
        let a = sha256_hex("test-token");
        let b = sha256_hex("test-token");
        assert_eq!(a, b);
        assert_ne!(a, sha256_hex("other-token"));
    }

    #[test]
    fn sha256_hex_known_value() {
        // SHA-256("hello") = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
        let hash = sha256_hex("hello");
        assert_eq!(
            hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    /// The dummy hash only equalises timing if it was generated at the same
    /// cost the real password hashes use. `services::accounts` hashes at
    /// `bcrypt::DEFAULT_COST`, so a future bump of that constant must be
    /// mirrored here.
    #[test]
    fn password_cost_matches_bcrypt_default() {
        assert_eq!(PASSWORD_BCRYPT_COST, bcrypt::DEFAULT_COST);
    }

    #[test]
    fn dummy_password_hash_has_configured_cost() {
        let parts: Vec<&str> = DUMMY_PASSWORD_HASH.split('$').collect();
        // "$2b$12$<salt+hash>" splits to ["", "2b", "12", "..."].
        assert_eq!(parts.get(2).copied(), Some("12"));
        // It must never accidentally validate a real password.
        assert!(!bcrypt::verify("", DUMMY_PASSWORD_HASH.as_str()).unwrap());
    }
}
