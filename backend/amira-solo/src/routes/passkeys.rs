//! Passkeys (WebAuthn): a signed-in account adds one in its profile and can
//! then sign in with it instead of password + authenticator code.
//!
//! * A passkey is tied to the host name it was made on (`rp_id`). A panel can
//!   be reached under several names, so the verifier is built per request
//!   from the page's `Origin`; a passkey made on `panel.example.com` is only
//!   offered, and only accepted, there. An IP address cannot hold passkeys.
//! * Sign-in is "discoverable": the browser offers the passkeys it holds for
//!   this address and the passkey itself says whose it is.
//! * The device must verify the person (fingerprint, face, PIN), so a passkey
//!   sign-in is two-factor by itself and does not ask for a TOTP code.
//! * Password sign-in stays as it is. Adding a passkey needs the current
//!   password; API keys, MCP tokens and "log in as customer" sessions cannot
//!   add or remove passkeys.

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::error::AppError;
use crate::models::{AuthUser, LoginResponse};
use crate::services::audit;
use crate::state::AppState;

/// Most passkeys one account may hold (a phone, a laptop, a security key…).
const MAX_PASSKEYS: i64 = 10;
/// How long a started registration or sign-in stays valid.
const CHALLENGE_MINUTES: i32 = 5;

/// Signed-in account: list, add, remove. Nested under `/auth`.
///
/// Registration checks the account password (and TOTP): it gets the same
/// strict per-IP limit as `/totp/*`, the rest the general API limit
/// (routes::build_router). Without either, wrong passwords could be tried
/// (and bcrypt run) without any limit.
pub fn protected_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/passkeys", get(list))
        .route("/passkeys/{id}", delete(remove))
}

/// Passkey registration (password + TOTP checked): rate-limited like TOTP.
pub fn registration_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/passkeys/register/start", post(register_start))
        .route("/passkeys/register/finish", post(register_finish))
}

/// The per-account attempt budget shared with the TOTP routes
/// (`totp-acct:<id>`, 10 per minute). `true` when it is used up.
fn account_attempt_limited(state: &AppState, account_id: uuid::Uuid) -> bool {
    state.rate_limiter.check_ip(&format!("totp-acct:{account_id}"), 10, 60).is_err()
}

/// Not signed in: sign in with a passkey. Nested under `/auth`.
pub fn login_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/passkey/start", post(login_start))
        .route("/passkey/finish", post(login_finish))
}

// ---------------------------------------------------------------------------
// The address this request came from
// ---------------------------------------------------------------------------

/// The verifier for the page that sent this request, and its host name.
///
/// `Origin` is set by the browser on every POST and cannot be changed by page
/// script. Trusting it is safe here: a passkey is only ever signed for the
/// address it was created on, and stored passkeys are matched on `rp_id`, so
/// naming another origin gains nothing.
fn site(headers: &HeaderMap) -> Result<(Webauthn, String), AppError> {
    let unavailable = || {
        AppError::BadRequest(
            "Passkeys need the panel's secure host name (https://…), not an IP address.".to_owned(),
        )
    };
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Url::parse(v).ok())
        .ok_or_else(unavailable)?;
    let rp_id = site_host(&origin).ok_or_else(unavailable)?;
    let webauthn = WebauthnBuilder::new(&rp_id, &origin)
        .map_err(|_| unavailable())?
        .rp_name("Amira Solo")
        .build()
        .map_err(|_| unavailable())?;
    Ok((webauthn, rp_id))
}

/// The host name of an origin that may hold passkeys: a DNS name over https
/// (or `localhost` for development).
fn site_host(origin: &Url) -> Option<String> {
    let Some(url::Host::Domain(host)) = origin.host() else {
        return None;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 255 {
        return None;
    }
    match origin.scheme() {
        "https" => Some(host),
        "http" if host == "localhost" => Some(host),
        _ => None,
    }
}

fn rejected() -> AppError {
    AppError::BadRequest("the passkey was not accepted; please try again".to_owned())
}

/// Passkeys are a browser-session matter: not for API keys.
fn require_browser_session(user: &AuthUser) -> Result<(), AppError> {
    if user.is_api_key {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct PasskeyView {
    pub id: Uuid,
    pub name: String,
    /// The panel address this passkey works on.
    pub rp_id: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

async fn stored_passkeys(
    db: &PgPool,
    account_id: Uuid,
    rp_id: &str,
) -> Result<Vec<(Uuid, Passkey)>, AppError> {
    let rows = sqlx::query_as::<_, (Uuid, serde_json::Value)>(
        "SELECT id, passkey FROM account_passkeys WHERE account_id = $1 AND rp_id = $2",
    )
    .bind(account_id)
    .bind(rp_id)
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|(id, json)| {
            serde_json::from_value::<Passkey>(json)
                .map(|p| (id, p))
                .map_err(|e| AppError::Internal(format!("stored passkey is unreadable: {e}")))
        })
        .collect()
}

async fn save_challenge(
    db: &PgPool,
    kind: &str,
    account_id: Option<Uuid>,
    rp_id: &str,
    state: serde_json::Value,
) -> Result<Uuid, AppError> {
    // Old rows are of no use to anyone; clear them as we go.
    sqlx::query("DELETE FROM passkey_challenges WHERE expires_at < NOW()")
        .execute(db)
        .await?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO passkey_challenges (id, kind, account_id, rp_id, state, expires_at) \
         VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(mins => $6))",
    )
    .bind(id)
    .bind(kind)
    .bind(account_id)
    .bind(rp_id)
    .bind(state)
    .bind(CHALLENGE_MINUTES)
    .execute(db)
    .await?;
    Ok(id)
}

/// Take a started ceremony out of the table: it can be finished once, by the
/// account and on the address that started it.
async fn take_challenge(
    db: &PgPool,
    id: Uuid,
    kind: &str,
    account_id: Option<Uuid>,
    rp_id: &str,
) -> Result<serde_json::Value, AppError> {
    sqlx::query_scalar::<_, serde_json::Value>(
        "DELETE FROM passkey_challenges \
         WHERE id = $1 AND kind = $2 AND account_id IS NOT DISTINCT FROM $3 \
           AND rp_id = $4 AND expires_at > NOW() \
         RETURNING state",
    )
    .bind(id)
    .bind(kind)
    .bind(account_id)
    .bind(rp_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::BadRequest("this request has expired; please start again".to_owned()))
}

fn to_json<T: Serialize>(value: &T) -> Result<serde_json::Value, AppError> {
    serde_json::to_value(value).map_err(|e| AppError::Internal(e.to_string()))
}

#[derive(Debug, Serialize)]
struct Started<T> {
    challenge_id: Uuid,
    options: T,
}

// ---------------------------------------------------------------------------
// Signed in: list, add, remove
// ---------------------------------------------------------------------------

/// `GET /api/v1/auth/passkeys`
async fn list(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<PasskeyView>>, AppError> {
    require_browser_session(&user)?;
    Ok(Json(
        sqlx::query_as::<_, PasskeyView>(
            "SELECT id, name, rp_id, created_at, last_used_at FROM account_passkeys \
             WHERE account_id = $1 ORDER BY created_at",
        )
        .bind(user.id)
        .fetch_all(&state.db)
        .await?,
    ))
}

#[derive(Deserialize)]
struct RegisterStart {
    current_password: String,
    /// A code from the current authenticator: required when the account
    /// has TOTP on (a passkey signs in without TOTP, so adding one must
    /// prove the second factor too).
    #[serde(default)]
    totp_code: Option<String>,
}

/// `POST /api/v1/auth/passkeys/register/start`
///
/// Needs the current password: a passkey is a new way into the account, so a
/// borrowed session alone must not be able to add one.
async fn register_start(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Json(body): Json<RegisterStart>,
) -> Result<Json<Started<serde_json::Value>>, AppError> {
    require_browser_session(&user)?;
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    let (webauthn, rp_id) = site(&headers)?;

    let wrong_password = || AppError::BadRequest("current password is incorrect".to_owned());
    // Per account, before any password check (bcrypt) and whether or not
    // TOTP is on: the password confirmation is what stops a borrowed
    // session from adding a passkey, so it must not be guessable freely.
    if account_attempt_limited(&state, user.id) {
        return Err(AppError::BadRequest("too many attempts; wait a minute and try again".to_owned()));
    }
    if body.current_password.is_empty() || body.current_password.len() > 128 {
        return Err(wrong_password());
    }
    let (password_hash, email, username, totp_enabled, totp_secret): (String, String, String, bool, Option<String>) =
        sqlx::query_as("SELECT password_hash, email, username, totp_enabled, totp_secret FROM accounts WHERE id = $1")
            .bind(user.id)
            .fetch_optional(&state.db)
            .await?
            .ok_or(AppError::NotFound)?;
    let password = body.current_password;
    let password_ok = tokio::task::spawn_blocking(move || {
        bcrypt::verify(&password, &password_hash).unwrap_or(false)
    })
    .await
    .unwrap_or(false);
    if !password_ok {
        return Err(wrong_password());
    }
    if totp_enabled {
        // (The per-account limit above also covers the TOTP code.)
        let code = body.totp_code.as_deref().unwrap_or("").trim();
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AppError::BadRequest(
                "a code from your authenticator app is required to add a passkey".to_owned(),
            ));
        }
        let secret = totp_secret.ok_or_else(|| AppError::Internal("totp_secret missing".to_owned()))?;
        let totp = super::auth::totp_for(secret, email.clone())?;
        if !totp.check_current(code).unwrap_or(false) {
            return Err(AppError::BadRequest("invalid TOTP code".to_owned()));
        }
    }

    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM account_passkeys WHERE account_id = $1")
            .bind(user.id)
            .fetch_one(&state.db)
            .await?;
    if total >= MAX_PASSKEYS {
        return Err(AppError::BadRequest(format!(
            "you already have {MAX_PASSKEYS} passkeys; remove one before adding another"
        )));
    }
    // A device that already holds a passkey for this account is told so,
    // instead of silently creating a second one.
    let exclude: Vec<CredentialID> = stored_passkeys(&state.db, user.id, &rp_id)
        .await?
        .iter()
        .map(|(_, p)| p.cred_id().clone())
        .collect();
    let (options, registration) = webauthn
        .start_passkey_registration(user.id, &email, &username, Some(exclude))
        .map_err(|e| AppError::Internal(format!("passkey registration could not start: {e}")))?;
    // Sign-in asks the device "which passkeys do you hold for this site?", so
    // the passkey has to be stored on the device (discoverable). The library
    // leaves that optional; ask for it explicitly.
    let mut options = to_json(&options)?;
    if let Some(public_key) = options.get_mut("publicKey").and_then(|v| v.as_object_mut()) {
        let selection = public_key
            .entry("authenticatorSelection")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(selection) = selection.as_object_mut() {
            selection.insert("residentKey".to_owned(), serde_json::json!("required"));
            selection.insert("requireResidentKey".to_owned(), serde_json::json!(true));
            selection.insert("userVerification".to_owned(), serde_json::json!("required"));
        }
    }
    let challenge_id = save_challenge(
        &state.db,
        "register",
        Some(user.id),
        &rp_id,
        to_json(&registration)?,
    )
    .await?;
    Ok(Json(Started { challenge_id, options }))
}

#[derive(Deserialize)]
struct RegisterFinish {
    challenge_id: Uuid,
    #[serde(default)]
    name: String,
    credential: RegisterPublicKeyCredential,
}

/// `POST /api/v1/auth/passkeys/register/finish`
async fn register_finish(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    user: AuthUser,
    headers: HeaderMap,
    Json(body): Json<RegisterFinish>,
) -> Result<Json<PasskeyView>, AppError> {
    require_browser_session(&user)?;
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    let (webauthn, rp_id) = site(&headers)?;
    let name: String = body.name.chars().filter(|c| !c.is_control()).take(100).collect();
    let name = name.trim();
    let name = if name.is_empty() { "Passkey" } else { name };

    let saved = take_challenge(&state.db, body.challenge_id, "register", Some(user.id), &rp_id).await?;
    let registration: PasskeyRegistration =
        serde_json::from_value(saved).map_err(|e| AppError::Internal(e.to_string()))?;
    let passkey = webauthn
        .finish_passkey_registration(&body.credential, &registration)
        .map_err(|e| {
            tracing::warn!(account_id = %user.id, error = %e, "passkey registration rejected");
            rejected()
        })?;

    let view = sqlx::query_as::<_, PasskeyView>(
        "INSERT INTO account_passkeys (id, account_id, credential_id, rp_id, name, passkey) \
         SELECT $1, $2, $3, $4, $5, $6 \
         WHERE (SELECT COUNT(*) FROM account_passkeys WHERE account_id = $2) < $7 \
         RETURNING id, name, rp_id, created_at, last_used_at",
    )
    .bind(Uuid::new_v4())
    .bind(user.id)
    .bind(passkey.cred_id().as_ref())
    .bind(&rp_id)
    .bind(name)
    .bind(to_json(&passkey)?)
    .bind(MAX_PASSKEYS)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err) if db_err.constraint().is_some() => {
            AppError::Conflict("this passkey is already registered".to_owned())
        }
        _ => AppError::Database(e),
    })?
    .ok_or_else(|| AppError::BadRequest("you have reached the passkey limit".to_owned()))?;

    let client_ip = super::auth::extract_client_ip(&headers, peer_addr);
    audit::log_action(
        &state.db,
        Some(user.id),
        "passkey_added",
        Some("account"),
        Some(user.id),
        Some(serde_json::json!({ "name": view.name, "address": view.rp_id })),
        Some(&client_ip),
        None,
    )
    .await;
    Ok(Json(view))
}

/// `DELETE /api/v1/auth/passkeys/{id}`
async fn remove(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    require_browser_session(&user)?;
    let removed: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM account_passkeys WHERE id = $1 AND account_id = $2 RETURNING name, rp_id",
    )
    .bind(id)
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?;
    let Some((name, rp_id)) = removed else {
        return Err(AppError::NotFound);
    };
    let client_ip = super::auth::extract_client_ip(&headers, peer_addr);
    audit::log_action(
        &state.db,
        Some(user.id),
        "passkey_removed",
        Some("account"),
        Some(user.id),
        Some(serde_json::json!({ "name": name, "address": rp_id })),
        Some(&client_ip),
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Not signed in: sign in with a passkey
// ---------------------------------------------------------------------------

/// `POST /api/v1/auth/passkey/start`
async fn login_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Started<RequestChallengeResponse>>, AppError> {
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    let (webauthn, rp_id) = site(&headers)?;
    let (options, authentication) = webauthn
        .start_discoverable_authentication()
        .map_err(|e| AppError::Internal(format!("passkey sign-in could not start: {e}")))?;
    let challenge_id =
        save_challenge(&state.db, "login", None, &rp_id, to_json(&authentication)?).await?;
    Ok(Json(Started { challenge_id, options }))
}

#[derive(Deserialize)]
struct LoginFinish {
    challenge_id: Uuid,
    credential: PublicKeyCredential,
}

/// `POST /api/v1/auth/passkey/finish`
async fn login_finish(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginFinish>,
) -> Result<(HeaderMap, Json<LoginResponse>), AppError> {
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    let (webauthn, rp_id) = site(&headers)?;
    let client_ip = super::auth::extract_client_ip(&headers, peer_addr);

    let saved = take_challenge(&state.db, body.challenge_id, "login", None, &rp_id).await?;
    let authentication: DiscoverableAuthentication =
        serde_json::from_value(saved).map_err(|e| AppError::Internal(e.to_string()))?;

    // The passkey names its owner; an unknown or removed one is simply refused.
    let (account_id, _) = webauthn
        .identify_discoverable_authentication(&body.credential)
        .map_err(|_| AppError::Unauthorized)?;
    let mut passkeys = stored_passkeys(&state.db, account_id, &rp_id).await?;
    if passkeys.is_empty() {
        return Err(AppError::Unauthorized);
    }
    let keys: Vec<DiscoverableKey> = passkeys.iter().map(|(_, p)| p.into()).collect();
    let result = match webauthn.finish_discoverable_authentication(&body.credential, authentication, &keys) {
        Ok(result) => result,
        Err(e) => {
            tracing::warn!(%account_id, error = %e, "passkey sign-in rejected");
            audit::log_action(
                &state.db,
                Some(account_id),
                "login_failed",
                Some("account"),
                Some(account_id),
                Some(serde_json::json!({ "method": "passkey" })),
                Some(&client_ip),
                None,
            )
            .await;
            return Err(AppError::Unauthorized);
        }
    };

    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(&state.db)
            .await?
            .ok_or(AppError::Unauthorized)?;
    // Same answer as an unknown passkey, so the status is not disclosed.
    if account.status != "active" {
        return Err(AppError::Unauthorized);
    }

    // Keep the stored copy in step (use counter, backup state) and note the use.
    for (id, passkey) in &mut passkeys {
        if passkey.cred_id() == result.cred_id() {
            passkey.update_credential(&result);
            sqlx::query("UPDATE account_passkeys SET passkey = $2, last_used_at = NOW() WHERE id = $1")
                .bind(*id)
                .bind(to_json(&*passkey)?)
                .execute(&state.db)
                .await?;
        }
    }
    super::auth::start_session(&state, &account, &client_ip, &headers, "passkey").await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn origin(value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("origin", HeaderValue::from_static(value));
        headers
    }

    #[test]
    fn passkeys_belong_to_the_host_name_of_the_page() {
        let (_, rp_id) = site(&origin("https://Panel.Example.com:3083")).unwrap();
        assert_eq!(rp_id, "panel.example.com");
        let (_, rp_id) = site(&origin("https://panel.example.com")).unwrap();
        assert_eq!(rp_id, "panel.example.com");
        assert!(site(&origin("http://localhost:5173")).is_ok());
    }

    #[test]
    fn ip_addresses_and_plain_http_cannot_hold_passkeys() {
        for bad in [
            "https://203.0.113.9:3083",
            "https://[2001:db8::1]",
            "http://panel.example.com",
            "null",
        ] {
            assert!(site(&origin(bad)).is_err(), "{bad}");
        }
        assert!(site(&HeaderMap::new()).is_err());
    }

    #[test]
    fn api_keys_cannot_manage_passkeys() {
        let mut user = AuthUser {
            id: Uuid::new_v4(),
            email: "a@example.com".to_owned(),
            role: "admin".to_owned(),
            is_api_key: true,
            api_key_id: Some(Uuid::new_v4()),
            api_permissions: None,
        };
        assert!(require_browser_session(&user).is_err());
        user.is_api_key = false;
        assert!(require_browser_session(&user).is_ok());
    }
}
