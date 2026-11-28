//! `POST /api/v1/oauth/approve` — user consents and an authorization code is issued.
//!
//! Requires authentication (JWT Bearer). Called by the SPA consent page when
//! the user clicks "Allow".
//!
//! Returns JSON `{ redirect_url }` so the SPA can navigate the browser via
//! `window.location.href` (fetch() silently follows 302s, breaking OAuth).

use axum::extract::State;
use axum::Json;
use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ApproveRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: Option<String>,
    pub scope: Option<String>,
    /// RFC 8707 resource indicator — accepted silently.
    #[allow(dead_code)]
    pub resource: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ApproveResponse {
    pub redirect_url: String,
}

/// Generate an authorization code and return the redirect URL for the SPA.
///
/// The code is a random 32-byte hex string. Its SHA-256 hash is stored in the
/// database with a 5-minute TTL.
pub async fn approve(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(body): Json<ApproveRequest>,
) -> Result<Json<ApproveResponse>, AppError> {
    // Consent is a person in a browser: an API key (even an admin one) must
    // not be able to mint itself a persistent, rotatable OAuth MCP credential.
    if user.is_api_key {
        return Err(AppError::Forbidden);
    }
    // Validate inputs.
    if body.code_challenge.is_empty() || body.code_challenge.len() > 128 {
        return Err(AppError::BadRequest("invalid code_challenge".into()));
    }
    if body.code_challenge_method != "S256" {
        return Err(AppError::BadRequest(
            "only S256 code_challenge_method is supported".into(),
        ));
    }
    if body.scope.as_deref().unwrap_or("mcp") != "mcp" {
        return Err(AppError::BadRequest(
            "only the mcp OAuth scope is supported".into(),
        ));
    }

    // Verify client exists and redirect_uri matches.
    let client = sqlx::query_as::<_, (Vec<String>,)>(
        "SELECT redirect_uris FROM oauth_clients WHERE client_id = $1",
    )
    .bind(&body.client_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::BadRequest("unknown client_id".into()))?;

    if !client.0.contains(&body.redirect_uri)
        || !crate::oauth::registration::is_valid_redirect_uri(&body.redirect_uri)
    {
        return Err(AppError::BadRequest(
            "redirect_uri does not match any registered URI".into(),
        ));
    }

    // Generate random authorization code (32 bytes = 64 hex chars).
    let raw_code: String = {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill(&mut bytes);
        hex_encode(&bytes)
    };
    let code_hash = sha256_hex(&raw_code);
    let expires_at = Utc::now() + chrono::Duration::minutes(5);
    let scope = body.scope.as_deref().unwrap_or("mcp");

    sqlx::query(
        "INSERT INTO oauth_authorization_codes \
         (code_hash, client_id, account_id, redirect_uri, code_challenge, code_challenge_method, scope, state, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&code_hash)
    .bind(&body.client_id)
    .bind(user.id)
    .bind(&body.redirect_uri)
    .bind(&body.code_challenge)
    .bind(&body.code_challenge_method)
    .bind(scope)
    .bind(&body.state)
    .bind(expires_at)
    .execute(&state.db)
    .await?;

    // Build the redirect URL with the authorization code.
    let sep = if body.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let mut redirect_url = format!(
        "{}{sep}code={}",
        body.redirect_uri,
        urlencoding::encode(&raw_code),
    );
    if let Some(ref s) = body.state {
        redirect_url.push_str(&format!("&state={}", urlencoding::encode(s)));
    }

    Ok(Json(ApproveResponse { redirect_url }))
}

/// Compute hex-encoded SHA-256 digest of a string.
fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex_encode(&hasher.finalize())
}

/// Encode bytes as lowercase hex.
fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[derive(Debug, Deserialize)]
pub struct ClientInfoQuery {
    pub client_id: String,
    pub redirect_uri: String,
}

#[derive(Debug, Serialize)]
pub struct ClientInfo {
    /// Self-declared at dynamic registration — shown, but not trusted alone.
    pub client_name: String,
    /// Where the authorization code will be sent; the part a user can verify.
    pub redirect_host: String,
    pub redirect_uri_registered: bool,
}

/// `GET /api/v1/oauth/client` — what the consent screen shows: the client's
/// own name and site, so a user can tell which client they are granting
/// access to their hosting account.
pub async fn client_info(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    axum::extract::Query(q): axum::extract::Query<ClientInfoQuery>,
) -> Result<Json<ClientInfo>, AppError> {
    if user.is_api_key {
        return Err(AppError::Forbidden);
    }
    let row: Option<(String, Vec<String>)> = sqlx::query_as(
        "SELECT client_name, redirect_uris FROM oauth_clients WHERE client_id = $1",
    )
    .bind(&q.client_id)
    .fetch_optional(&state.db)
    .await?;
    let (client_name, uris) = row.ok_or(AppError::NotFound)?;
    let redirect_host = reqwest::Url::parse(&q.redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    Ok(Json(ClientInfo {
        client_name: client_name.chars().take(100).collect(),
        redirect_host,
        redirect_uri_registered: uris.iter().any(|u| u == &q.redirect_uri)
            && crate::oauth::registration::is_valid_redirect_uri(&q.redirect_uri),
    }))
}
