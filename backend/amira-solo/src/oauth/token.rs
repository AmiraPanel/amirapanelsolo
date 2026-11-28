//! `POST /token` — OAuth 2.1 Token Endpoint.
//!
//! Supports two grant types:
//! - `authorization_code` — exchange a PKCE-verified code for tokens
//! - `refresh_token` — rotate a refresh token for new tokens

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Form;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

use crate::models::Claims;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    // authorization_code fields
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub code_verifier: Option<String>,
    // refresh_token fields
    pub refresh_token: Option<String>,
    /// RFC 8707 resource indicator — accepted silently.
    #[allow(dead_code)]
    pub resource: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct OAuthError {
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_description: Option<String>,
}

/// Handle token requests (form-encoded per OAuth spec).
pub async fn token(State(state): State<Arc<AppState>>, Form(body): Form<TokenRequest>) -> Response {
    match body.grant_type.as_str() {
        "authorization_code" => authorization_code_grant(&state, &body).await,
        "refresh_token" => refresh_token_grant(&state, &body).await,
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            Some("only authorization_code and refresh_token are supported"),
        ),
    }
}

/// Exchange an authorization code for an access token + refresh token.
async fn authorization_code_grant(state: &AppState, body: &TokenRequest) -> Response {
    let code = match &body.code {
        Some(c) if !c.is_empty() => c,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("code is required"),
            )
        }
    };
    let redirect_uri = match &body.redirect_uri {
        Some(r) if !r.is_empty() => r,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("redirect_uri is required"),
            )
        }
    };
    let client_id = match &body.client_id {
        Some(c) if !c.is_empty() => c,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("client_id is required"),
            )
        }
    };
    let code_verifier = match &body.code_verifier {
        Some(v) if !v.is_empty() => v,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("code_verifier is required"),
            )
        }
    };

    let code_hash = sha256_hex(code);

    // Start a transaction to atomically mark the code as used.
    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };

    // Atomically consume the authorization code — DELETE guarantees single use.
    // Any concurrent request for the same code will find nothing to delete.
    let row = sqlx::query_as::<_, AuthCodeRow>(
        "DELETE FROM oauth_authorization_codes WHERE code_hash = $1 AND NOT used \
         RETURNING client_id, account_id, redirect_uri, code_challenge, code_challenge_method, expires_at",
    )
    .bind(&code_hash)
    .fetch_optional(&mut *tx)
    .await;

    let row = match row {
        Ok(Some(r)) => r,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("invalid, expired, or already used code"),
            )
        }
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };

    // From here on the code row has been deleted inside `tx`. Every path that
    // rejects the exchange MUST commit that deletion before returning (a
    // roll back would restore the code): a code presented once is spent,
    // valid or not. Only genuine server errors roll back, so a transient
    // failure does not destroy a code the client can still use.
    if row.expires_at < Utc::now() {
        let _ = tx.commit().await;
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("code expired"),
        );
    }

    if row.client_id != *client_id {
        let _ = tx.commit().await;
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("client_id mismatch"),
        );
    }

    if row.redirect_uri != *redirect_uri {
        let _ = tx.commit().await;
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("redirect_uri mismatch"),
        );
    }

    // PKCE verification: base64url(SHA256(code_verifier)) == stored code_challenge.
    if !verify_pkce_s256(code_verifier, &row.code_challenge) {
        let _ = tx.commit().await;
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("PKCE verification failed"),
        );
    }

    // Fetch account role.
    let role_row = sqlx::query_as::<_, (String,)>(
        "SELECT role FROM accounts WHERE id = $1 AND status = 'active'",
    )
    .bind(row.account_id)
    .fetch_optional(&mut *tx)
    .await;

    let role = match role_row {
        Ok(Some((r,))) => r,
        Ok(None) => {
            // Burn the code: retrying cannot help, and it must not outlive
            // this refusal.
            let _ = tx.commit().await;
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("account not found or inactive"),
            );
        }
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };

    // OAuth access tokens are audience-bound to the MCP endpoint.
    let access_token = match issue_access_token(state, &row.account_id, &role, &row.client_id) {
        Ok(t) => t,
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };

    // Issue refresh token.
    let refresh_token =
        match issue_refresh_token(state, row.account_id, &row.client_id, &mut tx).await {
            Ok(t) => t,
            Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
        };

    if tx.commit().await.is_err() {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    }

    let resp = TokenResponse {
        access_token,
        token_type: "Bearer".into(),
        expires_in: state.config.jwt.access_token_expiry,
        refresh_token: Some(refresh_token),
    };

    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        axum::Json(resp),
    )
        .into_response()
}

/// Refresh an access token using a refresh token.
async fn refresh_token_grant(state: &AppState, body: &TokenRequest) -> Response {
    let raw_token = match &body.refresh_token {
        Some(t) if !t.is_empty() => t,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("refresh_token is required"),
            )
        }
    };
    let client_id = match &body.client_id {
        Some(id) if !id.is_empty() => id,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("client_id is required"),
            )
        }
    };

    let token_hash = sha256_hex(raw_token);

    let mut tx = match state.db.begin().await {
        Ok(tx) => tx,
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };

    // OAuth and panel refresh credentials are disjoint. Atomically consume
    // only an OAuth token and preserve its granting client binding.
    let stored = sqlx::query_as::<_, RefreshTokenRow>(
        "DELETE FROM refresh_tokens WHERE token_hash = $1 AND token_kind = 'oauth' \
         RETURNING account_id, expires_at, oauth_client_id, created_at",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await;

    let stored = match stored {
        Ok(Some(r)) => r,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("invalid refresh token"),
            )
        }
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };

    if stored.expires_at < Utc::now() {
        let _ = tx.commit().await;
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("refresh token expired"),
        );
    }

    if stored.oauth_client_id.as_deref() != Some(client_id.as_str()) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Some("refresh token was not issued to this client"),
        );
    }

    // Fetch role.
    let role_row = sqlx::query_as::<_, (String, Option<chrono::DateTime<chrono::Utc>>)>(
        "SELECT role, password_changed_at FROM accounts WHERE id = $1 AND status = 'active'",
    )
    .bind(stored.account_id)
    .fetch_optional(&mut *tx)
    .await;

    let role = match role_row {
        // A grant from before the last password or sign-in email change is
        // dead even if a revocation missed it (the token is consumed).
        Ok(Some((_, changed)))
            if crate::routes::auth::refresh_token_predates_change(stored.created_at, changed) =>
        {
            let _ = tx.commit().await;
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("refresh token predates a password change"),
            );
        }
        Ok(Some((r, _))) => r,
        Ok(None) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                Some("account not found or inactive"),
            )
        }
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };

    let access_token = match issue_access_token(state, &stored.account_id, &role, client_id) {
        Ok(t) => t,
        Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };

    let refresh_token =
        match issue_refresh_token(state, stored.account_id, client_id, &mut tx).await {
            Ok(t) => t,
            Err(_) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
        };

    if tx.commit().await.is_err() {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    }

    let resp = TokenResponse {
        access_token,
        token_type: "Bearer".into(),
        expires_in: state.config.jwt.access_token_expiry,
        refresh_token: Some(refresh_token),
    };

    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        axum::Json(resp),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Verify a PKCE `S256` code verifier against the stored code challenge.
///
/// `code_challenge = base64url_nopad(SHA256(code_verifier))` (RFC 7636 §4.6).
/// Pure function so it can be unit-tested without a database.
fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(hasher.finalize());
    // Both sides are hashes of attacker-supplied input, not secrets, so a
    // plain comparison is adequate; the length check keeps it cheap.
    computed.len() == code_challenge.len() && computed == code_challenge
}

#[derive(Debug, sqlx::FromRow)]
struct AuthCodeRow {
    client_id: String,
    account_id: Uuid,
    redirect_uri: String,
    code_challenge: String,
    #[allow(dead_code)]
    code_challenge_method: String,
    expires_at: chrono::DateTime<Utc>,
}

#[derive(Debug, sqlx::FromRow)]
struct RefreshTokenRow {
    account_id: Uuid,
    expires_at: chrono::DateTime<Utc>,
    oauth_client_id: Option<String>,
    created_at: chrono::DateTime<Utc>,
}

/// Issue an OAuth JWT that cannot be used as a normal panel session.
fn issue_access_token(
    state: &AppState,
    account_id: &Uuid,
    role: &str,
    client_id: &str,
) -> Result<String, String> {
    let now = Utc::now().timestamp() as usize;
    let exp = now + state.config.jwt.access_token_expiry as usize;

    let claims = Claims {
        sub: account_id.to_string(),
        role: role.to_owned(),
        iat: now,
        exp,
        token_use: Some("oauth".to_owned()),
        client_id: Some(client_id.to_owned()),
        scope: Some("mcp".to_owned()),
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(state.config.jwt.secret.as_bytes()),
    )
    .map_err(|e| format!("JWT encoding failed: {e}"))
}

/// Issue a refresh token and store its SHA-256 hash in `refresh_tokens`.
async fn issue_refresh_token(
    state: &AppState,
    account_id: Uuid,
    client_id: &str,
    tx: &mut sqlx::PgConnection,
) -> Result<String, String> {
    // 32 random bytes = 256 bits of entropy (matching auth code strength).
    let raw_token = {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill(&mut bytes);
        hex_encode(&bytes)
    };
    let token_hash = sha256_hex(&raw_token);
    let expires_at =
        Utc::now() + chrono::Duration::seconds(state.config.jwt.refresh_token_expiry as i64);

    sqlx::query(
        "INSERT INTO refresh_tokens (id, account_id, token_hash, expires_at, user_agent, ip_address, last_active_at, token_kind, oauth_client_id) \
         VALUES ($1, $2, $3, $4, $5, $6, NOW(), 'oauth', $7)",
    )
    .bind(Uuid::new_v4())
    .bind(account_id)
    .bind(&token_hash)
    .bind(expires_at)
    .bind("OAuth Client")
    .bind::<Option<&str>>(None)
    .bind(client_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("DB error: {e}"))?;

    Ok(raw_token)
}

/// Build an OAuth error response (JSON, per RFC 6749 section 5.2).
fn oauth_error(status: StatusCode, error: &str, description: Option<&str>) -> Response {
    let body = OAuthError {
        error: error.into(),
        error_description: description.map(String::from),
    };
    (status, axum::Json(body)).into_response()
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

/// Compute hex-encoded SHA-256 digest.
fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex_encode(&hasher.finalize())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7636 Appendix B worked example.
    #[test]
    fn pkce_s256_rfc7636_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verify_pkce_s256(verifier, challenge));
    }

    #[test]
    fn pkce_s256_rejects_wrong_verifier() {
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(!verify_pkce_s256("not-the-verifier", challenge));
        assert!(!verify_pkce_s256("", challenge));
        // A plain (non-S256) challenge must never be accepted by the S256 path.
        assert!(!verify_pkce_s256(challenge, challenge));
    }

    #[test]
    fn pkce_s256_rejects_padded_or_standard_base64() {
        // base64 *with* padding or the standard (+/) alphabet must not match:
        // the challenge is defined as base64url without padding.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert!(!verify_pkce_s256(
            verifier,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM="
        ));
    }
}
