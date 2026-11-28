//! `GET /authorize` — OAuth 2.1 Authorization Endpoint.
//!
//! Validates query parameters, verifies the client exists and the redirect_uri
//! matches, then 302-redirects to the SPA consent page at `/oauth/authorize`.

use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::sync::Arc;

use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct AuthorizeParams {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: Option<String>,
    pub scope: Option<String>,
    /// RFC 8707 resource indicator — accepted and forwarded to the SPA.
    pub resource: Option<String>,
}

/// Validate the authorization request and redirect to the SPA consent page.
///
/// Does NOT issue an authorization code — that happens in the `/approve`
/// endpoint after the user authenticates and consents.
pub async fn authorize(
    State(state): State<Arc<AppState>>,
    Query(params): Query<AuthorizeParams>,
) -> Response {
    // -----------------------------------------------------------------
    // STEP 1: Validate client and redirect_uri FIRST.
    // Per RFC 6749 §4.1.2.1, if the redirect_uri is invalid or the client
    // is unknown, we MUST NOT redirect to the supplied URI (open redirect).
    // Instead, return an error page directly.
    // -----------------------------------------------------------------
    let redirect_uris = match sqlx::query_as::<_, (Vec<String>,)>(
        "SELECT redirect_uris FROM oauth_clients WHERE client_id = $1",
    )
    .bind(&params.client_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some((uris,))) => uris,
        Ok(None) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({
                    "error": "invalid_client",
                    "error_description": "unknown client_id"
                })),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({
                    "error": "server_error",
                    "error_description": "internal error"
                })),
            )
                .into_response();
        }
    };

    // Exact match with a registered URI, and that URI must still pass the
    // registration rules (clients registered before fragments were refused).
    if !redirect_uris.contains(&params.redirect_uri)
        || !crate::oauth::registration::is_valid_redirect_uri(&params.redirect_uri)
    {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({
                "error": "invalid_request",
                "error_description": "redirect_uri does not match any registered URI"
            })),
        )
            .into_response();
    }

    // -----------------------------------------------------------------
    // STEP 2: Now that redirect_uri is validated, we can safely redirect
    // errors back to the client.
    // -----------------------------------------------------------------

    // Validate response_type.
    if params.response_type != "code" {
        return error_redirect(
            &params.redirect_uri,
            "unsupported_response_type",
            "only response_type=code is supported",
            params.state.as_deref(),
        );
    }

    // Validate PKCE method.
    if params.code_challenge_method != "S256" {
        return error_redirect(
            &params.redirect_uri,
            "invalid_request",
            "only code_challenge_method=S256 is supported",
            params.state.as_deref(),
        );
    }

    if params.code_challenge.is_empty() {
        return error_redirect(
            &params.redirect_uri,
            "invalid_request",
            "code_challenge is required",
            params.state.as_deref(),
        );
    }

    // -----------------------------------------------------------------
    // STEP 3: Validate scope.
    // -----------------------------------------------------------------
    let scope = params.scope.as_deref().unwrap_or("mcp");
    if scope != "mcp" {
        return error_redirect(
            &params.redirect_uri,
            "invalid_scope",
            "only scope=mcp is supported",
            params.state.as_deref(),
        );
    }

    // -----------------------------------------------------------------
    // STEP 4: Everything valid — redirect to SPA consent page.
    // -----------------------------------------------------------------
    let state_param = params.state.as_deref().unwrap_or("");

    let mut spa_url = format!(
        "/oauth/authorize?client_id={}&redirect_uri={}&state={}&scope={}&code_challenge={}&code_challenge_method=S256",
        urlencoding::encode(&params.client_id),
        urlencoding::encode(&params.redirect_uri),
        urlencoding::encode(state_param),
        urlencoding::encode(scope),
        urlencoding::encode(&params.code_challenge),
    );
    if let Some(ref resource) = params.resource {
        spa_url.push_str(&format!("&resource={}", urlencoding::encode(resource)));
    }

    redirect_302(&spa_url)
}

/// Build a proper 302 Found redirect (not 307 Temporary which preserves method).
///
/// OAuth 2.1 requires 302 or 303 so the browser performs a GET to the target.
fn redirect_302(location: &str) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}

/// Redirect back to the client with an OAuth error using 302 Found.
fn error_redirect(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> Response {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut url = format!(
        "{redirect_uri}{sep}error={}&error_description={}",
        urlencoding::encode(error),
        urlencoding::encode(description),
    );
    if let Some(s) = state {
        url.push_str(&format!("&state={}", urlencoding::encode(s)));
    }
    redirect_302(&url)
}
