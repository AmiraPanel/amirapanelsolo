//! `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};

use crate::state::AppState;

/// Return OAuth 2.1 Authorization Server Metadata.
///
/// Derives all endpoint URLs from the validated `Host` header so the response
/// is correct regardless of the port the panel is accessed on. The Host header
/// is validated against the DB-stored hostname to prevent header injection.
/// Scheme is always `https` — the panel requires TLS.
pub async fn oauth_metadata(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Json<Value> {
    let host =
        crate::services::settings::get_validated_host(&headers, &state.cached_hostname, &state.db)
            .await;

    let issuer = format!("https://{host}");

    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "registration_endpoint": format!("{issuer}/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["mcp"],
    }))
}
