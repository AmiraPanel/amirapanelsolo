//! `GET /.well-known/oauth-protected-resource` — RFC 9728 Protected Resource Metadata.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};

use crate::state::AppState;

/// Return Protected Resource Metadata per RFC 9728.
///
/// Tells OAuth clients (e.g. Claude.ai) where the authorization server lives
/// and what scopes / bearer methods the MCP resource supports. The Host header
/// is validated against the DB-stored hostname to prevent header injection.
/// Scheme is always `https` — the panel requires TLS.
pub async fn resource_metadata(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Json<Value> {
    let host =
        crate::services::settings::get_validated_host(&headers, &state.cached_hostname, &state.db)
            .await;

    let issuer = format!("https://{host}");

    Json(json!({
        "resource": format!("{issuer}/api/v1/mcp"),
        "authorization_servers": [issuer],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
    }))
}
