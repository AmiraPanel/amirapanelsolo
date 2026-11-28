//! OAuth 2.1 authorization server for Claude.ai Connectors (MCP remote auth).
//!
//! Implements:
//! - RFC 8414 — Authorization Server Metadata
//! - RFC 9728 — Protected Resource Metadata
//! - RFC 7591 — Dynamic Client Registration
//! - RFC 7636 — PKCE (S256 only)
//! - Authorization Code Grant with refresh token rotation

pub mod approve;
pub mod authorize;
pub mod metadata;
pub mod registration;
pub mod resource_metadata;
pub mod token;

use axum::Router;
use std::sync::Arc;

use crate::state::AppState;

/// Public OAuth routes (no auth required) — mounted at the router root.
///
/// - `GET  /.well-known/oauth-authorization-server`
/// - `GET  /.well-known/oauth-protected-resource`
/// - `POST /register`  (stricter rate limit: 5/min per IP)
/// - `GET  /authorize`
/// - `POST /token`
pub fn public_routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    use axum::routing::{get, post};

    // Registration endpoint has a stricter rate limit (5 req/min per IP).
    let register = Router::new()
        .route("/register", post(registration::register_client))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::rate_limit::registration_rate_limit,
        ));

    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(metadata::oauth_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(resource_metadata::resource_metadata),
        )
        .merge(register)
        .route("/authorize", get(authorize::authorize))
        .route("/token", post(token::token))
        .layer(axum::middleware::from_fn_with_state(
            state,
            crate::middleware::rate_limit::api_rate_limit,
        ))
}

/// Protected OAuth routes (auth required) — mounted under `/api/v1/oauth`.
///
/// - `POST /approve`
/// - `GET /client?client_id=&redirect_uri=` (consent screen details)
pub fn protected_routes() -> Router<Arc<AppState>> {
    use axum::routing::post;

    Router::new()
        .route("/approve", post(approve::approve))
        .route("/client", axum::routing::get(approve::client_info))
}
