//! Origin-side Cloudflare Access check ("Require Cloudflare Access for the
//! panel", services::cloudflare_access). Off by default; when on, every
//! panel API request must carry a valid `Cf-Access-Jwt-Assertion` for the
//! panel host's Access application — so a request that reaches the server
//! directly (by IP, the fallback port 3080, another hostname) cannot skip
//! Access. Exempt: the machine paths Access bypasses (MCP, webhooks, OAuth,
//! ACME, tracking links, health) and Amira Webmail (its own login; requests
//! for the webmail host, see `middleware::webmail_host`).

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::services::cloudflare_access as access;
use crate::state::AppState;

pub async fn enforce(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let path = req.uri().path();
    // The webmail (its API, and branding/health on the webmail host) has its
    // own login and is not part of the panel's Access application.
    // The AI Security Guard worker's API (Solo Full) is called by the local
    // worker over loopback with its own scoped token; its handlers refuse any
    // non-loopback peer and anything forwarded by nginx or the Tunnel, so it
    // is not a public machine path (never in the Access bypass list).
    if path.starts_with("/api/v1/guard-worker/")
        || crate::middleware::webmail_host::is_webmail_path(path)
        || req.extensions().get::<crate::middleware::webmail_host::WebmailHostRequest>().is_some()
    {
        return next.run(req).await;
    }
    let s = access::enforce_state(&state.db).await;
    // Machine paths (MCP, webhooks, OAuth, ...) are exempt only while the
    // panel's Access app has the bypass for them; protected without it, a
    // request reaching the server directly must carry the token too.
    if !s.enforce || (s.machine_bypass && access::is_machine_path(path)) {
        return next.run(req).await;
    }
    let verified = match s.team.as_deref() {
        Some(team) if !s.panel_auds.is_empty() => {
            access::verify_request(&state.http_client, req.headers(), team, &s.panel_auds).await
        }
        _ => Err(format!(
            "enforcement is on but the panel host has no Cloudflare Access application or team domain (turn it off with: {})",
            access::RECOVERY_COMMAND
        )),
    };
    match verified {
        Ok(_) => next.run(req).await,
        Err(reason) => {
            tracing::warn!(
                path = %path,
                ip = %crate::middleware::rate_limit::extract_ip(&req),
                reason = %reason,
                "Request without a valid Cloudflare Access token refused"
            );
            (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error": "This panel only accepts requests that passed Cloudflare Access. Open it at its protected address.",
                    "code": "cf_access_required",
                })),
            )
                .into_response()
        }
    }
}
