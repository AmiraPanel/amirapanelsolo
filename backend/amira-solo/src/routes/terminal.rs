use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::terminal::TerminalSession;
use crate::models::AuthUser;
use crate::services::terminal;
use crate::state::AppState;

#[derive(Clone)]
struct ProxyParams {
    host: String,
    cert: String,
    key: String,
}

fn validate_proxy_hostname(host: &str) -> Result<(), AppError> {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(AppError::Validation(
            "Panel hostname is invalid for terminal proxy URLs".to_owned(),
        ));
    }
    Ok(())
}

/// Resolve the certificate actually provisioned for the panel hostname. This
/// prefers the renewable certificate tree over the install-time self-signed
/// fallback, fixing stale certificate use by code-server proxy listeners.
async fn proxy_params(state: &AppState) -> Result<ProxyParams, AppError> {
    let panel_hostname = crate::services::settings::get_panel_hostname(&state.db).await;
    validate_proxy_hostname(&panel_hostname)?;
    let terminal = state
        .config
        .terminal
        .as_ref()
        .ok_or_else(|| AppError::Internal("Terminal configuration not set".to_owned()))?;
    let host = terminal
        .code_server_domain
        .clone()
        .unwrap_or_else(|| panel_hostname.clone());
    validate_proxy_hostname(&host)?;

    match (&terminal.proxy_ssl_cert, &terminal.proxy_ssl_key) {
        (Some(cert), Some(key)) => {
            return Ok(ProxyParams {
                host,
                cert: cert.clone(),
                key: key.clone(),
            });
        }
        (None, None) => {}
        _ => {
            return Err(AppError::Validation(
                "Both proxy_ssl_cert and proxy_ssl_key must be configured".to_owned(),
            ));
        }
    }

    // Backward-compatible alias used by older Solo configuration files.
    if let (Some(cert), Some(key)) = (
        terminal.code_server_cert.as_ref(),
        terminal.code_server_cert_key.as_ref(),
    ) {
        return Ok(ProxyParams {
            host,
            cert: cert.clone(),
            key: key.clone(),
        });
    }

    if let Some(ssl) = state.config.ssl.as_ref() {
        let cert = format!(
            "{}/{host}/fullchain.pem",
            ssl.cert_base_dir.trim_end_matches('/')
        );
        let key = format!(
            "{}/{host}/privkey.pem",
            ssl.cert_base_dir.trim_end_matches('/')
        );
        if tokio::fs::try_exists(&cert).await.unwrap_or(false)
            && tokio::fs::try_exists(&key).await.unwrap_or(false)
        {
            return Ok(ProxyParams { host, cert, key });
        }
    }

    // The fallback certificate is generated for the panel host, so it must not
    // be used for a separately configured code-server hostname.
    if host == panel_hostname {
        let cert = "/opt/amira-solo/ssl/panel.crt";
        let key = "/opt/amira-solo/ssl/panel.key";
        if tokio::fs::try_exists(cert).await.unwrap_or(false)
            && tokio::fs::try_exists(key).await.unwrap_or(false)
        {
            return Ok(ProxyParams {
                host,
                cert: cert.to_owned(),
                key: key.to_owned(),
            });
        }
    }

    Err(AppError::Validation(
        "No matching TLS certificate is available for terminal session proxies".to_owned(),
    ))
}

async fn setup_proxy_or_terminate(
    state: &AppState,
    session: &TerminalSession,
    account_id: Uuid,
    params: &ProxyParams,
) -> Result<(), AppError> {
    if let Err(error) = terminal::setup_session_proxy(
        session.port,
        &session.session_token,
        &params.host,
        &params.cert,
        &params.key,
        &session.session_type,
    )
    .await
    {
        if let Err(cleanup_error) = terminal::kill_session(&state.db, session.id, account_id).await
        {
            tracing::error!(session_id = %session.id, %cleanup_error, "Failed to terminate session after proxy setup failure");
        }
        return Err(error);
    }
    Ok(())
}

/// Serialize a session and append connectivity metadata so the frontend
/// can build correct URLs. Includes `proxy_ssl` flag so the frontend knows
/// whether to use https:// for terminal/code-server URLs.
fn session_with_extras(
    session: &TerminalSession,
    state: &AppState,
    params: &ProxyParams,
) -> Result<serde_json::Value, AppError> {
    let server_ip = state
        .config
        .dns
        .as_ref()
        .map(|d| d.server_ipv4.as_str())
        .unwrap_or("127.0.0.1");

    let mut value = serde_json::to_value(session)
        .map_err(|e| AppError::Internal(format!("serialization error: {e}")))?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert(
            "server_ip".to_owned(),
            serde_json::Value::String(server_ip.to_owned()),
        );
        obj.insert("proxy_ssl".to_owned(), serde_json::Value::Bool(true));
        obj.insert(
            "proxy_host".to_owned(),
            serde_json::Value::String(params.host.clone()),
        );
        if crate::services::webserver::is_miraserve() {
            // MiraServe variant: both kinds are under the panel's own
            // address, at this path (no extra port).
            let folder = if session.session_type == "codeserver" { "code" } else { "terminal" };
            obj.insert("proxy_path".to_owned(), serde_json::Value::String(format!("/{folder}/{}/{}", session.port, session.session_token)));
        } else if session.session_type == "codeserver" {
            // code-server has its own server on port+1000; ttyd is a sandboxed
            // location in the panel vhost (services::terminal).
            let proxy_port = session.port.checked_add(1000).ok_or_else(|| {
                AppError::Internal("Terminal proxy port is out of range".to_owned())
            })?;
            obj.insert("proxy_port".to_owned(), serde_json::json!(proxy_port));
        }
    }
    Ok(value)
}

/// Terminals and code editors are shells on the server: browser sessions only.
///
/// An API key (even a `manage` one) cannot list sessions, read their
/// `session_token` — the only secret in front of the ttyd / code-server
/// proxy — or open a shell. OAuth (MCP) tokens never reach these routes (the
/// auth middleware only accepts them at /api/v1/mcp).
fn require_browser_session(user: &AuthUser) -> Result<(), AppError> {
    if user.is_api_key {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

/// GET /api/v1/terminal/sessions — list active sessions for current user
pub async fn list_sessions(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<serde_json::Value>>, AppError> {
    require_browser_session(&user)?;
    let sessions = terminal::list_sessions(&state.db, user.id).await?;
    let params = proxy_params(&state).await?;
    let values: Vec<serde_json::Value> = sessions
        .iter()
        .map(|s| session_with_extras(s, &state, &params))
        .collect::<Result<_, _>>()?;
    Ok(Json(values))
}

/// POST /api/v1/terminal/sessions — create a new terminal session
pub async fn create_terminal(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_browser_session(&user)?;
    let config = state
        .config
        .terminal
        .as_ref()
        .ok_or_else(|| AppError::Internal("Terminal configuration not set".to_owned()))?;

    let params = proxy_params(&state).await?;
    let session = terminal::create_terminal_session(&state.db, user.id, config).await?;
    setup_proxy_or_terminate(&state, &session, user.id, &params).await?;
    Ok(Json(session_with_extras(&session, &state, &params)?))
}

/// POST /api/v1/terminal/codeserver — create a new code-server session
pub async fn create_codeserver(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_browser_session(&user)?;
    crate::services::webserver::require_nginx("code_server")?;
    let config = state
        .config
        .terminal
        .as_ref()
        .ok_or_else(|| AppError::Internal("Terminal configuration not set".to_owned()))?;

    let params = proxy_params(&state).await?;
    let session = terminal::create_codeserver_session(&state.db, user.id, config).await?;
    setup_proxy_or_terminate(&state, &session, user.id, &params).await?;
    Ok(Json(session_with_extras(&session, &state, &params)?))
}

/// POST /api/v1/terminal/codeserver/ensure — get or create a code-server session
pub async fn ensure_codeserver(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_browser_session(&user)?;
    // Like `create_codeserver`: not offered under MiraServe.
    crate::services::webserver::require_nginx("code_server")?;
    let config = state
        .config
        .terminal
        .as_ref()
        .ok_or_else(|| AppError::Internal("Terminal configuration not set".to_owned()))?;

    let params = proxy_params(&state).await?;
    let session = terminal::get_or_create_codeserver_session(&state.db, user.id, config).await?;
    setup_proxy_or_terminate(&state, &session, user.id, &params).await?;
    Ok(Json(session_with_extras(&session, &state, &params)?))
}

/// GET /api/v1/terminal/sessions/{session_id} — get session details
pub async fn get_session(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(session_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_browser_session(&user)?;
    let session = terminal::get_session(&state.db, session_id, user.id).await?;
    let params = proxy_params(&state).await?;
    Ok(Json(session_with_extras(&session, &state, &params)?))
}

/// DELETE /api/v1/terminal/sessions/{session_id} — kill a session
pub async fn kill_session(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(session_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    require_browser_session(&user)?;
    let session = terminal::kill_session(&state.db, session_id, user.id).await?;
    if let Err(error) = terminal::teardown_session_proxies(&[session.port]).await {
        tracing::error!(session_id = %session.id, %error, "Session stopped but its Nginx proxy could not be removed");
    }
    Ok(Json(serde_json::json!({ "terminated": true })))
}

/// POST /api/v1/admin/terminal/cleanup — clean up expired sessions (admin only)
pub async fn cleanup_expired(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let expired_ports = terminal::cleanup_expired_sessions(&state.db).await?;
    if let Err(error) = terminal::teardown_session_proxies(&expired_ports).await {
        tracing::error!(ports = ?expired_ports, %error, "Expired sessions stopped but their Nginx proxies could not be removed");
    }
    let count = expired_ports.len();
    Ok(Json(serde_json::json!({ "cleaned_up": count })))
}
