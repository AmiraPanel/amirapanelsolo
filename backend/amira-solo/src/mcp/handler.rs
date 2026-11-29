//! MCP JSON-RPC handler — Streamable HTTP transport (2025-03-26).
//!
//! Three HTTP methods on `/api/v1/mcp`:
//! - POST: JSON-RPC requests + notifications
//! - GET:  405 Method Not Allowed (no server-initiated messages)
//! - DELETE: session teardown → 204

use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::Path;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::AuthUser;
use crate::state::AppState;

use super::protocol::*;
use super::tools;

// ── Header name constants ────────────────────────────────────────────

const MCP_SESSION_ID: &str = "mcp-session-id";
const MAX_SESSIONS_PER_ACCOUNT: usize = 20;

// ── POST /mcp ────────────────────────────────────────────────────────

pub async fn mcp_post_handler(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Validate Accept header — must include application/json.
    if let Some(accept) = headers.get("accept").and_then(|v| v.to_str().ok()) {
        if !accept.contains("application/json") && !accept.contains("*/*") {
            let resp = JsonRpcResponse::error(
                None,
                INVALID_REQUEST,
                "Accept header must include application/json".to_owned(),
            );
            return (StatusCode::NOT_ACCEPTABLE, Json(resp)).into_response();
        }
    }

    // Parse the body as JSON-RPC — use PARSE_ERROR (-32700) for malformed JSON.
    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            let resp = JsonRpcResponse::error(None, PARSE_ERROR, format!("invalid JSON: {e}"));
            return (StatusCode::OK, Json(resp)).into_response();
        }
    };

    if req.jsonrpc != "2.0" {
        let resp = JsonRpcResponse::error(
            req.id.clone(),
            INVALID_REQUEST,
            "jsonrpc must be \"2.0\"".to_owned(),
        );
        return (StatusCode::OK, Json(resp)).into_response();
    }

    // Check if this is a notification (no `id` field).
    let is_notification = req.id.is_none();

    match req.method.as_str() {
        // ── initialize ───────────────────────────────────────────
        "initialize" => {
            // initialize is a request, not a notification — must have id.
            if req.id.is_none() {
                let resp = JsonRpcResponse::error(
                    None,
                    INVALID_REQUEST,
                    "initialize must include an id field".to_owned(),
                );
                return (StatusCode::OK, Json(resp)).into_response();
            }

            // At most MAX_SESSIONS_PER_ACCOUNT per account (memory bound): the
            // least recently used session gives way instead of refusing the new
            // connection ("Too many active sessions" locked owners with several
            // devices out of MCP for a day).
            let (session_id, evicted) =
                state.mcp_sessions.create_session_evicting(user.id, MAX_SESSIONS_PER_ACCOUNT);
            if evicted > 0 {
                tracing::info!(account_id = %user.id, evicted, "MCP session limit reached; least recently used session(s) ended");
            }

            let result = InitializeResult {
                protocol_version: "2025-03-26".to_owned(),
                capabilities: ServerCapabilities {
                    tools: ToolsCapability {
                        list_changed: false,
                    },
                },
                server_info: ServerInfo {
                    name: "amira-solo".to_owned(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                },
                instructions: Some(crate::services::playbooks::MCP_INSTRUCTIONS.to_owned()),
            };

            let resp = JsonRpcResponse::success(req.id, serde_json::to_value(&result).unwrap());

            (StatusCode::OK, [(MCP_SESSION_ID, session_id)], Json(resp)).into_response()
        }

        // ── ping ─────────────────────────────────────────────────
        "ping" => {
            // Validate session even for ping.
            if let Err(r) = require_owned_session(&headers, &state, &user) {
                return r;
            }
            let resp = JsonRpcResponse::success(req.id, serde_json::json!({}));
            with_session_header(&headers, resp)
        }

        // ── notifications/* ──────────────────────────────────────
        _ if is_notification => {
            // Validate session for notifications too (if header present).
            if headers.get(MCP_SESSION_ID).is_some() {
                if let Err(r) = require_owned_session(&headers, &state, &user) {
                    return r;
                }
            }
            // Notifications have no id → return 202 Accepted with empty body.
            let mut response = StatusCode::ACCEPTED.into_response();
            if let Some(sid) = headers.get(MCP_SESSION_ID).and_then(|v| v.to_str().ok()) {
                if let Ok(val) = sid.parse::<axum::http::HeaderValue>() {
                    response.headers_mut().insert(MCP_SESSION_ID, val);
                }
            }
            response
        }

        // ── tools/list ───────────────────────────────────────────
        "tools/list" => {
            // Validate session AND verify ownership.
            if let Err(r) = require_owned_session(&headers, &state, &user) {
                return r;
            }
            let limits = state.cached_license_limits.read().await.clone();
            let mut listed = tools::licensed_tool_definitions(&limits);
            // Server-level tools are refused to API keys without the admin
            // scope; do not advertise them either.
            if !tools::acts_as_admin(&user) {
                listed.retain(|t| !tools::requires_admin(&t.name));
            }
            let result = ToolsListResult { tools: listed };
            let resp = JsonRpcResponse::success(req.id, serde_json::to_value(&result).unwrap());
            with_session_header(&headers, resp)
        }

        // ── tools/call ───────────────────────────────────────────
        "tools/call" => {
            // Validate session AND verify ownership.
            if let Err(r) = require_owned_session(&headers, &state, &user) {
                return r;
            }
            let id = req.id.clone();
            let client = ClientInfo {
                ip: crate::services::real_ip::client_ip_behind_proxy(&headers),
                user_agent: headers
                    .get(axum::http::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.chars().take(500).collect()),
            };
            let resp = handle_tools_call(id, &req, &user, &state, &client).await;
            with_session_header(&headers, resp)
        }

        // ── unknown method ───────────────────────────────────────
        _ => {
            if is_notification {
                // Unknown notification — still 202.
                StatusCode::ACCEPTED.into_response()
            } else {
                let resp = JsonRpcResponse::error(
                    req.id,
                    METHOD_NOT_FOUND,
                    format!("unknown method: {}", req.method),
                );
                with_session_header(&headers, resp)
            }
        }
    }
}

// ── GET /mcp → 405 ──────────────────────────────────────────────────

pub async fn mcp_get_handler() -> Response {
    // Include Allow header per RFC 9110 §15.5.6.
    (StatusCode::METHOD_NOT_ALLOWED, [("allow", "POST, DELETE")]).into_response()
}

// ── DELETE /mcp → 204 ───────────────────────────────────────────────

pub async fn mcp_delete_handler(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    // Verify session ownership before removal.
    if let Some(sid) = headers.get(MCP_SESSION_ID).and_then(|v| v.to_str().ok()) {
        if let Some(session_account_id) = state.mcp_sessions.validate(sid) {
            if session_account_id == user.id {
                state.mcp_sessions.remove(sid);
            }
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

// ── helpers ──────────────────────────────────────────────────────────

/// Validate that the request has a valid Mcp-Session-Id header AND that the
/// session belongs to the authenticated user. Returns Err(Response) on failure.
fn require_owned_session(
    headers: &HeaderMap,
    state: &Arc<AppState>,
    user: &AuthUser,
) -> Result<(), Response> {
    let sid = match headers.get(MCP_SESSION_ID).and_then(|v| v.to_str().ok()) {
        Some(s) => s,
        None => {
            let resp = JsonRpcResponse::error(
                None,
                INVALID_REQUEST,
                "Missing Mcp-Session-Id header".to_owned(),
            );
            return Err((StatusCode::BAD_REQUEST, Json(resp)).into_response());
        }
    };

    match state.mcp_sessions.validate(sid) {
        Some(session_account_id) => {
            // Verify the session belongs to the authenticated user.
            if session_account_id != user.id {
                let resp = JsonRpcResponse::error(
                    None,
                    INVALID_REQUEST,
                    "Session does not belong to this account".to_owned(),
                );
                return Err((StatusCode::FORBIDDEN, Json(resp)).into_response());
            }
            Ok(())
        }
        None => {
            let resp = JsonRpcResponse::error(
                None,
                INVALID_REQUEST,
                "Invalid or expired session".to_owned(),
            );
            Err((StatusCode::NOT_FOUND, Json(resp)).into_response())
        }
    }
}

/// Wrap a JsonRpcResponse in an HTTP response, echoing back the session ID
/// header if present and valid UTF-8.
fn with_session_header(headers: &HeaderMap, resp: JsonRpcResponse) -> Response {
    if let Some(sid) = headers.get(MCP_SESSION_ID).and_then(|v| v.to_str().ok()) {
        (StatusCode::OK, [(MCP_SESSION_ID, sid)], Json(resp)).into_response()
    } else {
        (StatusCode::OK, Json(resp)).into_response()
    }
}

// ── tools/call dispatch (unchanged from previous implementation) ─────

/// Who called a tool, for the audit log.
struct ClientInfo {
    ip: Option<String>,
    user_agent: Option<String>,
}

/// Whether a tool call changes something and so belongs in the panel's
/// Audit Log (read-only tools are only in the MCP call log).
fn is_mutating_tool(name: &str) -> bool {
    tools::tool_permission_scope(name) != "read"
}

async fn handle_tools_call(
    id: Option<serde_json::Value>,
    req: &JsonRpcRequest,
    user: &AuthUser,
    state: &Arc<AppState>,
    client: &ClientInfo,
) -> JsonRpcResponse {
    let params: ToolsCallParams = match &req.params {
        Some(v) => match serde_json::from_value(v.clone()) {
            Ok(p) => p,
            Err(e) => {
                return JsonRpcResponse::error(id, INVALID_PARAMS, format!("invalid params: {e}"));
            }
        },
        None => {
            return JsonRpcResponse::error(
                id,
                INVALID_PARAMS,
                "params required for tools/call".to_owned(),
            );
        }
    };

    let args = params.arguments.clone().unwrap_or(serde_json::json!({}));
    let tool_name = params.name.clone();
    let domain_hint = args
        .get("domain")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());

    // Check license limits before dispatching.
    {
        let limits = state.cached_license_limits.read().await;
        if !tools::is_tool_allowed(&tool_name, &limits) {
            let feature = tools::tool_required_feature(&tool_name).unwrap_or("unknown");
            return JsonRpcResponse::success(
                id,
                serde_json::to_value(super::protocol::ToolsCallResult::error(format!(
                    "This tool requires the '{}' license feature. Upgrade at https://amirapanel.com/pricing",
                    feature
                )))
                .unwrap(),
            );
        }

        // The `max_mcp_tools` ceiling truncates `tools/list`, but a client can
        // name a tool it was never shown. Enforce the same truncation here so
        // the advertised set is the callable set.
        if !tools::is_tool_within_license_limit(&tool_name, &limits) {
            tracing::warn!(
                tool = %tool_name,
                max_mcp_tools = limits.max_mcp_tools,
                "MCP tool call rejected: beyond the license tool limit"
            );
            return JsonRpcResponse::error(
                id,
                METHOD_NOT_FOUND,
                format!(
                    "Tool '{tool_name}' is not available under the current license \
                     (max_mcp_tools = {}). It is not listed by tools/list. \
                     Upgrade at https://amirapanel.com/pricing",
                    limits.max_mcp_tools
                ),
            );
        }
    }

    let start = Instant::now();
    let result = tools::dispatch_tool(&tool_name, args, user, state).await;
    let duration_ms = start.elapsed().as_millis() as i32;

    // Log to mcp_deploy_log (fire and forget).
    let (success, error_msg, result_json) = match &result {
        Ok(r) => (true, None, serde_json::to_value(r).ok()),
        Err(e) => (false, Some(e.to_string()), None),
    };

    let api_key_id = extract_api_key_id(user, state).await;

    // Sanitize arguments AND results for logging. Tool arguments nest secrets
    // (`admin_password`, `env_vars` maps, per-service compose environments) and
    // results echo them back, so redaction has to be recursive.
    let args_log = params.arguments.clone().map(|v| redact_sensitive(&v));
    let result_json = result_json.map(|v| redact_sensitive(&v));

    // Mutating calls also go to the panel Audit Log, like the same action
    // taken in the UI, marked `via: mcp` (arguments redacted as above).
    if is_mutating_tool(&tool_name) {
        let db = state.db.clone();
        let details = serde_json::json!({
            "via": "mcp",
            "tool": tool_name,
            "domain": domain_hint,
            "success": success,
            "error": error_msg,
            "arguments": args_log,
            "api_key_id": api_key_id,
            "duration_ms": duration_ms,
        });
        let action = format!("mcp.{tool_name}");
        let account_id = user.id;
        let ip = client.ip.clone().filter(|ip| ip.parse::<std::net::IpAddr>().is_ok());
        let ua = client.user_agent.clone();
        tokio::spawn(async move {
            crate::services::audit::log_action(
                &db,
                Some(account_id),
                &action,
                Some("mcp_tool"),
                None,
                Some(details),
                ip.as_deref(),
                ua.as_deref(),
            )
            .await;
        });
    }

    let db = state.db.clone();
    let account_id = user.id;
    let tn = tool_name.clone();
    let dh = domain_hint.clone();
    tokio::spawn(async move {
        if let Err(e) = sqlx::query(
            r#"INSERT INTO mcp_deploy_log
               (account_id, api_key_id, tool_name, domain, arguments, result, success, duration_ms, error_message)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
        )
        .bind(account_id)
        .bind(api_key_id)
        .bind(&tn)
        .bind(&dh)
        .bind(&args_log)
        .bind(&result_json)
        .bind(success)
        .bind(duration_ms)
        .bind(&error_msg)
        .execute(&db)
        .await
        {
            tracing::error!(error = %e, "failed to log MCP tool call");
        }
    });

    match result {
        Ok(call_result) => {
            JsonRpcResponse::success(id, serde_json::to_value(&call_result).unwrap())
        }
        Err(e) => {
            let call_result = ToolsCallResult::error(e.to_string());
            JsonRpcResponse::success(id, serde_json::to_value(&call_result).unwrap())
        }
    }
}

// ── Log redaction ────────────────────────────────────────────────────

/// Substrings that mark a JSON key as carrying a secret. Matched
/// case-insensitively against the key name, anywhere in it — so `admin_password`,
/// `dbPassword`, `webhook_secret`, `git_token`, `api_key`, `ssh_private_key`,
/// `credentials`, and `auth_header` all match.
const SENSITIVE_KEY_FRAGMENTS: &[&str] = &["pass", "secret", "token", "key", "credential", "auth"];

/// Keys whose value carries a secret inside a longer text (the legacy
/// webhook URL ends in the webhook secret): redacted whole.
const SENSITIVE_KEYS: &[&str] = &["legacy_webhook_url"];

/// Keys whose value is an environment map/list: the *values* are redacted while
/// the variable names are kept, which is what makes a deploy log still useful.
const ENVIRONMENT_KEYS: &[&str] = &["env_vars", "env", "environment"];

/// Placeholder written in place of any redacted value.
const REDACTED: &str = "[REDACTED]";

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_FRAGMENTS
        .iter()
        .any(|fragment| lower.contains(fragment))
        || SENSITIVE_KEYS.contains(&lower.as_str())
}

fn is_environment_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    ENVIRONMENT_KEYS.iter().any(|env| lower == *env)
}

/// Replace an environment map/list with one that keeps variable names but not
/// their values.
fn redact_environment(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(k, _)| (k.clone(), serde_json::json!(REDACTED)))
                .collect(),
        ),
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(|_| serde_json::json!(REDACTED)).collect())
        }
        _ => serde_json::json!(REDACTED),
    }
}

/// Recursively redact secrets out of a JSON value before it is persisted.
///
/// Applied to both `arguments` and `result` of every MCP tool call. Strings that
/// are themselves JSON documents (MCP tool results wrap their payload in a text
/// block) are parsed, redacted, and re-serialized — but only when redaction
/// actually changed something, so ordinary text is left byte-identical.
#[must_use]
pub fn redact_sensitive(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (key, val) in map {
                let redacted = if is_environment_key(key) {
                    redact_environment(val)
                } else if is_sensitive_key(key) {
                    serde_json::json!(REDACTED)
                } else {
                    redact_sensitive(val)
                };
                out.insert(key.clone(), redacted);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(redact_sensitive).collect())
        }
        serde_json::Value::String(text) => redact_embedded_json(text),
        other => other.clone(),
    }
}

/// Redact a string that happens to contain a JSON document (an MCP result's
/// text block). Non-JSON strings — and JSON with nothing to redact — are
/// returned unchanged.
fn redact_embedded_json(text: &str) -> serde_json::Value {
    let trimmed = text.trim_start();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return serde_json::Value::String(text.to_owned());
    }
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(text) else {
        return serde_json::Value::String(text.to_owned());
    };
    let redacted = redact_sensitive(&parsed);
    if redacted == parsed {
        // Nothing sensitive inside — keep the original formatting.
        return serde_json::Value::String(text.to_owned());
    }
    serde_json::Value::String(
        serde_json::to_string(&redacted).unwrap_or_else(|_| REDACTED.to_owned()),
    )
}

/// Extract the API key ID when auth was via API key.
async fn extract_api_key_id(user: &AuthUser, _state: &Arc<AppState>) -> Option<Uuid> {
    if !user.is_api_key {
        return None;
    }
    user.api_key_id
}

// ── Admin MCP log routes ──────────────────────────────────────────

pub fn admin_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/logs", get(list_logs))
        .route("/stats", get(get_stats))
        .route("/tools", get(list_tools))
        .route("/sessions", get(list_sessions))
        .route("/sessions/{account_id}", delete(revoke_account_sessions))
}

#[derive(Debug, Deserialize)]
struct LogQuery {
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
    tool_name: Option<String>,
    success: Option<bool>,
    account_id: Option<Uuid>,
}

fn default_limit() -> i64 {
    50
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
struct McpLogEntry {
    id: i64,
    account_id: Uuid,
    api_key_id: Option<Uuid>,
    tool_name: String,
    domain: Option<String>,
    arguments: Option<serde_json::Value>,
    result: Option<serde_json::Value>,
    success: bool,
    duration_ms: Option<i32>,
    error_message: Option<String>,
    created_at: DateTime<Utc>,
}

async fn list_logs(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    axum::extract::Query(q): axum::extract::Query<LogQuery>,
) -> Result<Json<Vec<McpLogEntry>>, AppError> {
    let limit = q.limit.min(200);
    let offset = q.offset.max(0);

    let logs = if let Some(tool) = &q.tool_name {
        if let Some(success) = q.success {
            sqlx::query_as::<_, McpLogEntry>(
                "SELECT * FROM mcp_deploy_log WHERE tool_name = $1 AND success = $2 \
                 ORDER BY created_at DESC LIMIT $3 OFFSET $4",
            )
            .bind(tool)
            .bind(success)
            .bind(limit)
            .bind(offset)
            .fetch_all(&state.db)
            .await?
        } else {
            sqlx::query_as::<_, McpLogEntry>(
                "SELECT * FROM mcp_deploy_log WHERE tool_name = $1 \
                 ORDER BY created_at DESC LIMIT $2 OFFSET $3",
            )
            .bind(tool)
            .bind(limit)
            .bind(offset)
            .fetch_all(&state.db)
            .await?
        }
    } else if let Some(account_id) = q.account_id {
        sqlx::query_as::<_, McpLogEntry>(
            "SELECT * FROM mcp_deploy_log WHERE account_id = $1 \
             ORDER BY created_at DESC LIMIT $2 OFFSET $3",
        )
        .bind(account_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?
    } else if let Some(success) = q.success {
        sqlx::query_as::<_, McpLogEntry>(
            "SELECT * FROM mcp_deploy_log WHERE success = $1 \
             ORDER BY created_at DESC LIMIT $2 OFFSET $3",
        )
        .bind(success)
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?
    } else {
        sqlx::query_as::<_, McpLogEntry>(
            "SELECT * FROM mcp_deploy_log ORDER BY created_at DESC LIMIT $1 OFFSET $2",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&state.db)
        .await?
    };

    Ok(Json(logs))
}

#[derive(Debug, serde::Serialize)]
struct McpStats {
    total_calls: i64,
    successful_calls: i64,
    failed_calls: i64,
    unique_accounts: i64,
    by_tool: Vec<ToolStat>,
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
struct ToolStat {
    tool_name: String,
    call_count: i64,
    success_count: i64,
    avg_duration_ms: Option<f64>,
}

#[derive(Debug, serde::Serialize)]
struct ToolSummary {
    name: String,
    description: String,
}

/// GET /admin/mcp/tools -- the tools this server's license offers a
/// connected AI assistant (what tools/list returns), for the MCP page.
async fn list_tools(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Json<Vec<ToolSummary>> {
    let limits = state.cached_license_limits.read().await.clone();
    Json(
        tools::licensed_tool_definitions(&limits)
            .into_iter()
            .map(|t| ToolSummary { name: t.name, description: t.description })
            .collect(),
    )
}

async fn get_stats(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<McpStats>, AppError> {
    let (total,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM mcp_deploy_log")
        .fetch_one(&state.db)
        .await?;

    let (successful,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM mcp_deploy_log WHERE success = true")
            .fetch_one(&state.db)
            .await?;

    let (unique_accounts,): (i64,) =
        sqlx::query_as("SELECT COUNT(DISTINCT account_id) FROM mcp_deploy_log")
            .fetch_one(&state.db)
            .await?;

    let by_tool = sqlx::query_as::<_, ToolStat>(
        "SELECT tool_name, COUNT(*) as call_count, \
         COUNT(*) FILTER (WHERE success = true) as success_count, \
         AVG(duration_ms)::float8 as avg_duration_ms \
         FROM mcp_deploy_log GROUP BY tool_name ORDER BY call_count DESC",
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(McpStats {
        total_calls: total,
        successful_calls: successful,
        failed_calls: total - successful,
        unique_accounts,
        by_tool,
    }))
}

// ── Admin MCP session endpoints ────────────────────────────────────

#[derive(Debug, serde::Serialize)]
struct McpSessionInfo {
    session_id_masked: String,
    account_id: Uuid,
    username: String,
    created_at_iso: String,
    age_seconds: u64,
    expires_in_seconds: u64,
}

#[derive(Debug, serde::Serialize)]
struct McpSessionsResponse {
    sessions: Vec<McpSessionInfo>,
    total: usize,
    max_per_account: usize,
}

async fn list_sessions(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<McpSessionsResponse>, AppError> {
    let raw = state.mcp_sessions.list_all();

    // Collect unique account IDs and look up usernames in one query.
    let account_ids: Vec<Uuid> = raw
        .iter()
        .map(|(_, aid, _)| *aid)
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();

    #[derive(sqlx::FromRow)]
    struct AccountRow {
        id: Uuid,
        username: String,
    }

    let rows =
        sqlx::query_as::<_, AccountRow>("SELECT id, username FROM accounts WHERE id = ANY($1)")
            .bind(&account_ids)
            .fetch_all(&state.db)
            .await?;

    let username_map: std::collections::HashMap<Uuid, String> =
        rows.into_iter().map(|r| (r.id, r.username)).collect();

    let ttl_secs = 24 * 60 * 60u64;
    let sessions: Vec<McpSessionInfo> = raw
        .into_iter()
        .map(|(sid, account_id, created_at)| {
            let elapsed = created_at.elapsed().as_secs();
            let expires_in = ttl_secs.saturating_sub(elapsed);
            let created_dt = Utc::now() - chrono::Duration::seconds(elapsed as i64);

            // Mask session ID: first 8 chars + ... + last 4 chars.
            let masked = if sid.len() > 12 {
                format!("{}...{}", &sid[..8], &sid[sid.len() - 4..])
            } else {
                sid.clone()
            };

            McpSessionInfo {
                session_id_masked: masked,
                account_id,
                username: username_map
                    .get(&account_id)
                    .cloned()
                    .unwrap_or_else(|| "unknown".to_owned()),
                created_at_iso: created_dt.to_rfc3339(),
                age_seconds: elapsed,
                expires_in_seconds: expires_in,
            }
        })
        .collect();

    let total = sessions.len();
    Ok(Json(McpSessionsResponse {
        sessions,
        total,
        max_per_account: MAX_SESSIONS_PER_ACCOUNT,
    }))
}

async fn revoke_account_sessions(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(account_id): Path<Uuid>,
) -> Json<serde_json::Value> {
    let removed = state.mcp_sessions.remove_all_for_account(account_id);
    Json(serde_json::json!({ "removed": removed }))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::redact_sensitive;
    use serde_json::json;

    #[test]
    fn top_level_secrets_are_redacted() {
        let out = redact_sensitive(&json!({
            "domain": "example.com",
            "password": "hunter2",
            "api_key": "amira_key_deadbeef",
        }));
        assert_eq!(out["domain"], json!("example.com"));
        assert_eq!(out["password"], json!("[REDACTED]"));
        assert_eq!(out["api_key"], json!("[REDACTED]"));
    }

    /// A git_setup_webhook answer: the legacy URL ends in the secret.
    #[test]
    fn the_legacy_webhook_url_is_redacted() {
        let out = redact_sensitive(&json!({
            "webhook_url": "/api/v1/webhooks/deploy/0a1b",
            "legacy_webhook_url": "/api/v1/webhooks/deploy/0a1b/0123456789abcdef",
        }));
        assert_eq!(out["webhook_url"], json!("/api/v1/webhooks/deploy/0a1b"));
        assert_eq!(out["legacy_webhook_url"], json!("[REDACTED]"));
    }

    #[test]
    fn nested_secrets_are_redacted() {
        let out = redact_sensitive(&json!({
            "app": {
                "name": "shop",
                "database": { "user": "shop", "db_password": "s3cr3t" },
                "services": [
                    { "image": "redis", "admin_password": "topsecret" },
                    { "image": "app", "git_token": "ghp_xxx" },
                ],
            }
        }));
        assert_eq!(out["app"]["name"], json!("shop"));
        assert_eq!(out["app"]["database"]["user"], json!("shop"));
        assert_eq!(out["app"]["database"]["db_password"], json!("[REDACTED]"));
        assert_eq!(
            out["app"]["services"][0]["admin_password"],
            json!("[REDACTED]")
        );
        assert_eq!(out["app"]["services"][1]["git_token"], json!("[REDACTED]"));
        assert_eq!(out["app"]["services"][0]["image"], json!("redis"));
    }

    #[test]
    fn environment_maps_keep_names_but_lose_values() {
        let out = redact_sensitive(&json!({
            "env_vars": { "NODE_ENV": "production", "STRIPE_SK": "sk_live_x" },
            "nested": { "environment": ["DB_URL=postgres://u:p@h/db"] },
            "env": { "PORT": "3000" },
        }));
        assert_eq!(out["env_vars"]["NODE_ENV"], json!("[REDACTED]"));
        assert_eq!(out["env_vars"]["STRIPE_SK"], json!("[REDACTED]"));
        assert!(out["env_vars"]
            .as_object()
            .unwrap()
            .contains_key("NODE_ENV"));
        assert_eq!(out["nested"]["environment"][0], json!("[REDACTED]"));
        assert_eq!(out["env"]["PORT"], json!("[REDACTED]"));
    }

    #[test]
    fn case_and_substring_variants_match() {
        let out = redact_sensitive(&json!({
            "AdminPassword": "x",
            "webhook_secret": "x",
            "ssh_private_key": "x",
            "credentials": "x",
            "authorization": "x",
            "passphrase": "x",
        }));
        for key in [
            "AdminPassword",
            "webhook_secret",
            "ssh_private_key",
            "credentials",
            "authorization",
            "passphrase",
        ] {
            assert_eq!(out[key], json!("[REDACTED]"), "key {key} not redacted");
        }
    }

    #[test]
    fn tool_result_text_blocks_are_redacted() {
        // MCP results wrap their payload as JSON inside a text content block.
        let result = json!({
            "content": [{
                "type": "text",
                "text": "{\"app\":\"shop\",\"db_password\":\"s3cr3t\"}"
            }],
            "isError": false,
        });
        let out = redact_sensitive(&result);
        let text = out["content"][0]["text"].as_str().unwrap();
        assert!(!text.contains("s3cr3t"), "secret leaked: {text}");
        assert!(text.contains("[REDACTED]"));
        assert!(text.contains("shop"));
    }

    #[test]
    fn ordinary_values_are_left_alone() {
        let input = json!({
            "domain": "example.com",
            "count": 3,
            "enabled": true,
            "note": "not json {at all",
            "list": ["a", "b"],
            "nothing": serde_json::Value::Null,
        });
        assert_eq!(redact_sensitive(&input), input);
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn only_mutating_tools_are_audited() {
        assert!(is_mutating_tool("create_domain"));
        assert!(is_mutating_tool("deploy_static"));
        assert!(is_mutating_tool("delete_app"));
        assert!(is_mutating_tool("email_dns"));
        assert!(!is_mutating_tool("list_domains"));
        assert!(!is_mutating_tool("monitor_list_services"));
    }
}
