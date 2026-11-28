use axum::extract::{ws::WebSocket, Path, Query, State, WebSocketUpgrade};
use axum::routing::get;
use axum::{Json, Router};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::monitoring::{AlertQuery, MetricsHistoryQuery, ServiceStatus};
use crate::services::monitoring;
use crate::state::AppState;

/// Maximum concurrent WebSocket connections.
const MAX_WS_CONNECTIONS: usize = 20;

/// Global counter of active WebSocket connections.
static WS_CONNECTION_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Build monitoring route tree (all admin-only, behind auth middleware).
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/snapshot", get(snapshot))
        .route("/history", get(history))
        .route("/services", get(services))
        .route("/processes", get(processes))
        .route("/workloads", get(workloads))
        .route("/workloads/summary", get(workloads_summary))
        .route("/workloads/series", get(workload_series))
        .route("/alerts", get(alerts))
        .route("/alerts/count", get(alerts_count))
        .route(
            "/services/{name}/{action}",
            axum::routing::post(manage_service),
        )
        .route(
            "/alerts/{id}/acknowledge",
            axum::routing::post(acknowledge_alert),
        )
}

/// WebSocket route — mounted separately, outside the auth middleware layer.
/// Authentication is handled via the first message (JWT token) instead of headers,
/// because browsers cannot send custom headers on WebSocket upgrade requests.
pub fn ws_route() -> Router<Arc<AppState>> {
    Router::new().route("/ws", get(ws_handler))
}

/// GET /admin/monitoring/snapshot — current server state.
async fn snapshot(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let snap = monitoring::get_server_snapshot(&state.db).await?;
    Ok(Json(serde_json::to_value(snap).map_err(|e| {
        AppError::Internal(format!("serialization failed: {e}"))
    })?))
}

/// GET /admin/monitoring/history — historical chart data.
async fn history(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<MetricsHistoryQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let data = monitoring::get_metrics_history(&state.db, query).await?;
    Ok(Json(data))
}

/// GET /admin/monitoring/services — service statuses.
async fn services(_admin: RequireAdmin) -> Result<Json<serde_json::Value>, AppError> {
    let statuses = monitoring::get_service_statuses().await?;
    Ok(Json(serde_json::to_value(statuses).map_err(|e| {
        AppError::Internal(format!("serialization failed: {e}"))
    })?))
}

/// POST /admin/monitoring/services/{name}/{action} — start/stop/restart a service.
async fn manage_service(
    admin: RequireAdmin,
    Path((name, action)): Path<(String, String)>,
) -> Result<Json<ServiceStatus>, AppError> {
    tracing::info!(
        admin_id = %admin.0.id,
        admin_email = %admin.0.email,
        service = %name,
        action = %action,
        "Service management action requested"
    );
    let status = monitoring::manage_service(&name, &action).await?;
    Ok(Json(status))
}

/// GET /admin/monitoring/processes — top processes.
async fn processes(_admin: RequireAdmin) -> Result<Json<serde_json::Value>, AppError> {
    let procs = monitoring::get_top_processes().await?;
    Ok(Json(serde_json::to_value(procs).map_err(|e| {
        AppError::Internal(format!("serialization failed: {e}"))
    })?))
}

/// GET /admin/monitoring/workloads?range=1h|24h|7d|30d — what uses the
/// server: kind totals over time, the last sample's workloads (with
/// sparklines for the busiest) and every container against its limits.
async fn workloads(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<crate::services::workloads::RangeQuery>,
) -> Result<Json<crate::services::workloads::WorkloadsOverview>, AppError> {
    Ok(Json(
        crate::services::workloads::overview(&state.db, &state.config.paths.nginx_sites_available, &query.range).await?,
    ))
}

#[derive(serde::Deserialize)]
struct SummaryQuery {
    top: Option<usize>,
}

/// GET /admin/monitoring/workloads/summary?top=5 — the dashboard card: the
/// last sample split by kind plus the top consumers.
async fn workloads_summary(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<SummaryQuery>,
) -> Result<Json<crate::services::workloads::WorkloadsSummary>, AppError> {
    Ok(Json(
        crate::services::workloads::summary(&state.db, &state.config.paths.nginx_sites_available, query.top.unwrap_or(5))
            .await?,
    ))
}

/// GET /admin/monitoring/workloads/series?kind=&name=&account_id=&range= —
/// one workload's history (drill-down chart).
async fn workload_series(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<crate::services::workloads::SeriesQuery>,
) -> Result<Json<crate::services::workloads::WorkloadSeries>, AppError> {
    Ok(Json(crate::services::workloads::series(&state.db, &query).await?))
}

/// GET /admin/monitoring/alerts — list alerts.
async fn alerts(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<AlertQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let list = monitoring::list_alerts(&state.db, query).await?;
    Ok(Json(serde_json::to_value(list).map_err(|e| {
        AppError::Internal(format!("serialization failed: {e}"))
    })?))
}

/// GET /admin/monitoring/alerts/count — unacknowledged count.
async fn alerts_count(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let count = monitoring::get_unacknowledged_count(&state.db).await?;
    Ok(Json(serde_json::json!({ "count": count })))
}

/// POST /admin/monitoring/alerts/{id}/acknowledge
async fn acknowledge_alert(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, AppError> {
    monitoring::acknowledge_alert(&state.db, id, admin.0.id).await?;
    Ok(Json(serde_json::json!({ "acknowledged": true })))
}

/// GET /admin/monitoring/ws — WebSocket stream for real-time metrics.
///
/// Auth via first message instead of query param to avoid token in URL
/// (server logs, browser history, referer headers).
///
/// Connection count limited to MAX_WS_CONNECTIONS.
async fn ws_handler(
    State(state): State<Arc<AppState>>,
    ws: WebSocketUpgrade,
) -> Result<axum::response::Response, AppError> {
    // Check connection limit before upgrading.
    let current = WS_CONNECTION_COUNT.load(Ordering::Relaxed);
    if current >= MAX_WS_CONNECTIONS {
        return Err(AppError::BadRequest(
            "Too many WebSocket connections".to_owned(),
        ));
    }

    let state = state.clone();
    Ok(ws.on_upgrade(move |socket| handle_ws(socket, state)))
}

/// Whether a decoded panel JWT still belongs to an active admin account with
/// a live session. The token alone is not enough: it stays valid for its
/// whole lifetime after a password reset, a suspension, a role change or a
/// revoked session, so the account row and the session policy (revocation,
/// idle timeout, enforced 2FA) are checked like on every HTTP request.
async fn ws_session_is_valid(state: &AppState, token: &str, claims: &crate::models::Claims) -> bool {
    if claims.token_use.is_some() {
        return false;
    }
    let Ok(account_id) = claims.sub.parse::<uuid::Uuid>() else {
        return false;
    };
    let row: Option<(String, String, Option<chrono::DateTime<chrono::Utc>>)> =
        sqlx::query_as("SELECT role, status, password_changed_at FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let Some((role, status, changed)) = row else {
        return false;
    };
    if crate::middleware::auth::issued_before_password_change(claims.iat, changed) {
        return false;
    }
    if role != "admin" || status != "active" {
        return false;
    }
    crate::services::session_policy::enforce(
        state,
        token,
        claims,
        account_id,
        &role,
        &axum::http::Method::GET,
        "/api/v1/admin/monitoring/ws",
    )
    .await
    .is_ok()
}

async fn handle_ws(mut socket: WebSocket, state: Arc<AppState>) {
    let db = state.db.clone();
    let jwt_secret = state.config.jwt.secret.clone();
    // Track connection count.
    WS_CONNECTION_COUNT.fetch_add(1, Ordering::Relaxed);

    // Authenticate via first message (client sends JWT token as text).
    let mut session: Option<(String, crate::models::Claims)> = None;
    let authenticated = match tokio::time::timeout(Duration::from_secs(10), socket.recv()).await {
        Ok(Some(Ok(axum::extract::ws::Message::Text(token)))) => {
            match jsonwebtoken::decode::<crate::models::Claims>(
                &token,
                &jsonwebtoken::DecodingKey::from_secret(jwt_secret.as_bytes()),
                &jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256),
            ) {
                // Reject OAuth-issued tokens: this WebSocket is a panel
                // surface, not the MCP endpoint (same rule as the HTTP path).
                Ok(data)
                    if data.claims.role == "admin"
                        && data.claims.token_use.is_none()
                        && ws_session_is_valid(&state, token.as_str(), &data.claims).await =>
                {
                    // Send auth confirmation.
                    let _ = socket
                        .send(axum::extract::ws::Message::Text(
                            r#"{"authenticated":true}"#.into(),
                        ))
                        .await;
                    session = Some((token.to_string(), data.claims));
                    true
                }
                _ => false,
            }
        }
        _ => false,
    };

    if !authenticated {
        let _ = socket
            .send(axum::extract::ws::Message::Text(
                r#"{"error":"unauthorized"}"#.into(),
            ))
            .await;
        let _ = socket.send(axum::extract::ws::Message::Close(None)).await;
        WS_CONNECTION_COUNT.fetch_sub(1, Ordering::Relaxed);
        return;
    }

    // Stream metrics. The session is re-checked every 30 s (and the stream
    // ends with the access token's lifetime): signing out, a revoked
    // session, a suspension or a password change closes it, instead of the
    // stream running on for as long as the socket stays open.
    let mut ticks: u32 = 0;
    loop {
        ticks = ticks.wrapping_add(1);
        if ticks % 6 == 0 {
            let still_valid = match &session {
                Some((token, claims)) => {
                    let not_expired = usize::try_from(chrono::Utc::now().timestamp())
                        .is_ok_and(|now| now < claims.exp);
                    not_expired && ws_session_is_valid(&state, token, claims).await
                }
                None => false,
            };
            if !still_valid {
                let _ = socket
                    .send(axum::extract::ws::Message::Text(r#"{"error":"session ended"}"#.into()))
                    .await;
                let _ = socket.send(axum::extract::ws::Message::Close(None)).await;
                break;
            }
        }
        match monitoring::get_server_snapshot(&db).await {
            Ok(snap) => {
                let msg = serde_json::to_string(&snap).unwrap_or_default();
                if socket
                    .send(axum::extract::ws::Message::Text(msg.into()))
                    .await
                    .is_err()
                {
                    break; // Client disconnected
                }
            }
            Err(e) => {
                tracing::debug!(error = %e, "WS snapshot error");
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }

    WS_CONNECTION_COUNT.fetch_sub(1, Ordering::Relaxed);
}
