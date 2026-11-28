//! Cloudflare Zero Trust (admin): Tunnel, Access, real visitor IPs.
//! Nested at `/api/v1/admin/cloudflare/zt` (auth + admin role + admin IP
//! allowlist, like every admin route). Same paths and JSON as amira-api's
//! routes::cloudflare_zero_trust (contract:
//! frontends/solo/src/lib/api/cloudflare-zero-trust.ts). Logic lives in
//! services::cloudflare_tunnel, services::cloudflare_access,
//! services::real_ip; the shared token/permission plumbing in
//! services::cloudflare_zt.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::services::cloudflare_access as access;
use crate::services::cloudflare_tunnel as tunnel;
use crate::services::cloudflare_zt as zt;
use crate::services::{audit, real_ip};
use crate::state::AppState;

pub fn admin_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/status", get(status))
        .route("/tunnel", post(create_tunnel).delete(remove_tunnel))
        .route("/tunnel/restart", post(restart_tunnel))
        .route("/tunnels", get(list_remote_tunnels))
        .route("/routes", get(routes).post(apply_route))
        .route("/routes/preview", post(preview_route))
        .route("/tunnel-only", get(tunnel_only).post(set_tunnel_only))
        .route("/access", get(access_overview).post(protect))
        .route("/access/preview", post(preview_access))
        .route("/access/{app_id}", delete(unprotect))
        .route("/access/enforce", put(set_enforce))
        .route("/real-ip", put(set_real_ip))
        .route("/real-ip/refresh", post(refresh_real_ip))
}

async fn token(state: &AppState) -> Result<zt::AdminToken, AppError> {
    let key = zt::encryption_key(&state.config)?;
    zt::require_admin_token(&state.db, &key).await
}

async fn optional_token(state: &AppState) -> Result<Option<zt::AdminToken>, AppError> {
    let key = zt::encryption_key(&state.config)?;
    zt::admin_token(&state.db, &key).await
}

/// Runs a change that touches both Cloudflare and this server in its own
/// task, so a client that goes away mid-way (tab closed, page left during
/// "Setting up…") cannot stop it half-done — e.g. a tunnel created in
/// Cloudflare whose token was never stored on the server.
async fn detached<T: Send + 'static>(
    work: impl std::future::Future<Output = Result<T, AppError>> + Send + 'static,
) -> Result<T, AppError> {
    tokio::spawn(work)
        .await
        .map_err(|e| AppError::Internal(format!("the change stopped unexpectedly: {e}")))?
}

async fn log(
    state: &AppState,
    admin: uuid::Uuid,
    action: &str,
    details: Value,
    headers: &HeaderMap,
) {
    let ip = real_ip::client_ip_behind_proxy(headers);
    audit::log_action(
        &state.db,
        Some(admin),
        action,
        Some("cloudflare"),
        None,
        Some(details),
        ip.as_deref(),
        headers.get("user-agent").and_then(|v| v.to_str().ok()),
    )
    .await;
}

// ── Status / tunnel ──────────────────────────────────────────────────────

async fn status(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, AppError> {
    Ok(Json(
        zt::status_view(&state.db, &state.http_client, &state.config).await?,
    ))
}

#[derive(Deserialize)]
struct CreateTunnel {
    #[serde(default)]
    name: String,
    account_id: String,
    #[serde(default)]
    existing_tunnel_id: Option<String>,
}

async fn create_tunnel(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateTunnel>,
) -> Result<Json<Value>, AppError> {
    let tok = token(&state).await?;
    let (st, admin_id) = (state.clone(), admin.id);
    let notes = detached(async move {
        let notes = tunnel::create(
            &st.db,
            &st.http_client,
            &tok,
            admin_id,
            &req.name,
            &req.account_id,
            req.existing_tunnel_id.as_deref(),
        )
        .await?;
        log(
            &st,
            admin_id,
            "cloudflare_tunnel_create",
            json!({ "name": req.name, "account_id": req.account_id, "existing": req.existing_tunnel_id, "notes": notes }),
            &headers,
        )
        .await;
        Ok(notes)
    })
    .await?;
    let mut v = zt::status_view(&state.db, &state.http_client, &state.config).await?;
    v["notes"] = json!(notes);
    Ok(Json(v))
}

#[derive(Deserialize, Default)]
struct RemoveTunnel {
    #[serde(default)]
    delete_remote: bool,
}

async fn remove_tunnel(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<RemoveTunnel>>,
) -> Result<Json<Value>, AppError> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let tok = optional_token(&state).await?;
    let (st, admin_id) = (state.clone(), admin.id);
    let notes = detached(async move {
        let notes =
            tunnel::remove(&st.db, &st.http_client, tok.as_ref(), req.delete_remote).await?;
        log(
            &st,
            admin_id,
            "cloudflare_tunnel_remove",
            json!({ "delete_remote": req.delete_remote, "notes": notes }),
            &headers,
        )
        .await;
        Ok(notes)
    })
    .await?;
    Ok(Json(json!({ "removed": true, "notes": notes })))
}

async fn restart_tunnel(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, AppError> {
    tunnel::restart().await?;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    Ok(Json(
        zt::status_view(&state.db, &state.http_client, &state.config).await?,
    ))
}

#[derive(Deserialize)]
struct AccountQuery {
    account_id: String,
}

async fn list_remote_tunnels(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<AccountQuery>,
) -> Result<Json<Value>, AppError> {
    let tok = token(&state).await?;
    let list = tunnel::list_tunnels(&state.http_client, &tok.token, &q.account_id)
        .await
        .map_err(|e| e.into_app("list the tunnels", zt::Feature::Tunnel))?;
    Ok(Json(json!(list
        .iter()
        .map(|t| json!({ "id": t.id, "name": t.name, "status": t.status, "created_at": t.created_at }))
        .collect::<Vec<_>>())))
}

// ── Routes ───────────────────────────────────────────────────────────────

async fn routes(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<tunnel::RoutesView>, AppError> {
    let tok = optional_token(&state).await?;
    Ok(Json(
        tunnel::routes_view(
            &state.db,
            &state.http_client,
            &tunnel::server_ips(&state.config),
            tok.as_ref(),
        )
        .await?,
    ))
}

async fn preview_route(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<tunnel::RouteRequest>,
) -> Result<Json<tunnel::RoutePreview>, AppError> {
    let tok = token(&state).await?;
    Ok(Json(
        tunnel::preview(
            &state.db,
            &state.http_client,
            &tunnel::server_ips(&state.config),
            &tok,
            &req,
        )
        .await?,
    ))
}

async fn apply_route(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<tunnel::RouteRequest>,
) -> Result<Json<Value>, AppError> {
    let tok = token(&state).await?;
    let (st, admin_id) = (state.clone(), admin.id);
    detached(async move {
        let (route, notes) = tunnel::apply(
            &st.db,
            &st.http_client,
            &tunnel::server_ips(&st.config),
            &tok,
            &req,
        )
        .await?;
        log(
            &st,
            admin_id,
            if req.enabled { "cloudflare_tunnel_route_add" } else { "cloudflare_tunnel_route_remove" },
            json!({ "hostname": req.hostname, "origin": req.origin, "replace_records": req.replace_records, "service": req.service, "notes": notes }),
            &headers,
        )
        .await;
        Ok(Json(json!({ "route": route, "notes": notes })))
    })
    .await
}

// ── Tunnel-only mode ─────────────────────────────────────────────────────

async fn tunnel_only(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<tunnel::TunnelOnlyView>, AppError> {
    Ok(Json(
        tunnel::tunnel_only_view(&state.db, &state.http_client).await?,
    ))
}

#[derive(Deserialize)]
struct TunnelOnlyReq {
    enabled: bool,
    #[serde(default)]
    include_panel_ports: bool,
    #[serde(default)]
    confirm: bool,
}

async fn set_tunnel_only(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TunnelOnlyReq>,
) -> Result<Json<tunnel::TunnelOnlyView>, AppError> {
    if !req.confirm {
        return Err(AppError::Validation(
            "Confirm the firewall change (confirm: true).".to_owned(),
        ));
    }
    let (st, admin_id) = (state.clone(), admin.id);
    detached(async move {
        let view = tunnel::set_tunnel_only(
            &st.db,
            &st.http_client,
            req.enabled,
            req.include_panel_ports,
        )
        .await?;
        log(
            &st,
            admin_id,
            "cloudflare_tunnel_only",
            json!({ "enabled": req.enabled, "include_panel_ports": req.include_panel_ports }),
            &headers,
        )
        .await;
        Ok(Json(view))
    })
    .await
}

// ── Access ───────────────────────────────────────────────────────────────

async fn access_overview(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, AppError> {
    access_view(&state, &headers).await.map(Json)
}

async fn access_view(state: &AppState, headers: &HeaderMap) -> Result<Value, AppError> {
    let tok = token(state).await?;
    let acc = zt::work_account(&state.db, &state.http_client, &tok).await?;
    let view = access::overview(&state.db, &state.http_client, &tok, &acc, headers).await?;
    let mut v = serde_json::to_value(view).map_err(|e| AppError::Internal(e.to_string()))?;
    v["recovery_command"] = json!(access::RECOVERY_COMMAND);
    Ok(v)
}

async fn preview_access(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<access::AccessRequest>,
) -> Result<Json<access::AccessPreview>, AppError> {
    let tok = token(&state).await?;
    let acc = zt::work_account(&state.db, &state.http_client, &tok).await?;
    Ok(Json(
        access::preview(&state.db, &state.http_client, &tok, &acc, &req).await?,
    ))
}

async fn protect(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<access::AccessRequest>,
) -> Result<Json<Value>, AppError> {
    let tok = token(&state).await?;
    let acc = zt::work_account(&state.db, &state.http_client, &tok).await?;
    let (st, admin_id) = (state.clone(), admin.id);
    detached(async move {
        let (app, notes) =
            access::protect(&st.db, &st.http_client, &tok, &acc, admin_id, &req).await?;
        log(
            &st,
            admin_id,
            "cloudflare_access_protect",
            json!({ "hostname": req.hostname, "path": req.path, "app": app.id, "notes": notes }),
            &headers,
        )
        .await;
        Ok(Json(json!({ "app": app, "notes": notes })))
    })
    .await
}

async fn unprotect(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(app_id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let tok = token(&state).await?;
    let (st, admin_id) = (state.clone(), admin.id);
    let notes = detached(async move {
        let notes = access::unprotect(&st.db, &st.http_client, &tok, &app_id).await?;
        log(
            &st,
            admin_id,
            "cloudflare_access_unprotect",
            json!({ "app": app_id, "notes": notes }),
            &headers,
        )
        .await;
        Ok(notes)
    })
    .await?;
    Ok(Json(json!({ "removed": true, "notes": notes })))
}

#[derive(Deserialize)]
struct Enabled {
    enabled: bool,
}

async fn set_enforce(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<Enabled>,
) -> Result<Json<Value>, AppError> {
    access::set_enforce(&state.db, &state.http_client, &headers, req.enabled).await?;
    log(
        &state,
        admin.id,
        "cloudflare_access_enforce",
        json!({ "enabled": req.enabled }),
        &headers,
    )
    .await;
    access_view(&state, &headers).await.map(Json)
}

// ── Real visitor IPs ─────────────────────────────────────────────────────

async fn real_ip_view(state: &AppState) -> Value {
    let trust = real_ip::current();
    let (v4, v6) = trust.count();
    json!({
        "enabled": trust.enabled,
        "ranges_v4": v4,
        "ranges_v6": v6,
        "fetched_at": trust.fetched_at,
        "source": trust.source,
        "web_server_applied": tunnel::real_ip_applied().await,
        "trusts_tunnel": trust.tunnel,
        "db_ok": sqlx::query("SELECT 1").execute(&state.db).await.is_ok(),
    })
}

async fn set_real_ip(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<Enabled>,
) -> Result<Json<Value>, AppError> {
    real_ip::put_setting(
        &state.db,
        real_ip::SETTING_ENABLED,
        if req.enabled { "true" } else { "false" },
    )
    .await?;
    tunnel::apply_real_ip(&state.db).await?;
    log(
        &state,
        admin.id,
        "cloudflare_real_ip",
        json!({ "enabled": req.enabled }),
        &headers,
    )
    .await;
    Ok(Json(real_ip_view(&state).await))
}

async fn refresh_real_ip(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, AppError> {
    tunnel::refresh_ranges(&state.db, &state.http_client)
        .await
        .map_err(|e| {
            zt::unavailable(format!(
                "Cloudflare's address list could not be refreshed: {e}"
            ))
        })?;
    Ok(Json(real_ip_view(&state).await))
}
