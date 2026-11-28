use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::ssl::{RequestCertRequest, SslDashboardEntry, SslStatus, UploadCertRequest};
use crate::models::AuthUser;
use crate::services::{domains, ssl};
use crate::state::AppState;

/// A tunnel route follows the certificate right away (otherwise within 30 s,
/// `tasks::cloudflare_task::sync_origins`): a site served through the
/// tunnel must not loop on its new HTTPS redirect.
async fn follow_tunnel(state: &AppState) {
    let Ok(key) = crate::services::cloudflare_zt::encryption_key(&state.config) else {
        return;
    };
    let ips = crate::services::cloudflare_tunnel::server_ips(&state.config);
    if let Err(e) =
        crate::services::cloudflare_tunnel::sync_site_origins(&state.db, &state.http_client, &ips, &key).await
    {
        tracing::warn!(error = %e, "tunnel origin not updated after the certificate change");
    }
}

/// GET /api/v1/domains/{id}/ssl -- get SSL status
pub async fn get_status(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<SslStatus>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let status = ssl::get_ssl_status(&state.db, id).await?;
    Ok(Json(status))
}

/// POST /api/v1/domains/{id}/ssl/request -- request Let's Encrypt cert
pub async fn request(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<RequestCertRequest>,
) -> Result<Json<SslStatus>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let ssl_config = state
        .config
        .ssl
        .as_ref()
        .ok_or_else(|| AppError::Internal("SSL configuration not set".to_owned()))?;

    let auto_renew = req.auto_renew.unwrap_or(true);

    let status =
        ssl::request_ssl(&state.db, id, ssl_config, &state.config.paths, state.config.dns.as_ref(), auto_renew).await?;

    follow_tunnel(&state).await;
    Ok(Json(status))
}

/// POST /api/v1/domains/{id}/ssl/upload -- upload custom certificate
pub async fn upload(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UploadCertRequest>,
) -> Result<Json<SslStatus>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let ssl_config = state
        .config
        .ssl
        .as_ref()
        .ok_or_else(|| AppError::Internal("SSL configuration not set".to_owned()))?;

    let status = ssl::upload_ssl(
        &state.db,
        id,
        req,
        &state.config.paths,
        &ssl_config.cert_base_dir,
        false,
    )
    .await?;

    follow_tunnel(&state).await;
    Ok(Json(status))
}

/// POST /api/v1/domains/{id}/ssl/renew -- renew certificate
pub async fn renew(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<SslStatus>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let ssl_config = state
        .config
        .ssl
        .as_ref()
        .ok_or_else(|| AppError::Internal("SSL configuration not set".to_owned()))?;

    // Renew is the same as request -- re-issue a fresh cert
    let auto_renew = domain.ssl_auto_renew.unwrap_or(true);
    let status =
        ssl::request_ssl(&state.db, id, ssl_config, &state.config.paths, state.config.dns.as_ref(), auto_renew).await?;

    follow_tunnel(&state).await;
    Ok(Json(status))
}

/// DELETE /api/v1/domains/{id}/ssl -- remove SSL
pub async fn remove(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    ssl::remove_ssl(&state.db, id, &state.config.paths).await?;
    follow_tunnel(&state).await;
    Ok(Json(serde_json::json!({ "removed": true })))
}

/// GET /api/v1/admin/ssl/dashboard -- admin SSL dashboard
pub async fn dashboard(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<SslDashboardEntry>>, AppError> {
    let entries = ssl::list_all_certificates(&state.db).await?;
    Ok(Json(entries))
}
