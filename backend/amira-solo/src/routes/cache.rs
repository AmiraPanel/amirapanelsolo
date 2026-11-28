//! Cache management route handlers.
//!
//! Admin routes: server-wide cache stats, purge, usage, global toggle.
//! User routes: per-domain cache settings, purge.

use axum::extract::{Path, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::cache::{
    AccountCacheUsage, DomainCacheInfo, DomainCacheSettings, GlobalCacheToggleRequest,
    ServerCacheStats, UpdateCacheSettingsRequest,
};
use crate::models::AuthUser;
use crate::services::{cache, domains};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Admin routes
// ---------------------------------------------------------------------------

/// Build admin cache routes: /api/v1/admin/cache/...
pub fn admin_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(admin_stats))
        .route("/purge", post(admin_purge_all))
        .route("/usage", get(admin_usage))
        .route("/global", put(admin_toggle_global))
}

/// GET /api/v1/admin/cache — server-wide cache stats + global flags.
async fn admin_stats(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<ServerCacheStats>, AppError> {
    let stats = cache::get_server_cache_stats(&state.config.paths).await?;
    Ok(Json(stats))
}

/// POST /api/v1/admin/cache/purge — purge entire server cache.
async fn admin_purge_all(_admin: RequireAdmin) -> Result<Json<serde_json::Value>, AppError> {
    crate::services::webserver::require_nginx("cache")?;
    cache::purge_all_cache().await?;
    Ok(Json(serde_json::json!({ "purged": true })))
}

/// GET /api/v1/admin/cache/usage — per-account/domain cache usage.
async fn admin_usage(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<AccountCacheUsage>>, AppError> {
    let usage = cache::get_cache_usage_by_account(&state.db).await?;
    Ok(Json(usage))
}

/// PUT /api/v1/admin/cache/global — toggle global cache enable/disable.
async fn admin_toggle_global(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<GlobalCacheToggleRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    cache::toggle_global_cache(
        &state.db,
        &state.config.paths,
        req.enable_public,
        req.enable_private,
    )
    .await?;
    Ok(Json(serde_json::json!({ "updated": true })))
}

// ---------------------------------------------------------------------------
// User routes (per-domain)
// ---------------------------------------------------------------------------

/// GET /api/v1/domains/{id}/cache — domain cache settings + size.
pub async fn get_domain_cache(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DomainCacheInfo>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let settings = cache::get_cache_settings(&state.db, id, domain.account_id).await?;
    let size_bytes = cache::get_domain_cache_size(&domain.domain).await;

    Ok(Json(DomainCacheInfo {
        settings,
        size_bytes,
    }))
}

/// PUT /api/v1/domains/{id}/cache — update domain cache settings.
pub async fn update_domain_cache(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateCacheSettingsRequest>,
) -> Result<Json<DomainCacheSettings>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let settings = cache::update_cache_settings(
        &state.db,
        id,
        domain.account_id,
        &domain.domain,
        req,
        &state.config.paths,
    )
    .await
    .map_err(|e| crate::services::nginx_includes::for_viewer(e, user.role == "admin"))?;

    Ok(Json(settings))
}

/// POST /api/v1/domains/{id}/cache/purge — purge domain cache.
pub async fn purge_domain(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    crate::services::webserver::require_nginx("cache")?;
    cache::purge_domain_cache(&domain.domain).await?;
    Ok(Json(serde_json::json!({ "purged": true })))
}
