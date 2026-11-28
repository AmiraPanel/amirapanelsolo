//! Laravel management route handlers.

use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::laravel::{
    ArtisanCommandRequest, ArtisanCommandResponse, InstallLaravelRequest, LaravelInstall,
};
use crate::models::AuthUser;
use crate::services::{domains, laravel};
use crate::state::AppState;

/// GET /api/v1/domains/{id}/laravel -- list Laravel installations for a domain.
pub async fn list_installs(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<LaravelInstall>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let installs = laravel::list_installs(&state.db, id, domain.account_id).await?;
    Ok(Json(installs))
}

/// POST /api/v1/domains/{id}/laravel/install -- install Laravel.
pub async fn install(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(_req): Json<InstallLaravelRequest>,
) -> Result<Json<LaravelInstall>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let mysql_config = state
        .config
        .mysql
        .as_ref()
        .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;

    let install = laravel::install_laravel(
        &state.db,
        domain.account_id,
        id,
        mysql_config,
        &state.config.paths,
    )
    .await?;

    Ok(Json(install))
}

/// GET /api/v1/domains/{id}/laravel/{lv_id} -- get a Laravel installation.
pub async fn get_install(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, lv_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<LaravelInstall>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let install = laravel::get_install(&state.db, lv_id, domain.account_id).await?;
    Ok(Json(install))
}

/// DELETE /api/v1/domains/{id}/laravel/{lv_id} -- delete Laravel installation.
pub async fn delete_install(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, lv_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let mysql_config = state
        .config
        .mysql
        .as_ref()
        .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;

    laravel::delete_laravel(
        &state.db,
        lv_id,
        domain.account_id,
        mysql_config,
        &state.config.paths,
    )
    .await?;

    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// POST /api/v1/domains/{id}/laravel/{lv_id}/artisan -- run artisan command.
pub async fn run_artisan(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, lv_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<ArtisanCommandRequest>,
) -> Result<Json<ArtisanCommandResponse>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let response = laravel::run_artisan(&state.db, lv_id, domain.account_id, &req.command).await?;
    Ok(Json(response))
}
