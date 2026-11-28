//! PHP tools route handlers -- Composer, Artisan & document root management.

use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::php::{
    ComposerCommandRequest, PhpToolArtisanRequest, PhpToolCommandResponse, PhpToolsCheckResponse,
    UpdateDocRootRequest,
};
use crate::models::AuthUser;
use crate::services::{domains, php_tools};
use crate::state::AppState;

/// GET /api/v1/domains/{id}/php/tools/check -- detect available tools.
pub async fn check(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<PhpToolsCheckResponse>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let response = php_tools::check_tools(&state.db, id).await?;
    Ok(Json(response))
}

/// POST /api/v1/domains/{id}/php/tools/composer -- run allowlisted Composer command.
pub async fn run_composer(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<ComposerCommandRequest>,
) -> Result<Json<PhpToolCommandResponse>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let response = php_tools::run_composer(&state.db, id, &req.command).await?;
    Ok(Json(response))
}

/// POST /api/v1/domains/{id}/php/tools/artisan -- run allowlisted Artisan command.
pub async fn run_artisan(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<PhpToolArtisanRequest>,
) -> Result<Json<PhpToolCommandResponse>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let response = php_tools::run_artisan(&state.db, id, &req.command).await?;
    Ok(Json(response))
}

/// PUT /api/v1/domains/{id}/php/tools/docroot -- update document root.
pub async fn update_docroot(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateDocRootRequest>,
) -> Result<Json<PhpToolCommandResponse>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let response =
        php_tools::update_docroot(&state.db, id, &req.document_root, &state.config.paths).await?;

    Ok(Json(response))
}
