use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::directory_privacy::{
    AddDirectoryUserRequest, CreateDirectoryPrivacyRequest, DirectoryPrivacy, DirectoryPrivacyUser,
    UpdateDirectoryPrivacyRequest,
};
use crate::models::AuthUser;
use crate::services::{accounts, directory_privacy, domains};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_dirs).post(create_dir))
        .route("/{dir_id}", get(get_dir).put(update_dir).delete(delete_dir))
        .route("/{dir_id}/users", get(list_users).post(add_user))
        .route(
            "/{dir_id}/users/{user_id}",
            axum::routing::delete(remove_user),
        )
}

async fn list_dirs(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(domain_id): Path<Uuid>,
) -> Result<Json<Vec<DirectoryPrivacy>>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let dirs =
        directory_privacy::list_protected_dirs(&state.db, domain_id, domain.account_id).await?;
    Ok(Json(dirs))
}

async fn get_dir(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, dir_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<DirectoryPrivacy>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let dir = directory_privacy::get_protected_dir(&state.db, dir_id, domain_id, domain.account_id)
        .await?;
    Ok(Json(dir))
}

async fn create_dir(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(domain_id): Path<Uuid>,
    Json(req): Json<CreateDirectoryPrivacyRequest>,
) -> Result<Json<DirectoryPrivacy>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let account = accounts::get_account(&state.db, domain.account_id).await?;
    let dir = directory_privacy::create_protected_dir(
        &state.db,
        &state.config.paths,
        &domain,
        &account,
        &req,
    )
    .await?;

    Ok(Json(dir))
}

async fn update_dir(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, dir_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateDirectoryPrivacyRequest>,
) -> Result<Json<DirectoryPrivacy>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let account = accounts::get_account(&state.db, domain.account_id).await?;
    let dir = directory_privacy::update_protected_dir(
        &state.db,
        &state.config.paths,
        &domain,
        &account,
        dir_id,
        &req,
    )
    .await?;

    Ok(Json(dir))
}

async fn delete_dir(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, dir_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let account = accounts::get_account(&state.db, domain.account_id).await?;
    directory_privacy::delete_protected_dir(
        &state.db,
        &state.config.paths,
        &domain,
        &account,
        dir_id,
    )
    .await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

async fn list_users(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, dir_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<DirectoryPrivacyUser>>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    directory_privacy::get_protected_dir(&state.db, dir_id, domain_id, domain.account_id).await?;

    let users = directory_privacy::list_users(&state.db, dir_id).await?;
    Ok(Json(users))
}

async fn add_user(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, dir_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<AddDirectoryUserRequest>,
) -> Result<Json<DirectoryPrivacyUser>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let account = accounts::get_account(&state.db, domain.account_id).await?;
    let dp_user = directory_privacy::add_user(
        &state.db,
        &state.config.paths,
        &domain,
        &account,
        dir_id,
        &req,
    )
    .await?;

    Ok(Json(dp_user))
}

async fn remove_user(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((domain_id, dir_id, user_id)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, domain_id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let account = accounts::get_account(&state.db, domain.account_id).await?;
    directory_privacy::remove_user(
        &state.db,
        &state.config.paths,
        &domain,
        &account,
        dir_id,
        user_id,
    )
    .await?;

    Ok(Json(serde_json::json!({ "deleted": true })))
}
