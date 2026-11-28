//! Git credential management route handlers.

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::git_credential::{
    CreateGitCredentialRequest, GitCredentialView, UpdateGitCredentialRequest,
};
use crate::models::AuthUser;
use crate::services::{crypto, git_credentials};
use crate::state::AppState;

/// Helper to get the encryption key from config (same key as backup destinations).
fn get_encryption_key(state: &AppState) -> Result<[u8; 32], AppError> {
    let backup_config = state
        .config
        .backups
        .as_ref()
        .ok_or_else(|| AppError::Internal("backups section not configured".to_owned()))?;
    let enc_key = backup_config
        .encryption_key
        .as_ref()
        .ok_or_else(|| AppError::Internal("backups.encryption_key not configured".to_owned()))?;
    crypto::parse_encryption_key(enc_key)
}

/// Build git credential routes.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_credentials).post(create_credential))
        .route(
            "/{id}",
            get(get_credential)
                .put(update_credential)
                .delete(delete_credential),
        )
        .route("/{id}/test", post(test_credential))
}

/// GET /git-credentials -- list all credentials for the user.
async fn list_credentials(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<GitCredentialView>>, AppError> {
    let creds = git_credentials::list_credentials(&state.db, user.id).await?;
    Ok(Json(creds))
}

/// POST /git-credentials -- create a new credential.
async fn create_credential(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateGitCredentialRequest>,
) -> Result<Json<GitCredentialView>, AppError> {
    let key = get_encryption_key(&state)?;
    let cred = git_credentials::create_credential(&state.db, user.id, req, &key).await?;
    Ok(Json(cred))
}

/// GET /git-credentials/{id} -- get a single credential (no token).
async fn get_credential(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<GitCredentialView>, AppError> {
    let cred = git_credentials::get_credential(&state.db, id, user.id).await?;
    Ok(Json(cred))
}

/// PUT /git-credentials/{id} -- update a credential.
async fn update_credential(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateGitCredentialRequest>,
) -> Result<Json<GitCredentialView>, AppError> {
    let key = get_encryption_key(&state)?;
    let cred = git_credentials::update_credential(&state.db, id, user.id, req, &key).await?;
    Ok(Json(cred))
}

/// DELETE /git-credentials/{id} -- delete a credential.
async fn delete_credential(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    git_credentials::delete_credential(&state.db, id, user.id).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// POST /git-credentials/{id}/test -- test credential connectivity.
async fn test_credential(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<GitCredentialView>, AppError> {
    let key = get_encryption_key(&state)?;
    let cred = git_credentials::test_credential(&state.db, id, user.id, &key).await?;
    Ok(Json(cred))
}
