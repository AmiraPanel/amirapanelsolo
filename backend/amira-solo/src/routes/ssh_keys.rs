//! SSH key management REST routes.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::ssh_key::{CreateSshKeyRequest, SshKey};
use crate::models::AuthUser;
use crate::services::{accounts, ssh_keys};
use crate::state::AppState;

/// The Linux account whose `~/.ssh/authorized_keys` mirrors this panel account.
async fn system_username(state: &Arc<AppState>, user: &AuthUser) -> Result<String, AppError> {
    let account = accounts::get_account(&state.db, user.id).await?;
    account
        .system_username
        .ok_or_else(|| AppError::BadRequest("Account has no system username".to_owned()))
}

/// User-facing SSH key routes mounted at `/ssh-keys`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_keys).post(add_key))
        .route("/{id}", delete(delete_key))
}

/// GET /ssh-keys — list all SSH keys for the authenticated user.
async fn list_keys(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<SshKey>>, AppError> {
    let keys = ssh_keys::list_ssh_keys(&state.db, user.id).await?;
    Ok(Json(keys))
}

/// POST /ssh-keys — add a new SSH key.
async fn add_key(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateSshKeyRequest>,
) -> Result<Json<SshKey>, AppError> {
    // Row and authorized_keys succeed or fail together.
    let sys_user = system_username(&state, &user).await?;
    let key = ssh_keys::add_and_sync(&state.db, user.id, &sys_user, &req).await?;

    Ok(Json(key))
}

/// DELETE /ssh-keys/{id} — delete an SSH key.
async fn delete_key(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Verify the key belongs to the user.
    let key = ssh_keys::get_ssh_key(&state.db, id).await?;
    if key.account_id != user.id {
        return Err(AppError::Forbidden);
    }
    // Same as add_key: row and authorized_keys succeed or fail together.
    let sys_user = system_username(&state, &user).await?;
    ssh_keys::delete_and_sync(&state.db, id, user.id, &sys_user).await?;

    Ok(Json(serde_json::json!({ "deleted": true })))
}
