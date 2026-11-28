use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::api_key::{ApiKey, ApiKeyCreated, CreateApiKeyRequest, UpdateApiKeyRequest};
use crate::models::AuthUser;
use crate::services::api_keys;
use crate::state::AppState;

/// API key management routes — available to all authenticated users.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_keys).post(create_key))
        .route("/{id}", get(get_key).put(update_key).delete(delete_key))
        .route("/{id}/revoke", axum::routing::post(revoke_key))
}

async fn list_keys(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ApiKey>>, AppError> {
    let keys = api_keys::list_api_keys(&state.db, user.id).await?;
    Ok(Json(keys))
}

/// The permissions of the calling API key, or `None` for a JWT panel session.
///
/// Used to stop a key from minting or widening a key beyond its own authority.
fn grantor(user: &AuthUser) -> Option<&serde_json::Value> {
    if user.is_api_key {
        user.api_permissions.as_ref()
    } else {
        None
    }
}

async fn create_key(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateApiKeyRequest>,
) -> Result<Json<ApiKeyCreated>, AppError> {
    let created = api_keys::create_api_key_granted(&state.db, user.id, req, grantor(&user)).await?;
    Ok(Json(created))
}

async fn get_key(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiKey>, AppError> {
    let key = api_keys::get_api_key(&state.db, id, user.id).await?;
    Ok(Json(key))
}

async fn update_key(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateApiKeyRequest>,
) -> Result<Json<ApiKey>, AppError> {
    let key = api_keys::update_api_key(&state.db, id, user.id, req, grantor(&user)).await?;
    Ok(Json(key))
}

async fn revoke_key(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiKey>, AppError> {
    let key = api_keys::revoke_api_key(&state.db, id, user.id).await?;
    Ok(Json(key))
}

async fn delete_key(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    api_keys::delete_api_key(&state.db, id, user.id).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}
