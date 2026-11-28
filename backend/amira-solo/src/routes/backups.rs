use axum::extract::{Path, State};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::backup::*;
use crate::models::AuthUser;
use crate::services::backups;
use crate::state::AppState;

/// Build backup route tree (user-level).
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_backups).post(create_backup))
        .route("/{id}", get(get_backup).delete(delete_backup))
        .route("/{id}/download", get(download_backup))
        .route("/{id}/restore", post(restore_backup))
        .route("/{id}/chain", get(get_backup_chain))
        .route("/schedules", get(list_schedules).post(create_schedule))
        .route(
            "/schedules/{id}",
            put(update_schedule).delete(delete_schedule),
        )
}

/// GET /backups — list user's backups.
async fn list_backups(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<Backup>>, AppError> {
    let list = backups::list_backups(&state.db, user.id).await?;
    Ok(Json(list))
}

/// POST /backups — start a new backup.
async fn create_backup(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateBackupRequest>,
) -> Result<Json<Backup>, AppError> {
    let encryption_key = state
        .config
        .backups
        .as_ref()
        .and_then(|b| b.encryption_key.as_ref())
        .and_then(|k| crate::services::crypto::parse_encryption_key(k).ok());
    let backup = backups::create_backup(
        &state.db,
        user.id,
        req,
        encryption_key,
        state.config.mysql.clone(),
        state.config.postgres_user.clone(),
    )
    .await?;
    Ok(Json(backup))
}

/// GET /backups/{id} — get backup status.
async fn get_backup(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Backup>, AppError> {
    let backup = backups::get_backup(&state.db, id, user.id).await?;
    Ok(Json(backup))
}

/// DELETE /backups/{id} — delete a backup.
async fn delete_backup(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    backups::delete_backup(&state.db, id, user.id).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// GET /backups/{id}/download — stream backup file.
async fn download_backup(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<axum::response::Response, AppError> {
    let backup = backups::get_backup(&state.db, id, user.id).await?;

    let file_path = backup
        .file_path
        .ok_or_else(|| AppError::BadRequest("Backup has no file".to_owned()))?;

    if backup.status.as_deref() != Some("completed") {
        return Err(AppError::BadRequest(
            "Can only download completed backups".to_owned(),
        ));
    }

    let canonical = backups::resolve_backup_file(&file_path).await?;
    let file = tokio::fs::File::open(&canonical)
        .await
        .map_err(|e| AppError::Io(format!("failed to open backup file: {e}")))?;

    let filename = std::path::Path::new(&file_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.tar.gz");

    let stream = tokio_util::io::ReaderStream::new(file);
    let body = axum::body::Body::from_stream(stream);

    let response = axum::response::Response::builder()
        .header("Content-Type", "application/gzip")
        .header(
            "Content-Disposition",
            format!("attachment; filename=\"{}\"", filename),
        )
        .body(body)
        .map_err(|e| AppError::Internal(format!("failed to build response: {e}")))?;

    Ok(response)
}

/// GET /backups/{id}/chain — get incremental backup chain for restore preview.
async fn get_backup_chain(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<Backup>>, AppError> {
    let chain = backups::get_backup_chain(&state.db, id, user.id).await?;
    Ok(Json(chain))
}

/// POST /backups/{id}/restore — restore from backup.
async fn restore_backup(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let warnings = backups::restore_backup(
        &state.db,
        id,
        user.id,
        state.config.mysql.as_ref(),
        state.config.postgres_user.as_ref(),
    )
    .await?;
    Ok(Json(serde_json::json!({ "restored": true, "warnings": warnings })))
}

/// GET /backups/schedules — list schedules.
async fn list_schedules(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<BackupSchedule>>, AppError> {
    let list = backups::list_schedules(&state.db, user.id).await?;
    Ok(Json(list))
}

/// POST /backups/schedules — create schedule.
async fn create_schedule(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateScheduleRequest>,
) -> Result<Json<BackupSchedule>, AppError> {
    let schedule = backups::create_schedule(&state.db, user.id, req).await?;
    Ok(Json(schedule))
}

/// PUT /backups/schedules/{id} — update schedule.
async fn update_schedule(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateScheduleRequest>,
) -> Result<Json<BackupSchedule>, AppError> {
    let schedule = backups::update_schedule(&state.db, id, user.id, req).await?;
    Ok(Json(schedule))
}

/// DELETE /backups/schedules/{id} — delete schedule.
async fn delete_schedule(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    backups::delete_schedule(&state.db, id, user.id).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}
