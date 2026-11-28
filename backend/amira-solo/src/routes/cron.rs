use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::cron::{CreateCronJobRequest, CronJob, UpdateCronJobRequest};
use crate::models::AuthUser;
use crate::services::cron;
use crate::state::AppState;

/// Build cron job route tree (user-level, ownership-checked).
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_cron_jobs).post(create_cron_job))
        .route(
            "/{id}",
            get(get_cron_job)
                .put(update_cron_job)
                .delete(delete_cron_job),
        )
}

/// GET /cron -- list the authenticated user's cron jobs.
async fn list_cron_jobs(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<CronJob>>, AppError> {
    let jobs = cron::list_cron_jobs(&state.db, user.id).await?;
    Ok(Json(jobs))
}

/// POST /cron -- create a new cron job for the authenticated user.
async fn create_cron_job(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateCronJobRequest>,
) -> Result<Json<CronJob>, AppError> {
    let job = cron::create_cron_job(&state.db, user.id, req).await?;
    Ok(Json(job))
}

/// GET /cron/{id} -- get a specific cron job (ownership-checked).
async fn get_cron_job(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<CronJob>, AppError> {
    let job = cron::get_cron_job(&state.db, id).await?;

    // Ownership check: admin can see all, users can only see their own.
    if user.role != "admin" && job.account_id != user.id {
        return Err(AppError::NotFound);
    }

    Ok(Json(job))
}

/// PUT /cron/{id} -- update a cron job (ownership-checked).
async fn update_cron_job(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateCronJobRequest>,
) -> Result<Json<CronJob>, AppError> {
    // Pre-check for admin override: admins can update any user's cron job.
    let existing = cron::get_cron_job(&state.db, id).await?;
    if user.role != "admin" && existing.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let job = cron::update_cron_job(&state.db, id, existing.account_id, req).await?;
    Ok(Json(job))
}

/// DELETE /cron/{id} -- delete a cron job (ownership-checked).
async fn delete_cron_job(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Pre-check for admin override: admins can delete any user's cron job.
    let existing = cron::get_cron_job(&state.db, id).await?;
    if user.role != "admin" && existing.account_id != user.id {
        return Err(AppError::NotFound);
    }

    cron::delete_cron_job(&state.db, id, existing.account_id).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}
