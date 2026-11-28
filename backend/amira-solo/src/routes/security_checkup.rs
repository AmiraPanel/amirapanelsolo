//! Security Checkup routes (admin only), under `/api/v1/admin/security/checkup`.
//! See `services::security_checkup`.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::services::audit;
use crate::services::security_checkup::{
    self as checkup, fixes, Acceptance, CheckupContext, FixOffer, FixReport, Overview, Owner,
    ResultView, RunRow, Schedule, Start, Trigger,
};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/security/checkup", get(overview))
        .route("/security/checkup/run", post(run_now))
        .route("/security/checkup/runs/{id}", get(get_run))
        .route("/security/checkup/history", get(history))
        .route("/security/checkup/recheck", post(recheck))
        .route("/security/checkup/fix", post(fix))
        .route("/security/checkup/fix/{check_id}", get(fix_preview))
        .route("/security/checkup/accept", post(accept))
        .route("/security/checkup/accept/{check_id}", delete(unaccept))
        .route(
            "/security/checkup/schedule",
            get(get_schedule).put(put_schedule),
        )
}

fn context(state: &AppState) -> CheckupContext {
    CheckupContext::from_config(state.db.clone(), &state.config, Owner::Api)
}

/// GET /security/checkup -- latest results, a run in progress, schedule.
async fn overview(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Overview>, AppError> {
    Ok(Json(checkup::overview(&state.db).await?))
}

/// POST /security/checkup/run -- start a run (202). When one is already
/// running, that one is returned.
async fn run_now(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<(StatusCode, Json<RunRow>), AppError> {
    match checkup::start_background(context(&state), Trigger::Manual, Some(admin.id)).await? {
        Start::AlreadyRunning(run) => Ok((StatusCode::ACCEPTED, Json(run))),
        Start::Started(run) => {
            audit::log_action(
                &state.db,
                Some(admin.id),
                "security_checkup_run",
                Some("security"),
                None,
                Some(serde_json::json!({ "run_id": run.id })),
                None,
                None,
            )
            .await;
            Ok((StatusCode::ACCEPTED, Json(run)))
        }
    }
}

#[derive(Serialize)]
struct RunDetail {
    run: RunRow,
    results: Vec<ResultView>,
}

/// GET /security/checkup/runs/{id} -- one run (progress while it runs) and
/// its results.
async fn get_run(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<RunDetail>, AppError> {
    let run = checkup::get_run(&state.db, id)
        .await?
        .ok_or(AppError::NotFound)?;
    let acceptances = checkup::list_acceptances(&state.db).await?;
    let results = checkup::result_views(checkup::results(&state.db, id).await?, &acceptances);
    Ok(Json(RunDetail { run, results }))
}

#[derive(Deserialize)]
struct HistoryQuery {
    limit: Option<i64>,
}

/// GET /security/checkup/history?limit=30 -- completed runs, newest first.
async fn history(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<Vec<RunRow>>, AppError> {
    Ok(Json(
        checkup::history(&state.db, q.limit.unwrap_or(30)).await?,
    ))
}

#[derive(Deserialize)]
struct CheckRequest {
    check_id: String,
}

/// POST /security/checkup/recheck -- run one check again now; the result
/// replaces it in the latest run.
async fn recheck(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CheckRequest>,
) -> Result<Json<ResultView>, AppError> {
    let result = checkup::recheck(&context(&state), &req.check_id).await?;
    let acceptances = checkup::list_acceptances(&state.db).await?;
    let view = checkup::result_views(vec![result], &acceptances)
        .pop()
        .ok_or(AppError::NotFound)?;
    Ok(Json(view))
}

/// GET /security/checkup/fix/{check_id} -- the fix the check offers right
/// now (evaluated fresh): what will change, and whether it can be applied.
async fn fix_preview(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(check_id): Path<String>,
) -> Result<Json<FixOffer>, AppError> {
    let actor = fixes::Actor {
        id: admin.id,
        role: admin.role.clone(),
    };
    Ok(Json(
        fixes::offer_for(&context(&state), &check_id, &actor).await?,
    ))
}

/// POST /security/checkup/fix -- `{ "check_id" }`: apply the fix the check
/// offers (audit-logged), then re-run the check.
async fn fix(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CheckRequest>,
) -> Result<Json<FixReport>, AppError> {
    let actor = fixes::Actor {
        id: admin.id,
        role: admin.role.clone(),
    };
    Ok(Json(
        checkup::fix_and_recheck(context(&state), req.check_id, actor, "panel").await?,
    ))
}

#[derive(Deserialize)]
struct AcceptRequest {
    check_id: String,
    reason: String,
    expires_at: Option<DateTime<Utc>>,
}

/// POST /security/checkup/accept -- accept a finding as a known risk
/// (`reason` required, `expires_at` optional).
async fn accept(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<AcceptRequest>,
) -> Result<Json<Acceptance>, AppError> {
    let a = checkup::accept(
        &state.db,
        &req.check_id,
        &req.reason,
        req.expires_at,
        admin.id,
    )
    .await?;
    audit::log_action(
        &state.db,
        Some(admin.id),
        "security_checkup_accept_risk",
        Some("security"),
        None,
        Some(serde_json::json!({ "check_id": a.check_id, "reason": a.reason, "expires_at": a.expires_at })),
        None,
        None,
    )
    .await;
    Ok(Json(a))
}

/// DELETE /security/checkup/accept/{check_id} -- withdraw an acceptance.
async fn unaccept(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(check_id): Path<String>,
) -> Result<StatusCode, AppError> {
    if !checkup::unaccept(&state.db, &check_id).await? {
        return Err(AppError::NotFound);
    }
    audit::log_action(
        &state.db,
        Some(admin.id),
        "security_checkup_unaccept_risk",
        Some("security"),
        None,
        Some(serde_json::json!({ "check_id": check_id })),
        None,
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /security/checkup/schedule
async fn get_schedule(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Schedule>, AppError> {
    Ok(Json(checkup::schedule(&state.db).await?))
}

#[derive(Deserialize)]
struct ScheduleRequest {
    enabled: Option<bool>,
    /// `HH:MM`, server time.
    time: Option<String>,
}

/// PUT /security/checkup/schedule -- `{ "enabled"?: bool, "time"?: "HH:MM" }`.
async fn put_schedule(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScheduleRequest>,
) -> Result<Json<Schedule>, AppError> {
    if req.enabled.is_none() && req.time.is_none() {
        return Err(AppError::Validation("Send enabled and/or time".to_owned()));
    }
    let schedule = checkup::set_schedule(&state.db, req.enabled, req.time.as_deref()).await?;
    audit::log_action(
        &state.db,
        Some(admin.id),
        "security_checkup_schedule",
        Some("security"),
        None,
        Some(serde_json::json!({ "enabled": schedule.enabled, "time": schedule.time })),
        None,
        None,
    )
    .await;
    Ok(Json(schedule))
}
