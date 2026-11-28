//! Node.js and Python application route handlers.

use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::app::{App, CreateAppRequest, UpdateAppRequest};
use crate::models::deploy::{DeployEvent, ManualDeployRequest, SetupGitDeployRequest, WebhookInfo};
use crate::models::AuthUser;
use crate::services::{apps, domains, git_deploy};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct LogsQuery {
    #[serde(default = "default_lines")]
    pub lines: u32,
}

fn default_lines() -> u32 {
    100
}

/// GET /api/v1/apps — list all apps for the authenticated user (admins see all).
pub async fn list_all_apps(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<App>>, AppError> {
    let is_admin = user.role == "admin";
    let mut all_apps = apps::list_apps(&state.db, user.id, None, is_admin).await?;
    apps::refresh_status(&state.db, &mut all_apps).await;
    Ok(Json(all_apps))
}

/// GET /api/v1/domains/{id}/apps — list apps for a domain.
pub async fn list_apps(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<App>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let mut domain_apps = apps::list_apps(&state.db, domain.account_id, Some(id), false).await?;
    apps::refresh_status(&state.db, &mut domain_apps).await;
    Ok(Json(domain_apps))
}

/// POST /api/v1/domains/{id}/apps — create a new app.
pub async fn create_app(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<CreateAppRequest>,
) -> Result<Json<App>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let app = apps::create_app(&state.db, domain.account_id, id, req, &state.config.paths).await?;
    Ok(Json(app))
}

/// GET /api/v1/domains/{id}/apps/{app_id} — get a single app.
pub async fn get_app(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<App>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    // Verify domain_id matches.
    let mut one = [apps::get_app_for_domain(&state.db, app_id, domain.account_id, id).await?];
    apps::refresh_status(&state.db, &mut one).await;
    let [app] = one;
    Ok(Json(app))
}

/// PUT /api/v1/domains/{id}/apps/{app_id} — update an app.
pub async fn update_app(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateAppRequest>,
) -> Result<Json<App>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let app = apps::update_app(&state.db, app_id, domain.account_id, req).await?;
    Ok(Json(app))
}

/// DELETE /api/v1/domains/{id}/apps/{app_id} — delete an app.
pub async fn delete_app(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    apps::delete_app(&state.db, app_id, domain.account_id, &state.config.paths).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// POST /api/v1/domains/{id}/apps/{app_id}/start — start an app.
pub async fn start_app(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<App>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let app = apps::start_app(&state.db, app_id, domain.account_id, &state.config.paths).await?;
    Ok(Json(app))
}

/// POST /api/v1/domains/{id}/apps/{app_id}/stop — stop an app.
pub async fn stop_app(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<App>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let app = apps::stop_app(&state.db, app_id, domain.account_id, &state.config.paths).await?;
    Ok(Json(app))
}

/// POST /api/v1/domains/{id}/apps/{app_id}/restart — restart an app.
pub async fn restart_app(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<App>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let app = apps::restart_app(&state.db, app_id, domain.account_id, &state.config.paths).await?;
    Ok(Json(app))
}

/// GET /api/v1/domains/{id}/apps/{app_id}/logs — get app logs.
pub async fn get_logs(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
    Query(query): Query<LogsQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    // Cap log lines at 10,000.
    let lines = query.lines.min(10_000);

    let logs = apps::get_logs(
        &state.db,
        app_id,
        domain.account_id,
        &state.config.paths,
        lines,
    )
    .await?;

    Ok(Json(serde_json::json!({ "logs": logs })))
}

// ── Git Deploy endpoints ────────────────────────────────────────────

/// PUT /api/v1/domains/{id}/apps/{app_id}/git -- set up git deploy.
pub async fn setup_git_deploy(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<SetupGitDeployRequest>,
) -> Result<Json<WebhookInfo>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let info = git_deploy::setup_git_deploy(&state.db, app_id, domain.account_id, req).await?;
    Ok(Json(info))
}

/// GET /api/v1/domains/{id}/apps/{app_id}/git -- get git deploy info.
pub async fn get_git_deploy(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let info = git_deploy::get_git_deploy_info(&state.db, app_id, domain.account_id).await?;
    Ok(Json(serde_json::json!({ "git_deploy": info })))
}

/// DELETE /api/v1/domains/{id}/apps/{app_id}/git -- remove git deploy config.
pub async fn remove_git_deploy(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    git_deploy::remove_git_deploy(&state.db, app_id, domain.account_id).await?;
    Ok(Json(serde_json::json!({ "removed": true })))
}

/// POST /api/v1/domains/{id}/apps/{app_id}/deploy -- trigger a manual deploy.
pub async fn manual_deploy(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<ManualDeployRequest>,
) -> Result<Json<DeployEvent>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    // Verify ownership.
    let _app = apps::get_app(&state.db, app_id, domain.account_id).await?;

    let event = git_deploy::trigger_deploy(
        &state.db,
        app_id,
        "manual",
        req.commit_hash.as_deref(),
        None,
    )
    .await?;

    Ok(Json(event))
}

/// GET /api/v1/domains/{id}/apps/{app_id}/deploys -- list deploy history.
pub async fn list_deploys(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Vec<DeployEvent>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let events = git_deploy::list_deploy_events(&state.db, app_id, domain.account_id).await?;
    Ok(Json(events))
}

/// GET /api/v1/domains/{id}/apps/{app_id}/deploys/{event_id} -- get single deploy event.
pub async fn get_deploy(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, app_id, event_id)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<Json<DeployEvent>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    // Verify ownership of the app.
    let _app = apps::get_app(&state.db, app_id, domain.account_id).await?;

    let event = git_deploy::get_deploy_event(&state.db, event_id).await?;

    // Verify the event belongs to this app.
    if event.app_id != app_id {
        return Err(AppError::NotFound);
    }

    Ok(Json(event))
}

