//! MCP tools for Git deployment — setup webhooks, trigger deploys, view history.

use std::sync::Arc;

use serde_json::Value;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::deploy::SetupGitDeployRequest;
use crate::models::AuthUser;
use crate::services::{apps, git_deploy};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "git_setup_webhook".into(),
            description:
                "Set up Git deployment on an app with auto-deploy webhook for GitHub/GitLab.".into(),
            input_schema: schema(
                &[
                    ("app_id", "UUID of the app to configure", str_type()),
                    ("git_repo_url", "Git repository URL (HTTPS)", str_type()),
                ],
                &[
                    (
                        "git_branch",
                        "Branch to deploy (default 'main')",
                        str_type(),
                    ),
                    (
                        "deploy_on_push",
                        "Auto-deploy on push (default false)",
                        bool_type(),
                    ),
                    (
                        "build_command",
                        "Build command (e.g. 'npm run build')",
                        str_type(),
                    ),
                    ("deploy_command", "Post-deploy command", str_type()),
                ],
            ),
        },
        ToolDef {
            name: "git_deploy".into(),
            description: "Manually trigger a Git deployment for an app.".into(),
            input_schema: schema(
                &[("app_id", "UUID of the app to deploy", str_type())],
                &[(
                    "commit_hash",
                    "Specific commit to deploy (default: latest)",
                    str_type(),
                )],
            ),
        },
        ToolDef {
            name: "git_deploy_status".into(),
            description: "List deployment history for an app or get details of a specific deploy."
                .into(),
            input_schema: schema(
                &[("app_id", "UUID of the app", str_type())],
                &[(
                    "event_id",
                    "UUID of a specific deploy event for details",
                    str_type(),
                )],
            ),
        },
    ]
}

// ── Handlers ──────────────────────────────────────────────────────────────

pub async fn git_setup_webhook(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let app_id: Uuid = args
        .get("app_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("app_id is required".into()))?
        .parse()
        .map_err(|_| AppError::BadRequest("app_id must be a valid UUID".into()))?;
    let git_repo_url = args
        .get("git_repo_url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("git_repo_url is required".into()))?;

    let req = SetupGitDeployRequest {
        git_repo_url: git_repo_url.to_owned(),
        git_branch: args
            .get("git_branch")
            .and_then(|v| v.as_str())
            .unwrap_or("main")
            .to_owned(),
        deploy_on_push: args
            .get("deploy_on_push")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        build_command: args
            .get("build_command")
            .and_then(|v| v.as_str())
            .map(String::from),
        deploy_command: args
            .get("deploy_command")
            .and_then(|v| v.as_str())
            .map(String::from),
    };
    let info = git_deploy::setup_git_deploy(&state.db, app_id, user.id, req).await?;
    Ok(ToolsCallResult::json(&info))
}

pub async fn git_deploy(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let app_id: Uuid = args
        .get("app_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("app_id is required".into()))?
        .parse()
        .map_err(|_| AppError::BadRequest("app_id must be a valid UUID".into()))?;
    let commit_hash = args.get("commit_hash").and_then(|v| v.as_str());

    // Verify app ownership before triggering deploy
    apps::get_app(&state.db, app_id, user.id).await?;

    // A deploy asked for by hand (deploy_events.trigger: see
    // git_deploy::DEPLOY_TRIGGERS).
    let event = git_deploy::trigger_deploy(&state.db, app_id, git_deploy::TRIGGER_MANUAL, commit_hash, None).await?;
    Ok(ToolsCallResult::json(&event))
}

pub async fn git_deploy_status(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let app_id: Uuid = args
        .get("app_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("app_id is required".into()))?
        .parse()
        .map_err(|_| AppError::BadRequest("app_id must be a valid UUID".into()))?;

    // If event_id provided, return single event details (with ownership check)
    if let Some(event_id_str) = args.get("event_id").and_then(|v| v.as_str()) {
        let event_id: Uuid = event_id_str
            .parse()
            .map_err(|_| AppError::BadRequest("event_id must be a valid UUID".into()))?;
        let event = git_deploy::get_deploy_event(&state.db, event_id).await?;
        // Verify the event's app belongs to this user
        apps::get_app(&state.db, event.app_id, user.id).await?;
        return Ok(ToolsCallResult::json(&event));
    }

    // Otherwise list all deploy events for the app
    let events = git_deploy::list_deploy_events(&state.db, app_id, user.id).await?;
    Ok(ToolsCallResult::json(&events))
}
