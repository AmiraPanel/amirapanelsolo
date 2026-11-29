//! MCP tools for database management and app lifecycle operations.

use std::sync::Arc;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::app::{App, UpdateAppRequest};
use crate::models::database::UpdateDatabaseRequest;
use crate::models::AuthUser;
use crate::services::{apps, databases};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{schema, str_map_type, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        // ── Database tools ──
        ToolDef {
            name: "delete_database".to_owned(),
            description: "Delete a database and its user.".to_owned(),
            input_schema: schema(
                &[("database_id", "UUID of the database to delete", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "update_database_password".to_owned(),
            description: "Update the password for a database user.".to_owned(),
            input_schema: schema(
                &[
                    ("database_id", "UUID of the database", str_type()),
                    ("password", "New database user password", str_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "get_database_size".to_owned(),
            description: "Get the current size of a database (refreshes from server).".to_owned(),
            input_schema: schema(&[("database_id", "UUID of the database", str_type())], &[]),
        },
        // ── App tools ──
        ToolDef {
            name: "stop_app".to_owned(),
            description: "Stop a running application.".to_owned(),
            input_schema: schema(&[("app_name", "Application name", str_type())], &[]),
        },
        ToolDef {
            name: "delete_app".to_owned(),
            description: "Delete an application and its process.".to_owned(),
            input_schema: schema(&[("app_name", "Application name", str_type())], &[]),
        },
        ToolDef {
            name: "update_app_env".to_owned(),
            description:
                "Update an application's environment variables and optionally its entry point."
                    .to_owned(),
            input_schema: schema(
                &[
                    ("app_name", "Application name", str_type()),
                    (
                        "env_vars",
                        "Environment variables as key-value object",
                        str_map_type(),
                    ),
                ],
                &[("entry_point", "New entry point file", str_type())],
            ),
        },
    ]
}

// ── Database handlers ──

/// Look up an app by name, owned by the current user.
pub(super) async fn lookup_app(
    app_name: &str,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<App, AppError> {
    sqlx::query_as::<_, App>(
        "SELECT * FROM apps WHERE name = $1 AND domain_id IN \
         (SELECT id FROM domains WHERE account_id = $2) AND status != 'deleted'",
    )
    .bind(app_name)
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)
}

pub async fn delete_database(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let db_id: Uuid = args
        .get("database_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("database_id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("database_id must be a valid UUID".to_owned()))?;

    // Close the database client's connections and revoke its helper login
    // before the drop (see routes::databases::delete_database).
    let existing = databases::get_database(&state.db, db_id, user.id).await?;
    crate::services::db_client::forget_database(state, &existing).await;

    databases::delete_database(
        &state.db,
        db_id,
        user.id,
        state.config.mysql.as_ref(),
        state.config.postgres_user.as_ref(),
    )
    .await?;
    Ok(ToolsCallResult::json(&json!({"deleted": true})))
}

pub async fn update_database_password(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let db_id: Uuid = args
        .get("database_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("database_id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("database_id must be a valid UUID".to_owned()))?;
    let password = args
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("password is required".to_owned()))?;

    let req = UpdateDatabaseRequest {
        password: Some(password.to_owned()),
        remote_access: None,
    };

    let db = databases::update_database(
        &state.db,
        db_id,
        user.id,
        req,
        state.config.mysql.as_ref(),
        state.config.postgres_user.as_ref(),
    )
    .await?;
    Ok(ToolsCallResult::json(&db))
}

pub async fn get_database_size(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let db_id: Uuid = args
        .get("database_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("database_id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("database_id must be a valid UUID".to_owned()))?;

    let db = databases::refresh_size(
        &state.db,
        db_id,
        user.id,
        state.config.mysql.as_ref(),
        state.config.postgres_user.as_ref(),
    )
    .await?;
    Ok(ToolsCallResult::json(&db))
}

// ── App handlers ──

pub async fn stop_app(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let app_name = args
        .get("app_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("app_name is required".to_owned()))?;

    let app = lookup_app(app_name, user, state).await?;
    let updated = apps::stop_app(&state.db, app.id, user.id, &state.config.paths).await?;
    Ok(ToolsCallResult::json(&updated))
}

pub async fn delete_app(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let app_name = args
        .get("app_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("app_name is required".to_owned()))?;

    let app = match lookup_app(app_name, user, state).await {
        Ok(app) => app,
        Err(e) => {
            // A Docker Compose stack, named by its project or its domain.
            if let Some(stack) = crate::services::compose_stacks::find_for(&state.db, user, app_name).await? {
                let log = crate::services::compose_stacks::take_down(&state.db, &stack).await?;
                return Ok(ToolsCallResult::json(&json!({
                    "deleted": true,
                    "compose_project": stack.project_name,
                    "domain": stack.domain,
                    "note": "named volumes are kept",
                    "output": log,
                })));
            }
            return Err(e);
        }
    };
    apps::delete_app(&state.db, app.id, user.id, &state.config.paths).await?;
    // The process must be gone, not just the record: check its port.
    if let Some(port) = app.port {
        if apps::port_in_use(port, std::time::Duration::from_secs(5)).await {
            return Err(AppError::Conflict(format!(
                "The app '{}' was deleted, but something still listens on its port {port} — another process is using it",
                app.name
            )));
        }
    }
    Ok(ToolsCallResult::json(&json!({"deleted": true, "app_name": app.name, "port": app.port, "port_free": true})))
}

/// The env an `update_app_env` call stores. The given map REPLACES the
/// stored one (a name left out is removed); a placeholder value ("[hidden
/// secret: see the panel]", "***") keeps the stored value of that name, and
/// one for a name without a stored value is refused. Pure.
fn new_app_env(mut given: Value, stored: Option<&Value>) -> Result<Value, AppError> {
    if let Value::Object(env) = &mut given {
        crate::mcp::secret_output::restore_placeholders(env, stored)?;
    }
    Ok(given)
}

pub async fn update_app_env(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let app_name = args
        .get("app_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("app_name is required".to_owned()))?;
    let env_vars = args
        .get("env_vars")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("env_vars is required".to_owned()))?;

    let app = lookup_app(app_name, user, state).await?;
    let env_vars = new_app_env(env_vars, app.env_vars.as_ref())?;

    let req = UpdateAppRequest {
        entry_point: args
            .get("entry_point")
            .and_then(|v| v.as_str())
            .map(|s| s.to_owned()),
        env_vars: Some(env_vars),
        startup_mode: None,
        runtime_version: None,
        git_repo_url: None,
        git_branch: None,
        deploy_on_push: None,
        build_command: None,
        deploy_command: None,
        args: None,
        health_check_path: None,
    };

    let updated = apps::update_app(&state.db, app.id, user.id, req).await?;
    Ok(ToolsCallResult::json(&updated))
}

#[cfg(test)]
mod tests {
    use super::new_app_env;
    use crate::mcp::secret_output::HIDDEN;
    use serde_json::json;

    /// `update_app_env` with a hidden secret sent back as its
    /// placeholder keeps the secret; a name left out is removed, a new
    /// value replaces, a placeholder for an unknown name is refused.
    #[test]
    fn update_app_env_keeps_hidden_secrets() {
        let stored = json!({"DB_PASSWORD": "s3cret", "OLD": "1", "PORT": "3000"});
        let given = json!({"DB_PASSWORD": HIDDEN, "PORT": "4000", "NEW": "x"});
        let env = new_app_env(given, Some(&stored)).unwrap();
        assert_eq!(env, json!({"DB_PASSWORD": "s3cret", "PORT": "4000", "NEW": "x"}), "OLD (left out) is gone, the secret is kept");
        let e = new_app_env(json!({"API_TOKEN": HIDDEN}), Some(&stored)).unwrap_err().to_string();
        assert!(e.contains("API_TOKEN") && e.contains("no stored value"), "{e}");
        assert!(new_app_env(json!({"API_TOKEN": "***"}), None).is_err());
        // The tool passes the result as the new env (replace, not merge).
        let src = include_str!("database_apps.rs");
        let body = &src[src.find("pub async fn update_app_env(").unwrap()..];
        assert!(body.find("new_app_env(env_vars, app.env_vars.as_ref())").unwrap() < body.find("env_vars: Some(env_vars)").unwrap());
    }
}
