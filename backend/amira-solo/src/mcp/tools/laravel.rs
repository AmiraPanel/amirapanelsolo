//! MCP tools for Laravel management — migrate, seed, cache clear.

use std::sync::Arc;

use serde_json::Value;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::laravel;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "laravel_migrate".into(),
            description: "Run Laravel database migrations on an install.".into(),
            input_schema: schema(
                &[("install_id", "UUID of the Laravel installation", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "laravel_seed".into(),
            description: "Run Laravel database seeders on an install.".into(),
            input_schema: schema(
                &[("install_id", "UUID of the Laravel installation", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "laravel_cache_clear".into(),
            description: "Clear all Laravel caches (config, route, view, app) on an install."
                .into(),
            input_schema: schema(
                &[("install_id", "UUID of the Laravel installation", str_type())],
                &[],
            ),
        },
    ]
}

// ── Handlers ──────────────────────────────────────────────────────────────

fn parse_install_id(args: &Value) -> Result<Uuid, AppError> {
    args.get("install_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("install_id is required".into()))?
        .parse()
        .map_err(|_| AppError::BadRequest("install_id must be a valid UUID".into()))
}

pub async fn laravel_migrate(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let id = parse_install_id(&args)?;
    let result = laravel::run_artisan(&state.db, id, user.id, "migrate").await?;
    Ok(ToolsCallResult::json(&result))
}

pub async fn laravel_seed(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let id = parse_install_id(&args)?;
    let result = laravel::run_artisan(&state.db, id, user.id, "db:seed").await?;
    Ok(ToolsCallResult::json(&result))
}

pub async fn laravel_cache_clear(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let id = parse_install_id(&args)?;
    // Clear all cache types, continuing on partial failure
    let mut output = String::new();
    let mut had_errors = false;
    for cmd in &["cache:clear", "config:clear", "route:clear", "view:clear"] {
        match laravel::run_artisan(&state.db, id, user.id, cmd).await {
            Ok(result) => {
                output.push_str(&format!("$ php artisan {cmd}\n{}\n\n", result.output));
            }
            Err(e) => {
                output.push_str(&format!("$ php artisan {cmd}\nERROR: {e}\n\n"));
                had_errors = true;
            }
        }
    }
    if had_errors {
        output.push_str("WARNING: Some cache clear commands failed.\n");
    }
    Ok(ToolsCallResult::text(output))
}
