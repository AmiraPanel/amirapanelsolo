//! MCP tools for SSH key management.

use std::sync::Arc;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::ssh_key::CreateSshKeyRequest;
use crate::models::AuthUser;
use crate::services::{accounts, ssh_keys};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "list_ssh_keys".into(),
            description: "List all SSH keys for the current account.".into(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "upload_ssh_key".into(),
            description: "Upload a public SSH key.".into(),
            input_schema: schema(
                &[
                    ("name", "Key name/label", str_type()),
                    ("public_key", "SSH public key content", str_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "delete_ssh_key".into(),
            description: "Delete an SSH key by its ID.".into(),
            input_schema: schema(
                &[("key_id", "UUID of the SSH key to delete", str_type())],
                &[],
            ),
        },
    ]
}

// ── Helpers ───────────────────────────────────────────────────────────────

async fn get_system_username(state: &Arc<AppState>, user: &AuthUser) -> Result<String, AppError> {
    let account = accounts::get_account(&state.db, user.id).await?;
    account
        .system_username
        .ok_or_else(|| AppError::BadRequest("Account has no system username".into()))
}

// ── Handlers ──────────────────────────────────────────────────────────────

pub async fn list_ssh_keys(
    _args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let keys = ssh_keys::list_ssh_keys(&state.db, user.id).await?;
    Ok(ToolsCallResult::json(&keys))
}

pub async fn upload_ssh_key(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("name is required".into()))?;
    let public_key = args
        .get("public_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("public_key is required".into()))?;

    let req = CreateSshKeyRequest {
        name: name.to_owned(),
        public_key: public_key.to_owned(),
    };
    let sys_user = get_system_username(state, user).await?;
    let key = ssh_keys::add_and_sync(&state.db, user.id, &sys_user, &req).await?;

    Ok(ToolsCallResult::json(&key))
}

pub async fn delete_ssh_key(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let id: Uuid = args
        .get("key_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("key_id is required".into()))?
        .parse()
        .map_err(|_| AppError::BadRequest("key_id must be a valid UUID".into()))?;

    let sys_user = get_system_username(state, user).await?;
    ssh_keys::delete_and_sync(&state.db, id, user.id, &sys_user).await?;

    Ok(ToolsCallResult::json(&json!({"deleted": true})))
}
