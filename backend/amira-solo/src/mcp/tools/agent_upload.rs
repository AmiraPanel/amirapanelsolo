//! MCP tools for large file uploads by AI agents (services::agent_upload).

use std::sync::Arc;

use serde_json::Value;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::agent_upload::{self, OpenRequest};
use crate::services::api_keys::{permissions_allow, ApiScope};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, int_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "upload_open".to_owned(),
            description: concat!(
                "Upload a large or binary file to a site — project archives, images and media, ",
                "database dumps, backups, anything over about 1 MB. Never put such content into ",
                "update_files or other tools. Needs a terminal on the machine that has the file ",
                "(Claude Code, Cursor, Codex…). For a folder, pack it first (tar czf project.tar.gz DIR ",
                "or zip -r project.zip DIR) and pass extract: true. For a .sql/.sql.gz dump, pass ",
                "import_into with the database name. Give the file's size in bytes and its SHA-256 ",
                "(sha256sum FILE; shasum -a 256 FILE on macOS). The result has a command that sends the ",
                "file in pieces and resumes after a dropped connection — run it as given; the session ",
                "closes by itself when the last byte arrives, then reports where the file went. ",
                "Without a terminal, ask the user to use the panel's File Manager instead."
            )
            .to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain the file belongs to", str_type()),
                    ("path", "Destination file path inside the site's document root, e.g. wp-content/uploads/media.zip", str_type()),
                    ("size", "File size in bytes", int_type()),
                    ("sha256", "SHA-256 of the file, hex", str_type()),
                ],
                &[
                    ("overwrite", "Replace an existing file at path (default false)", bool_type()),
                    ("extract", "Unpack the archive (.zip, .tar, .tar.gz, .tgz) into the folder it is uploaded to", bool_type()),
                    ("import_into", "Import this .sql/.sql.gz dump into the named database of the account (the dump is removed afterwards). A dump of a PostGIS database needs PostGIS switched on for that database first; the import never switches it on", str_type()),
                ],
            ),
        },
        ToolDef {
            name: "upload_status".to_owned(),
            description: "Check an upload started with upload_open: bytes received so far, then complete (where the file went, and any extract/import result) or failed with the reason.".to_owned(),
            input_schema: schema(&[("upload_id", "upload_id returned by upload_open", str_type())], &[]),
        },
        ToolDef {
            name: "upload_cancel".to_owned(),
            description: "Cancel an open upload session and delete what was received.".to_owned(),
            input_schema: schema(&[("upload_id", "upload_id returned by upload_open", str_type())], &[]),
        },
    ]
}

fn id_arg(args: &Value) -> Result<uuid::Uuid, AppError> {
    args.get("upload_id")
        .and_then(|v| v.as_str())
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .ok_or_else(|| AppError::BadRequest("upload_id is required".to_owned()))
}

pub async fn upload_open(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let s = |k: &str| args.get(k).and_then(|v| v.as_str());
    let b = |k: &str| args.get(k).and_then(Value::as_bool).unwrap_or(false);
    let domain = s("domain").ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let path = s("path").ok_or_else(|| AppError::BadRequest("path is required".to_owned()))?;
    let sha256 = s("sha256").ok_or_else(|| AppError::BadRequest("sha256 is required".to_owned()))?;
    let size = args
        .get("size")
        .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|t| t.parse().ok())))
        .ok_or_else(|| AppError::BadRequest("size (bytes) is required".to_owned()))?;
    let import_into = s("import_into").filter(|v| !v.trim().is_empty());
    if import_into.is_some() && !permissions_allow(user.api_permissions.as_ref(), ApiScope::Manage) {
        return Err(AppError::Forbidden);
    }
    let out = agent_upload::open(
        state,
        user,
        OpenRequest { domain, path, size, sha256, overwrite: b("overwrite"), extract: b("extract"), import_into },
    )
    .await?;
    Ok(ToolsCallResult::json(&out))
}

pub async fn upload_status(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let s = agent_upload::status_for_user(&state.db, user, id_arg(&args)?).await?;
    Ok(ToolsCallResult::json(&s))
}

pub async fn upload_cancel(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let s = agent_upload::cancel(&state.db, id_arg(&args)?, None, Some(user)).await?;
    Ok(ToolsCallResult::json(&s))
}
