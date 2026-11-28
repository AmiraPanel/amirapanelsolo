//! MCP tools for file management within domain document roots.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::files;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{int_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "list_files".to_owned(),
            description: "List files and directories in a domain's document root.".to_owned(),
            input_schema: schema(
                &[("domain", "Domain name", str_type())],
                &[("path", "Relative path within docroot (default '/')", str_type())],
            ),
        },
        ToolDef {
            name: "read_file".to_owned(),
            description: "Read the content of a file in a domain's document root.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("path", "Relative file path within docroot", str_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "delete_files".to_owned(),
            description: "Delete a file or directory in a domain's document root.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("path", "Relative path to delete", str_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "find_files".to_owned(),
            description:
                "Search for files by name pattern in a domain's document root. Uses glob-style matching."
                    .to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("pattern", "File name pattern (e.g. '*.php', 'index.*')", str_type()),
                ],
                &[
                    ("path", "Relative subdirectory to search in (default '/')", str_type()),
                    ("max_results", "Maximum number of results (default 500)", int_type()),
                ],
            ),
        },
    ]
}

/// Resolve domain to its docroot via `deploy::resolve_domain_context`.
async fn get_docroot(
    domain_name: &str,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<String, AppError> {
    let (docroot, _sys_user, _domain) =
        super::deploy::resolve_domain_context(domain_name, user, state).await?;
    Ok(docroot)
}

pub async fn list_files(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("/");

    let docroot = get_docroot(domain_name, user, state).await?;
    let entries = files::list_directory(&docroot, path).await?;
    Ok(ToolsCallResult::json(&entries))
}

pub async fn read_file(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let path = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("path is required".to_owned()))?;

    let docroot = get_docroot(domain_name, user, state).await?;
    let content = files::read_content(&docroot, path).await?;
    Ok(ToolsCallResult::text(content))
}

pub async fn delete_files(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let path = args
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("path is required".to_owned()))?;

    let docroot = get_docroot(domain_name, user, state).await?;
    files::delete(&docroot, path).await?;
    Ok(ToolsCallResult::json(&json!({"deleted": true})))
}

pub async fn find_files(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let pattern = args
        .get("pattern")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("pattern is required".to_owned()))?;
    let rel_path = args.get("path").and_then(|v| v.as_str()).unwrap_or("/");
    let max_results = args
        .get("max_results")
        .and_then(|v| v.as_i64())
        .unwrap_or(500)
        .clamp(0, 500) as usize;

    // Validate pattern — reject shell metacharacters as defense-in-depth
    if pattern.contains(|c: char| matches!(c, ';' | '|' | '&' | '$' | '`' | '\n' | '\r')) {
        return Err(AppError::BadRequest(
            "pattern contains invalid characters".to_owned(),
        ));
    }

    let (docroot, sys_username, _domain) =
        super::deploy::resolve_domain_context(domain_name, user, state).await?;
    let safe_path = files::resolve_safe_path(&docroot, rel_path)?;

    let output = crate::sudo::Sudo::new()
        .args([
            "-u",
            &sys_username,
            "find",
            safe_path
                .to_str()
                .ok_or_else(|| AppError::Internal("Path is not valid UTF-8".to_owned()))?,
        ])
        .args(["-maxdepth", "20"])
        .args(["-name", pattern])
        .args(["-not", "-path", "*/node_modules/*"])
        .args(["-not", "-path", "*/.git/*"])
        .output()
        .await
        .map_err(|e| AppError::Internal(format!("find command failed: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let docroot_prefix = format!("{}/", docroot.trim_end_matches('/'));

    let results: Vec<&str> = stdout
        .lines()
        .map(|line| line.strip_prefix(&docroot_prefix).unwrap_or(line))
        .take(max_results)
        .collect();

    Ok(ToolsCallResult::json(&json!({
        "files": results,
        "count": results.len(),
    })))
}
