//! Read-only MCP tools — list_domains, get_domain, list_databases, etc.

use std::sync::Arc;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{int_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "list_domains".to_owned(),
            description: "List all domains owned by the authenticated user.".to_owned(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "get_domain".to_owned(),
            description: "Get detailed information about a specific domain by name or ID."
                .to_owned(),
            input_schema: schema(&[("domain", "Domain name or UUID", str_type())], &[]),
        },
        ToolDef {
            name: "list_databases".to_owned(),
            description: "List all databases owned by the authenticated user.".to_owned(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "list_apps".to_owned(),
            description: "List all Node.js/Python apps running for the authenticated user."
                .to_owned(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "list_containers".to_owned(),
            description: "List all Docker containers for the authenticated user.".to_owned(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "get_disk_usage".to_owned(),
            description: "Get disk usage summary for the authenticated user's account.".to_owned(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "get_logs".to_owned(),
            description: "Get web server error/access logs or app logs for a domain.".to_owned(),
            input_schema: schema(
                &[("domain", "Domain name", str_type())],
                &[
                    (
                        "log_type",
                        "Log type: 'error' (default), 'access', or 'app'",
                        str_type(),
                    ),
                    (
                        "lines",
                        "Number of lines to return (default 100, max 500)",
                        int_type(),
                    ),
                ],
            ),
        },
        ToolDef {
            name: "get_deploy_status".to_owned(),
            description: "Get recent MCP deployment history for the authenticated user.".to_owned(),
            input_schema: schema(
                &[],
                &[
                    (
                        "limit",
                        "Number of entries (default 10, max 50)",
                        int_type(),
                    ),
                    ("domain", "Filter by domain name", str_type()),
                ],
            ),
        },
    ]
}

// ── Tool implementations ──────────────────────────────────────────

pub async fn list_domains(
    _args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domains = crate::services::domains::list_account_domains(&state.db, user.id).await?;
    // Whether each site is served now (a site MiraServe set aside is not
    // listed as active and online).
    let paths = &state.config.paths;
    let mut out = Vec::with_capacity(domains.len());
    let plain_http = crate::services::domains::plain_http_now();
    for d in domains {
        let mut d = crate::services::domains::with_offline_and(paths, d, plain_http);
        if d.site_offline {
            d.offline_reason = crate::services::nginx::site_offline_reason(paths, &d.domain).await;
        }
        out.push(d);
    }
    Ok(ToolsCallResult::json(&out))
}

pub async fn get_domain(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_ref = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    // Try UUID first, then lookup by name — always filter by account_id.
    let domain = if let Ok(id) = Uuid::parse_str(domain_ref) {
        sqlx::query_as::<_, crate::models::Domain>(
            "SELECT * FROM domains WHERE id = $1 AND (account_id = $2 OR $3)",
        )
        .bind(id)
        .bind(user.id)
        .bind(user.role == "admin")
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound)?
    } else {
        sqlx::query_as::<_, crate::models::Domain>(
            "SELECT * FROM domains WHERE domain = $1 AND (account_id = $2 OR $3)",
        )
        .bind(domain_ref)
        .bind(user.id)
        .bind(user.role == "admin")
        .fetch_optional(&state.db)
        .await?
        .ok_or(AppError::NotFound)?
    };

    let mut domain = crate::services::domains::with_offline(&state.config.paths, domain);
    domain.offline_reason = crate::services::nginx::site_offline_reason(&state.config.paths, &domain.domain).await;
    Ok(ToolsCallResult::json(&domain))
}

pub async fn list_databases(
    _args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let dbs = sqlx::query_as::<_, crate::models::database::ManagedDatabase>(
        "SELECT * FROM databases WHERE account_id = $1 ORDER BY name",
    )
    .bind(user.id)
    .fetch_all(&state.db)
    .await?;

    // Return without password fields (already handled by #[serde(skip_serializing)]).
    Ok(ToolsCallResult::json(&dbs))
}

pub async fn list_apps(
    _args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let mut apps = sqlx::query_as::<_, crate::models::app::App>(
        "SELECT a.* FROM apps a JOIN domains d ON a.domain_id = d.id \
         WHERE d.account_id = $1 ORDER BY a.name",
    )
    .bind(user.id)
    .fetch_all(&state.db)
    .await?;
    // "running" must mean that something runs.
    crate::services::apps::refresh_status(&state.db, &mut apps).await;

    Ok(ToolsCallResult::json(&apps))
}

pub async fn list_containers(
    _args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let containers = sqlx::query_as::<_, crate::models::docker::DockerContainer>(
        "SELECT * FROM docker_containers WHERE account_id = $1 AND status != 'deleted' ORDER BY name",
    )
    .bind(user.id)
    .fetch_all(&state.db)
    .await?;
    let containers = crate::services::docker::with_live_states(containers).await;

    // Redact env_vars in the listing to avoid leaking secrets.
    let mut results: Vec<serde_json::Value> = Vec::with_capacity(containers.len());
    for container in &containers {
        let mut val = serde_json::to_value(container)
            .map_err(|e| AppError::Internal(format!("serialize: {e}")))?;
        if let Some(env_obj) = val.get_mut("env_vars").and_then(|v| v.as_object_mut()) {
            for (_key, v) in env_obj.iter_mut() {
                *v = serde_json::json!("***");
            }
        }
        // Keep only the tail of the last build log: full logs (often 50k+
        // chars each) made this listing too big for AI clients to read.
        trim_build_log(&mut val);
        results.push(val);
    }

    // Docker Compose stacks (deploy_compose) are listed too; remove one with
    // docker_remove / delete_app, giving its project name or domain.
    for stack in crate::services::compose_stacks::list(&state.db, user.id).await? {
        results.push(serde_json::json!({
            "kind": "compose_stack",
            "name": stack.project_name,
            "domain": stack.domain,
            "project_dir": stack.project_dir,
            "created_at": stack.created_at,
            "updated_at": stack.updated_at,
        }));
    }

    Ok(ToolsCallResult::json(&results))
}

/// Cut `last_build_log` down to its last lines so a container listing stays
/// small; get_deploy_status / container_logs return full output when needed.
fn trim_build_log(val: &mut serde_json::Value) {
    const MAX: usize = 1500;
    let Some(obj) = val.as_object_mut() else { return };
    let Some(log) = obj.get("last_build_log").and_then(|v| v.as_str()) else {
        return;
    };
    if log.len() <= MAX {
        return;
    }
    let mut start = log.len() - MAX;
    while !log.is_char_boundary(start) {
        start += 1;
    }
    let tail = format!("…[{} earlier chars omitted]\n{}", start, &log[start..]);
    obj.insert("last_build_log".to_owned(), serde_json::Value::String(tail));
}

pub async fn get_disk_usage(
    _args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let account = crate::services::accounts::get_account(&state.db, user.id).await?;

    let sys_user = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Internal("Account has no system username".to_owned()))?;

    let home_dir = format!("{}/{sys_user}", state.config.paths.home_base);

    // Use du to get actual usage.
    let output = crate::sudo::Sudo::new()
        .args(["du", "-sb", "--", &home_dir])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("du failed: {e}")))?;

    let used_bytes: u64 = if output.status.success() {
        String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    } else {
        0
    };

    let used_mb = used_bytes / (1024 * 1024);

    Ok(ToolsCallResult::json(&json!({
        "home_directory": home_dir,
        "used_bytes": used_bytes,
        "used_mb": used_mb,
    })))
}

pub async fn get_logs(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let log_type = args
        .get("log_type")
        .and_then(|v| v.as_str())
        .unwrap_or("error");

    // Validate log_type to prevent path injection.
    if !matches!(log_type, "error" | "access" | "app") {
        return Err(AppError::Validation(
            "log_type must be 'error', 'access', or 'app'".to_owned(),
        ));
    }

    let lines = args
        .get("lines")
        .and_then(|v| v.as_i64())
        .unwrap_or(100)
        .min(500) as usize;

    // Verify ownership.
    let domain = sqlx::query_as::<_, crate::models::Domain>(
        "SELECT * FROM domains WHERE domain = $1 AND (account_id = $2 OR $3)",
    )
    .bind(domain_name)
    .bind(user.id)
    .bind(user.role == "admin")
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)?;

    let account = crate::services::accounts::get_account(&state.db, domain.account_id).await?;
    let sys_user = account.system_username.as_deref().unwrap_or("amira");

    // MiraServe variant: no web server error log per site (a file of that
    // name may be left from before a switch — never shown as current).
    if !matches!(log_type, "access" | "app") {
        if let Some(note) = crate::services::webserver::no_site_error_log(crate::services::webserver::current()) {
            return Ok(ToolsCallResult::text(note.to_owned()));
        }
    }
    // Nginx log paths (Solo uses Nginx instead of OLS).
    let log_path = match log_type {
        "access" => crate::services::webserver::site_access_log(&domain_name),
        "app" => format!("/home/{sys_user}/.pm2/logs/{domain_name}-error.log"),
        _ => format!("/var/log/nginx/{}.error.log", domain_name),
    };

    // The panel's own per-site logs (MiraServe) are read without sudo.
    let output = if crate::services::webserver::site_logs_are_panels() && log_path.starts_with(&format!("{}/", crate::services::webserver::site_log_dir())) {
        tokio::process::Command::new("tail").args(["-n", &lines.to_string(), "--", &log_path]).output().await
    } else {
        crate::sudo::Sudo::new()
        .args(["tail", "-n", &lines.to_string(), &log_path])
        .output()
        .await
    }
    .map_err(|e| AppError::SystemCommand(format!("tail failed: {e}")))?;

    let log_content = if output.status.success() {
        String::from_utf8_lossy(&output.stdout).to_string()
    } else {
        format!("Log file not found or empty: {log_path}")
    };

    Ok(ToolsCallResult::text(log_content))
}

pub async fn get_deploy_status(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let limit = args
        .get("limit")
        .and_then(|v| v.as_i64())
        .unwrap_or(10)
        .min(50);

    let domain_filter = args.get("domain").and_then(|v| v.as_str());

    #[derive(serde::Serialize, sqlx::FromRow)]
    struct DeployEntry {
        id: i64,
        tool_name: String,
        domain: Option<String>,
        success: bool,
        duration_ms: Option<i32>,
        error_message: Option<String>,
        created_at: chrono::DateTime<chrono::Utc>,
    }

    let entries = if let Some(domain) = domain_filter {
        sqlx::query_as::<_, DeployEntry>(
            "SELECT id, tool_name, domain, success, duration_ms, error_message, created_at \
             FROM mcp_deploy_log WHERE account_id = $1 AND domain = $2 \
             ORDER BY created_at DESC LIMIT $3",
        )
        .bind(user.id)
        .bind(domain)
        .bind(limit)
        .fetch_all(&state.db)
        .await?
    } else {
        sqlx::query_as::<_, DeployEntry>(
            "SELECT id, tool_name, domain, success, duration_ms, error_message, created_at \
             FROM mcp_deploy_log WHERE account_id = $1 \
             ORDER BY created_at DESC LIMIT $2",
        )
        .bind(user.id)
        .bind(limit)
        .fetch_all(&state.db)
        .await?
    };

    Ok(ToolsCallResult::json(&entries))
}
