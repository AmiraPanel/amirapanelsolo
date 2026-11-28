//! MCP Nginx management tools — status, site management, config viewing,
//! SSL management, cache control, and log access.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::{nginx, nginx_includes, ssl};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{int_type, resolve_domain, schema, str_type};

/// Return all Nginx-related tool definitions.
pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "nginx_status".to_owned(),
            description: "Get Nginx server status including version, running state, \
                          config validity, and list of enabled sites."
                .to_owned(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "nginx_manage".to_owned(),
            description: "Manage the web server (Nginx, or MiraServe where that runs): reload config, test config syntax, or \
                          enable/disable a site. Actions: 'reload', 'test', \
                          'enable_site', 'disable_site'."
                .to_owned(),
            input_schema: schema(
                &[(
                    "action",
                    "Action: 'reload', 'test', 'enable_site', 'disable_site'",
                    str_type(),
                )],
                &[(
                    "domain",
                    "Domain name (required for enable_site/disable_site)",
                    str_type(),
                )],
            ),
        },
        ToolDef {
            name: "nginx_view_config".to_owned(),
            description: "View Nginx configuration files. Targets: 'main' (nginx.conf), \
                          'panel' (amira-solo-panel.conf), 'domain' (site config for a domain), \
                          'includes' (list include snippets for a domain)."
                .to_owned(),
            input_schema: schema(
                &[(
                    "target",
                    "Config target: 'main', 'panel', 'domain', 'includes'",
                    str_type(),
                )],
                &[(
                    "domain",
                    "Domain name (required for 'domain' and 'includes' targets)",
                    str_type(),
                )],
            ),
        },
        ToolDef {
            name: "ssl_status".to_owned(),
            description: "List all SSL certificates with their status, issuer, \
                          expiry dates, and auto-renew settings."
                .to_owned(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "ssl_request".to_owned(),
            description: "Request a new Let's Encrypt SSL certificate for a domain. \
                          The domain must exist and have DNS pointing to this server."
                .to_owned(),
            input_schema: schema(
                &[("domain", "Domain name to issue SSL for", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "nginx_purge_cache".to_owned(),
            description: "Purge the Nginx proxy/fastcgi cache for a specific domain.".to_owned(),
            input_schema: schema(
                &[("domain", "Domain name to purge cache for", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "nginx_access_log".to_owned(),
            description: "Read recent web server access or error log entries for a domain (Nginx; on a MiraServe server only the access log exists per site).".to_owned(),
            input_schema: schema(
                &[("domain", "Domain name", str_type())],
                &[
                    (
                        "log_type",
                        "Log type: 'access' or 'error' (default 'error')",
                        str_type(),
                    ),
                    (
                        "lines",
                        "Number of lines to return (default 50, max 200)",
                        int_type(),
                    ),
                ],
            ),
        },
    ]
}

// ── Tool implementations ──────────────────────────────────────────

/// Get Nginx status: version, running state, config test, enabled sites.
pub async fn nginx_status(
    _args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let version = nginx::get_version()
        .await
        .unwrap_or_else(|_| "unknown".into());
    let running = nginx::is_running().await;
    let config_ok = nginx::test_nginx_config().await.is_ok();

    // List enabled sites from /etc/nginx/sites-enabled/ (MiraServe variant:
    // the sites in the panel's records).
    let mut sites = Vec::new();
    if crate::services::webserver::is_miraserve() {
        sites = crate::services::webserver::miraserve::enabled_sites().await;
    } else if let Ok(mut entries) = tokio::fs::read_dir("/etc/nginx/sites-enabled").await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            if let Some(name) = entry.file_name().to_str() {
                sites.push(name.to_owned());
            }
        }
    }
    sites.sort();
    let sites_count = sites.len();

    Ok(ToolsCallResult::json(&json!({
        "version": version,
        "running": running,
        "config_valid": config_ok,
        "enabled_sites": sites,
        "sites_count": sites_count,
    })))
}

/// Manage Nginx: reload, test, enable/disable sites.
pub async fn nginx_manage(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("action is required".to_owned()))?;

    match action {
        "reload" => {
            nginx::reload_nginx().await?;
            let server = crate::services::webserver::label();
            Ok(ToolsCallResult::json(&json!({
                "status": "reloaded",
                "web_server": server,
                "message": format!("{server} configuration reloaded successfully"),
            })))
        }
        "test" => {
            match nginx::test_nginx_config().await {
                Ok(()) => Ok(ToolsCallResult::json(&json!({
                    "valid": true,
                    "web_server": crate::services::webserver::label(),
                    "message": format!("{} configuration is OK", crate::services::webserver::label()),
                }))),
                Err(e) => Ok(ToolsCallResult::json(&json!({
                    "valid": false,
                    "message": format!("Config test failed: {e}"),
                }))),
            }
        }
        "enable_site" => {
            let domain_name = args
                .get("domain")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AppError::BadRequest("domain is required for enable_site".to_owned())
                })?;

            // Verify domain ownership.
            let _domain = resolve_domain(domain_name, user, state).await?;

            nginx::enable_site(&state.config.paths, domain_name).await?;
            let _ = nginx::reload_nginx().await;

            Ok(ToolsCallResult::json(&json!({
                "status": "enabled",
                "domain": domain_name,
                "message": format!("Site {domain_name} enabled and {} reloaded", crate::services::webserver::label()),
            })))
        }
        "disable_site" => {
            let domain_name = args
                .get("domain")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AppError::BadRequest("domain is required for disable_site".to_owned())
                })?;

            // Verify domain ownership.
            let _domain = resolve_domain(domain_name, user, state).await?;

            nginx::disable_site(&state.config.paths, domain_name).await?;
            let _ = nginx::reload_nginx().await;

            Ok(ToolsCallResult::json(&json!({
                "status": "disabled",
                "domain": domain_name,
                "message": format!("Site {domain_name} disabled and {} reloaded", crate::services::webserver::label()),
            })))
        }
        _ => Err(AppError::BadRequest(format!(
            "unknown nginx_manage action: {action}. Use 'reload', 'test', 'enable_site', or 'disable_site'"
        ))),
    }
}

/// View Nginx configuration files.
pub async fn nginx_view_config(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let target = args
        .get("target")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("target is required".to_owned()))?;

    // The main and panel configs are the server's, not a site's: only the
    // administrator (an admin's key without the admin scope arrives here as
    // role "user", see dispatch_tool_as).
    if matches!(target, "main" | "panel") && user.role != "admin" {
        return Err(AppError::Forbidden);
    }

    match target {
        "main" => {
            let content = nginx::sudo_read_config("/etc/nginx/nginx.conf").await?;
            Ok(ToolsCallResult::json(&json!({
                "target": "main",
                "path": "/etc/nginx/nginx.conf",
                "content": content,
            })))
        }
        "panel" => {
            let content =
                nginx::sudo_read_config("/etc/nginx/sites-available/amira-solo-panel.conf").await?;
            Ok(ToolsCallResult::json(&json!({
                "target": "panel",
                "path": "/etc/nginx/sites-available/amira-solo-panel.conf",
                "content": content,
            })))
        }
        "domain" => {
            let domain_name = args.get("domain").and_then(|v| v.as_str()).ok_or_else(|| {
                AppError::BadRequest("domain is required for 'domain' target".to_owned())
            })?;

            // Verify ownership.
            let _domain = resolve_domain(domain_name, user, state).await?;

            let path = format!("/etc/nginx/sites-available/{domain_name}.conf");
            let content = nginx::sudo_read_config(&path).await?;

            Ok(ToolsCallResult::json(&json!({
                "target": "domain",
                "domain": domain_name,
                "path": path,
                "content": content,
            })))
        }
        "includes" => {
            let domain_name = args.get("domain").and_then(|v| v.as_str()).ok_or_else(|| {
                AppError::BadRequest("domain is required for 'includes' target".to_owned())
            })?;

            // Verify ownership.
            let _domain = resolve_domain(domain_name, user, state).await?;

            let includes = nginx_includes::list_includes(&state.config.paths, domain_name).await?;
            let count = includes.len();

            Ok(ToolsCallResult::json(&json!({
                "target": "includes",
                "domain": domain_name,
                "snippets": includes,
                "count": count,
            })))
        }
        _ => Err(AppError::BadRequest(format!(
            "unknown target: {target}. Use 'main', 'panel', 'domain', or 'includes'"
        ))),
    }
}

/// List all SSL certificates with status.
pub async fn ssl_status(
    _args: Value,
    _user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let certs = ssl::list_all_certificates(&state.db).await?;
    let total = certs.len();

    Ok(ToolsCallResult::json(&json!({
        "certificates": certs,
        "total": total,
    })))
}

/// Request a Let's Encrypt SSL certificate for a domain.
pub async fn ssl_request(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;

    let ssl_config = state
        .config
        .ssl
        .as_ref()
        .ok_or_else(|| AppError::Internal("SSL not configured on server".to_owned()))?;

    let status = ssl::request_ssl(
        &state.db,
        domain.id,
        ssl_config,
        &state.config.paths,
        state.config.dns.as_ref(),
        true, // auto_renew
    )
    .await?;

    Ok(ToolsCallResult::json(&json!({
        "status": "certificate_issued",
        "domain": domain_name,
        "ssl_enabled": status.ssl_enabled,
        "issuer": status.issuer,
        "valid_from": status.valid_from,
        "valid_until": status.valid_until,
        "auto_renew": status.auto_renew,
        "days_until_expiry": status.days_until_expiry,
    })))
}

/// Purge Nginx cache for a domain.
pub async fn nginx_purge_cache(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    // Verify ownership.
    let _domain = resolve_domain(domain_name, user, state).await?;

    // MiraServe variant: there is no page cache — say so instead of "purged".
    crate::services::webserver::require_nginx("cache")?;
    nginx::purge_cache(domain_name).await?;

    Ok(ToolsCallResult::json(&json!({
        "status": "purged",
        "domain": domain_name,
        "message": format!("Cache purged for {domain_name}"),
    })))
}

/// Read recent Nginx access or error log entries for a domain.
pub async fn nginx_access_log(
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
    if !matches!(log_type, "access" | "error") {
        return Err(AppError::Validation(
            "log_type must be 'access' or 'error'".to_owned(),
        ));
    }

    let lines = args
        .get("lines")
        .and_then(|v| v.as_i64())
        .unwrap_or(50)
        .clamp(0, 200) as usize;

    // Verify ownership.
    let _domain = resolve_domain(domain_name, user, state).await?;

    // MiraServe variant: no error log per site. A file of that name can be
    // left from before a switch; its old lines are not this site's errors.
    if log_type == "error" {
        if let Some(note) = crate::services::webserver::no_site_error_log(crate::services::webserver::current()) {
            return Ok(ToolsCallResult::json(&json!({
                "domain": domain_name,
                "log_type": log_type,
                "web_server": crate::services::webserver::label(),
                "lines_requested": lines,
                "content": "",
                "note": note,
            })));
        }
    }
    let log_path = if log_type == "access" {
        crate::services::webserver::site_access_log(&domain_name)
    } else {
        format!("/var/log/nginx/{domain_name}.{log_type}.log")
    };

    // The panel's own per-site logs (MiraServe) are read without sudo.
    let output = if crate::services::webserver::site_logs_are_panels() && log_type == "access" {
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

    Ok(ToolsCallResult::json(&json!({
        "domain": domain_name,
        "log_type": log_type,
        "web_server": crate::services::webserver::label(),
        "path": log_path,
        "lines_requested": lines,
        "content": log_content,
    })))
}
