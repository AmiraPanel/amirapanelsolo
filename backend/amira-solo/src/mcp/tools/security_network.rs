//! MCP tools for firewall and fail2ban management.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::{fail2ban, firewall};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{int_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "firewall_status".into(),
            description: "Get current UFW firewall status and rules.".into(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "firewall_allow".into(),
            description: "Allow an IP/CIDR or port through the firewall.".into(),
            input_schema: schema(
                &[(
                    "target",
                    "IP address, CIDR range, or port number to allow",
                    str_type(),
                )],
                &[
                    (
                        "port",
                        "Port to allow for the IP (only when target is an IP)",
                        str_type(),
                    ),
                    ("comment", "Rule comment", str_type()),
                ],
            ),
        },
        ToolDef {
            name: "firewall_deny".into(),
            description: "Deny an IP/CIDR or port through the firewall.".into(),
            input_schema: schema(
                &[(
                    "target",
                    "IP address, CIDR range, or port number to deny",
                    str_type(),
                )],
                &[
                    (
                        "port",
                        "Port to deny for the IP (only when target is an IP)",
                        str_type(),
                    ),
                    ("comment", "Rule comment", str_type()),
                ],
            ),
        },
        ToolDef {
            name: "firewall_delete_rule".into(),
            description: "Delete a firewall rule by its number.".into(),
            input_schema: schema(
                &[(
                    "rule_number",
                    "Rule number to delete (from firewall_status)",
                    int_type(),
                )],
                &[],
            ),
        },
        ToolDef {
            name: "fail2ban_status".into(),
            description: "Get fail2ban status: active jails (each with a plain-language description of what it \
                protects against — e.g. amira-postfix-relay = machines that try to send spam through this server), \
                banned IPs per jail and the whitelist."
                .into(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "fail2ban_unban".into(),
            description: "Unban an IP from a fail2ban jail.".into(),
            input_schema: schema(
                &[
                    ("jail", "Jail name (e.g. 'sshd')", str_type()),
                    ("ip", "IP address to unban", str_type()),
                ],
                &[],
            ),
        },
    ]
}

// ── Handlers ──────────────────────────────────────────────────────────────

pub async fn firewall_status(
    _args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let status = firewall::get_status().await?;
    Ok(ToolsCallResult::json(&status))
}

pub async fn firewall_allow(
    args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let target = args
        .get("target")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("target is required".into()))?;
    let port = args.get("port").and_then(|v| v.as_str());
    let comment = args.get("comment").and_then(|v| v.as_str());

    if firewall::validate_ip(target).is_ok() {
        firewall::allow_ip(target, port, comment).await?;
    } else if firewall::validate_port(target).is_ok() {
        firewall::allow_port(target, comment).await?;
    } else {
        return Err(AppError::BadRequest(
            "target must be a valid IP/CIDR or port number".into(),
        ));
    }

    Ok(ToolsCallResult::json(
        &json!({"allowed": true, "target": target}),
    ))
}

pub async fn firewall_deny(
    args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let target = args
        .get("target")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("target is required".into()))?;
    let port = args.get("port").and_then(|v| v.as_str());
    let comment = args.get("comment").and_then(|v| v.as_str());

    if firewall::validate_ip(target).is_ok() {
        firewall::deny_ip(target, port, comment).await?;
    } else if firewall::validate_port(target).is_ok() {
        firewall::deny_port(target, comment).await?;
    } else {
        return Err(AppError::BadRequest(
            "target must be a valid IP/CIDR or port number".into(),
        ));
    }

    Ok(ToolsCallResult::json(
        &json!({"denied": true, "target": target}),
    ))
}

pub async fn firewall_delete_rule(
    args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let rule_number =
        args.get("rule_number")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| AppError::BadRequest("rule_number is required".into()))? as i32;
    firewall::delete_rule(rule_number).await?;
    Ok(ToolsCallResult::json(&json!({"deleted": true})))
}

pub async fn fail2ban_status(
    _args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let status = fail2ban::get_status().await?;
    Ok(ToolsCallResult::json(&status))
}

pub async fn fail2ban_unban(
    args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let jail = args
        .get("jail")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("jail is required".into()))?;
    let ip = args
        .get("ip")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("ip is required".into()))?;
    fail2ban::unban_ip(jail, ip).await?;
    Ok(ToolsCallResult::json(
        &json!({"unbanned": true, "jail": jail, "ip": ip}),
    ))
}
