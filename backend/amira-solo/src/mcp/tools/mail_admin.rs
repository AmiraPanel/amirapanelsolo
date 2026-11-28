//! MCP tools for mail server administration — stats, queue, logs, spam config.

use std::sync::Arc;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::{mail_greylisting, mail_logs, mail_queue, mail_stats};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, int_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "email_get_stats".into(),
            description: "Get mail server statistics (sent, received, bounced, spam).".into(),
            input_schema: schema(
                &[],
                &[("hours", "Time window in hours (default 24, max 168)", int_type())],
            ),
        },
        ToolDef {
            name: "email_view_queue".into(),
            description: "View the Postfix mail queue.".into(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "email_view_logs".into(),
            description: "Search mail delivery logs, newest first. Every entry has kind = mail (accepted by this \
                server: delivered, retrying or bounced — real mail) or refused (status rejected: refused at the door \
                before anything was accepted — relay bots, outsiders using a hosted address as sender, spam \
                blocklists, unknown recipients; on a public server mostly spam), a category code and, for common \
                answers, reason (the answer in plain words; detail keeps the raw text). summary counts mail and \
                refused attempts (per category) over the same stretch of log, so report real mail first."
                .into(),
            input_schema: schema(
                &[],
                &[
                    ("from", "Filter by sender address", str_type()),
                    ("to", "Filter by recipient address", str_type()),
                    ("status", "Filter by status (e.g. 'sent', 'bounced', 'deferred', 'rejected')", str_type()),
                    ("kind", "all (default), mail (accepted mail only) or refused (refused attempts only)", str_type()),
                    ("limit", "Max results", int_type()),
                ],
            ),
        },
        ToolDef {
            name: "email_manage_spam".into(),
            description: "Manage greylisting spam config. Actions: get_config, update_config, list_whitelist, add_whitelist, remove_whitelist.".into(),
            input_schema: schema(
                &[("action", "Action: 'get_config', 'update_config', 'list_whitelist', 'add_whitelist', 'remove_whitelist'", str_type())],
                &[
                    ("enabled", "Enable greylisting (for update_config)", bool_type()),
                    ("expire_hours", "Greylist expiry hours (for update_config)", int_type()),
                    ("timeout_minutes", "Greylist timeout minutes (for update_config)", int_type()),
                    ("domain", "Domain to whitelist (for add_whitelist)", str_type()),
                    ("whitelist_id", "UUID of whitelist entry (for remove_whitelist)", str_type()),
                ],
            ),
        },
    ]
}

// ── Handlers ──────────────────────────────────────────────────────────────

pub async fn email_get_stats(
    args: Value,
    _user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let query = mail_stats::StatsQuery {
        hours: args.get("hours").and_then(|v| v.as_u64()),
    };
    let stats = mail_stats::get_statistics(&query, &state.http_client).await?;
    Ok(ToolsCallResult::json(&stats))
}

pub async fn email_view_queue(
    _args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let queue = mail_queue::list_queue().await?;
    Ok(ToolsCallResult::json(&queue))
}

pub async fn email_view_logs(
    args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let query = mail_logs::LogQuery {
        from: args.get("from").and_then(|v| v.as_str()).map(String::from),
        to: args.get("to").and_then(|v| v.as_str()).map(String::from),
        status: args
            .get("status")
            .and_then(|v| v.as_str())
            .map(String::from),
        limit: args
            .get("limit")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize),
        kind: args.get("kind").and_then(|v| v.as_str()).map(String::from),
        ..Default::default()
    };
    let found = mail_logs::search(&query).await?;
    Ok(ToolsCallResult::json(&serde_json::json!({
        "count": found.entries.len(),
        "summary": found.summary,
        "entries": found.entries,
    })))
}

pub async fn email_manage_spam(
    args: Value,
    _user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("action is required".into()))?;

    match action {
        "get_config" => {
            let config = mail_greylisting::get_config(&state.db).await?;
            Ok(ToolsCallResult::json(&config))
        }
        "update_config" => {
            let enabled = args.get("enabled").and_then(|v| v.as_bool())
                .ok_or_else(|| AppError::BadRequest("enabled is required for update_config".into()))?;
            let expire_hours = args.get("expire_hours").and_then(|v| v.as_i64())
                .ok_or_else(|| AppError::BadRequest("expire_hours is required for update_config".into()))? as i32;
            let timeout_minutes = args.get("timeout_minutes").and_then(|v| v.as_i64())
                .ok_or_else(|| AppError::BadRequest("timeout_minutes is required for update_config".into()))? as i32;

            let input = mail_greylisting::UpdateGreylistConfig {
                enabled,
                expire_hours,
                timeout_minutes,
            };
            let config = mail_greylisting::update_config(&state.db, &input).await?;
            Ok(ToolsCallResult::json(&config))
        }
        "list_whitelist" => {
            let entries = mail_greylisting::list_whitelist(&state.db).await?;
            Ok(ToolsCallResult::json(&entries))
        }
        "add_whitelist" => {
            let domain = args.get("domain").and_then(|v| v.as_str())
                .ok_or_else(|| AppError::BadRequest("domain is required for add_whitelist".into()))?;
            let input = mail_greylisting::AddWhitelistEntry {
                domain: domain.to_owned(),
            };
            let entry = mail_greylisting::add_whitelist(&state.db, &input).await?;
            Ok(ToolsCallResult::json(&entry))
        }
        "remove_whitelist" => {
            let id: Uuid = args.get("whitelist_id").and_then(|v| v.as_str())
                .ok_or_else(|| AppError::BadRequest("whitelist_id is required for remove_whitelist".into()))?
                .parse()
                .map_err(|_| AppError::BadRequest("whitelist_id must be a valid UUID".into()))?;
            mail_greylisting::remove_whitelist(&state.db, id).await?;
            Ok(ToolsCallResult::json(&json!({"removed": true})))
        }
        _ => Err(AppError::BadRequest(format!(
            "unknown action '{action}'; expected get_config, update_config, list_whitelist, add_whitelist, or remove_whitelist"
        ))),
    }
}

// ── IP reputation (RBL) ───────────────────────────────────────────────────

/// `ip_reputation_check` (core, every edition). Listed after every older
/// tool (see `tools::tool_definitions`), so the Full license cap keeps
/// counting the same tools.
pub fn reputation_tool_definitions() -> Vec<ToolDef> {
    vec![ToolDef {
        name: "ip_reputation_check".into(),
        description: "Blocklist (RBL/DNSBL) status of the server's own sending IPs (its public IPv4/IPv6, found \
            automatically) or of any public IP you pass. Lists: Spamhaus ZEN (SBL/XBL/PBL), SpamCop, Barracuda, \
            Mailspike, UCEPROTECT-1, PSBL, s5h (IPv6 is only listed by Spamhaus). Without arguments it returns the \
            latest stored check per server IP (the panel checks every 6 hours); recheck=true checks them again now. \
            A listed entry carries the code the list returned and delist_url, where the operator asks for removal. \
            An entry in not_checked did NOT answer, which is not the same as clean. Read-only."
            .into(),
        input_schema: schema(
            &[],
            &[
                ("ip", "Check this public IP instead of the server's own (not stored)", str_type()),
                ("recheck", "Check the server's IPs again now instead of returning the stored results (default false)", bool_type()),
            ],
        ),
    }]
}

/// One check result as the tool reports it.
fn reputation_json(ip: &str, results: &[crate::models::security::RblListResult]) -> Value {
    use crate::services::rbl_monitor;
    let (_, answered) = rbl_monitor::summarize(results);
    json!({
        "ip_address": ip,
        "listed_on": results.iter().filter(|r| r.listed).map(|r| json!({
            "list": r.provider,
            "code": r.detail,
            "delist_url": rbl_monitor::delist_url(&r.provider),
        })).collect::<Vec<_>>(),
        "lists_checked": answered,
        "not_checked": results.iter().filter(|r| rbl_monitor::lookup_failed(r)).map(|r| json!({
            "list": r.provider,
            "error": r.detail,
        })).collect::<Vec<_>>(),
    })
}

pub async fn ip_reputation_check(
    args: Value,
    _user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    use crate::services::rbl_monitor;
    if let Some(ip) = args.get("ip").and_then(Value::as_str).map(str::trim).filter(|v| !v.is_empty()) {
        let addr: std::net::IpAddr =
            ip.parse().map_err(|_| AppError::BadRequest(format!("'{ip}' is not an IP address")))?;
        if !rbl_monitor::is_public_ip(addr) {
            return Err(AppError::BadRequest(format!(
                "{addr} is a private address; blocklists only list public ones"
            )));
        }
        let results = rbl_monitor::check_ip_any(&addr.to_string()).await?;
        return Ok(ToolsCallResult::json(&reputation_json(&addr.to_string(), &results)));
    }
    let ips = rbl_monitor::monitored_ips(&state.config.security.server_ips, state.config.dns.as_ref()).await;
    if ips.is_empty() {
        return Err(AppError::BadRequest(
            "No public IP was found for this server. Set security.server_ips in /opt/amira-solo/config/solo.toml."
                .to_owned(),
        ));
    }
    let recheck = args.get("recheck").and_then(Value::as_bool).unwrap_or(false);
    let mut out = Vec::with_capacity(ips.len());
    for ip in &ips {
        let check = if recheck {
            Some(rbl_monitor::run_check(&state.db, ip).await?)
        } else {
            rbl_monitor::get_latest(&state.db, ip).await?
        };
        out.push(match check {
            Some(c) => {
                let listings: Vec<crate::models::security::RblListResult> =
                    serde_json::from_value(c.listings.clone()).unwrap_or_default();
                let mut v = reputation_json(ip, &listings);
                v["checked_at"] = json!(c.checked_at);
                v
            }
            None => json!({ "ip_address": ip, "note": "not checked yet — call again with recheck=true" }),
        });
    }
    Ok(ToolsCallResult::json(&json!({ "server_ips": out })))
}
