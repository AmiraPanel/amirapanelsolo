//! MCP tools for per-site Cloudflare protection (services::cloudflare_protection):
//! status, proxy on/off, origin lockdown on/off. Changes go through
//! `confirm::gate` (preview + confirm_token) and are audit-logged with
//! `via: "mcp"`.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::cloudflare_protection::{self as protection, Actor};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, schema, str_type};

/// Names of the tools in this module.
#[cfg(test)]
pub const TOOL_NAMES: &[&str] = &["cloudflare_protection_status", "cloudflare_proxy_set", "cloudflare_origin_lockdown"];

/// Most domains a status listing asks Cloudflare about.
const LIST_LIMIT: usize = 50;

const ORDER: &str = "Order: (1) link the domain to its Cloudflare zone (cloudflare_link), (2) turn the proxy on \
     (cloudflare_proxy_set), (3) optionally lock the origin (cloudflare_origin_lockdown). Turning the proxy off \
     also removes the lockdown.";

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "cloudflare_protection_status".into(),
            description: format!(
                "Cloudflare protection of a website: whether its web records (the domain and www, A/AAAA/CNAME, read \
                 live from Cloudflare) go through Cloudflare's proxy — only proxied traffic is checked by Cloudflare's \
                 firewall, which blocks attacks such as PHP2Shell — whether origin lockdown is on (the server refuses \
                 visitors that do not come through Cloudflare), whether the web server reads real visitor IPs, what is \
                 wrong and the next step. Without domain: every Cloudflare-linked domain with a short summary. {ORDER}"
            ),
            input_schema: schema(&[], &[("domain", "Panel domain name (leave out to list all linked domains)", str_type())]),
        },
        ToolDef {
            name: "cloudflare_proxy_set".into(),
            description: format!(
                "Send a website's visitors through Cloudflare's proxy (enabled=true, orange cloud) or let them reach this \
                 server directly (enabled=false, DNS only) by switching the site's web records at Cloudflare (the domain \
                 and www). Mail and other records are not touched. Turning it off first removes origin lockdown. {ORDER}"
            ),
            input_schema: schema(
                &[
                    ("domain", "Panel domain name", str_type()),
                    ("enabled", "true = through Cloudflare, false = DNS only", bool_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "cloudflare_origin_lockdown".into(),
            description: format!(
                "Origin lockdown for a website: with enabled=true the server answers 403 to every request that does not \
                 come through Cloudflare (or the Cloudflare Tunnel), so attackers cannot bypass Cloudflare's firewall by \
                 using the server's IP address; Let's Encrypt challenges still pass. Requires the site linked, every web \
                 record proxied and real visitor IPs applied (see cloudflare_protection_status). The panel switches it \
                 off by itself, with an alert, if a web record stops being proxied. {ORDER}"
            ),
            input_schema: schema(
                &[
                    ("domain", "Panel domain name", str_type()),
                    ("enabled", "true = only Cloudflare, false = accept direct visitors again", bool_type()),
                ],
                &[],
            ),
        },
    ]
}

fn key(state: &Arc<AppState>) -> Result<[u8; 32], AppError> {
    super::resolve_encryption_key(state)
        .ok_or_else(|| AppError::Internal("backups.encryption_key not configured".to_owned()))
}

fn enabled_arg(args: &Value) -> Result<bool, AppError> {
    args.get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(|| AppError::BadRequest("enabled (true or false) is required".to_owned()))
}

fn domain_arg(args: &Value) -> Result<&str, AppError> {
    args.get("domain")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))
}

fn mcp_actor(user: &AuthUser) -> Actor<'static> {
    Actor { account_id: Some(user.id), as_admin: super::acts_as_admin(user), via: "mcp", ip: None }
}

pub async fn cloudflare_protection_status(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let key = key(state)?;
    if let Some(name) = args.get("domain").and_then(Value::as_str).map(str::trim).filter(|d| !d.is_empty()) {
        let domain = super::resolve_domain(name, user, state).await?;
        let st = protection::status(&state.db, &state.http_client, &key, &domain).await;
        return Ok(ToolsCallResult::json(&st));
    }
    let domains: Vec<crate::models::Domain> = sqlx::query_as(
        "SELECT d.* FROM domains d JOIN domain_cf_configs c ON c.domain_id = d.id \
         WHERE c.enabled AND (d.account_id = $1 OR $2) ORDER BY d.domain",
    )
    .bind(user.id)
    .bind(user.role == "admin")
    .fetch_all(&state.db)
    .await?;
    let total = domains.len();
    let mut out = Vec::new();
    for d in domains.iter().take(LIST_LIMIT) {
        let st = protection::status(&state.db, &state.http_client, &key, d).await;
        out.push(json!({
            "domain": st.domain,
            "zone": st.zone,
            "proxied": st.assessment.proxied,
            "lockdown": st.lockdown,
            "can_enable_lockdown": st.can_enable_lockdown,
            "problems": st.assessment.problems,
            "next_step": st.assessment.next_step,
        }));
    }
    Ok(ToolsCallResult::json(&json!({
        "linked_domains": total,
        "shown": out.len(),
        "real_ip_ready": protection::real_ip_ready().await,
        "domains": out,
        "hint": if total == 0 {
            "No domain is linked to Cloudflare. Link one with cloudflare_link first."
        } else {
            "Call again with domain for the records of one site."
        },
    })))
}

pub async fn cloudflare_proxy_set(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let on = enabled_arg(&args)?;
    let domain = super::resolve_domain(domain_arg(&args)?, user, state).await?;
    let out = protection::set_proxy(
        &state.db,
        &state.http_client,
        &key(state)?,
        &state.config.paths,
        &domain,
        on,
        mcp_actor(user),
    )
    .await?;
    Ok(ToolsCallResult::json(&out))
}

pub async fn cloudflare_origin_lockdown(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let on = enabled_arg(&args)?;
    let domain = super::resolve_domain(domain_arg(&args)?, user, state).await?;
    let st = protection::set_lockdown(
        &state.db,
        &state.http_client,
        &key(state)?,
        &state.config.paths,
        &domain,
        on,
        mcp_actor(user),
    )
    .await?;
    Ok(ToolsCallResult::json(&st))
}

/// The confirmation preview (confirm::details): what would change, from
/// the live status. Fails early when the change cannot be made, so the user
/// is not asked to confirm a call that would be refused.
pub async fn preview(name: &str, args: &Value, user: &AuthUser, state: &Arc<AppState>) -> Result<Value, AppError> {
    let on = enabled_arg(args)?;
    let domain = super::resolve_domain(domain_arg(args)?, user, state).await?;
    let st = protection::status(&state.db, &state.http_client, &key(state)?, &domain).await;
    if !st.linked {
        return Err(AppError::Validation(format!(
            "{} is not linked to Cloudflare. Link it with cloudflare_link first.",
            domain.domain
        )));
    }
    Ok(match name {
        "cloudflare_proxy_set" => {
            if !st.assessment.can_change_proxy {
                return Err(AppError::Validation(st.assessment.problems.join(" ")));
            }
            let records: Vec<Value> = st
                .records
                .iter()
                .filter(|r| r.proxied != on)
                .map(|r| json!({ "name": r.name, "type": r.record_type, "content": r.content, "from": if r.proxied { "proxied" } else { "DNS only" }, "to": if on { "proxied" } else { "DNS only" } }))
                .collect();
            json!({
                "domain": st.domain,
                "zone": st.zone,
                "records_to_change": records,
                "lockdown_will_be_removed": !on && st.lockdown,
                "nothing_to_do": records.is_empty() && (on || !st.lockdown),
            })
        }
        _ => {
            if on && !st.can_enable_lockdown {
                return Err(AppError::Validation(format!(
                    "Lockdown cannot be switched on yet: {}. Next step: {}",
                    st.assessment.lockdown_blockers.join("; "),
                    st.assessment.next_step.as_deref().unwrap_or("see cloudflare_protection_status")
                )));
            }
            json!({
                "domain": st.domain,
                "lockdown_now": st.lockdown,
                "lockdown_after": on,
                "records": st.records,
            })
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definitions_match_the_names() {
        let defs = tool_definitions();
        assert_eq!(defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(), TOOL_NAMES);
    }

    /// Appended after every older tool (only tools added later may follow),
    /// so the Full license cap keeps counting the same tools; changes are
    /// confirm-gated and need the manage scope.
    #[test]
    fn listed_last_gated_and_scoped() {
        const ADDED_LATER: &[&str] = &[
            "playbook_list",
            "playbook_get",
            "waf_list_exceptions",
            "waf_add_exception",
            "waf_remove_exception",
            "php_hardening",
            "email_sending_status",
            "email_sending_manage",
            "email_login_security",
            "email_login_lock",
            "server_reboot",
            "security_checkup_run",
            "security_checkup_results",
            "security_checkup_fix",
            "ip_reputation_check",
            "bot_activity",
            "bot_block",
            "bot_auto_protect",
            "bot_outgoing_limit",
            "bot_direct_mail",
            "bot_ai_block",
            "wp_security_scan",
            "wp_security_fix",
            "guard_status",
            "guard_incidents",
            "guard_action_undo",
            "guard_approve",
            "updates_status",
            "updates_settings",
            "updates_apply_now",
            "db_user_list",
            "db_user_create",
            "db_user_grant",
            "db_user_revoke",
            "db_user_password",
            "db_user_delete",
            "git_credentials_list",
            "deploy_git",
            "wp_virtual_patches",
            "wp_file_changes",
            "web_server_switch",
            "site_local_proxy",
        ];
        for tools in [super::super::all_tool_definitions(), super::super::community_tool_definitions()] {
            let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
            let start = names.iter().position(|n| *n == TOOL_NAMES[0]).expect("listed");
            assert_eq!(&names[start..start + TOOL_NAMES.len()], TOOL_NAMES);
            for n in &names[start + TOOL_NAMES.len()..] {
                assert!(ADDED_LATER.contains(n), "{n} listed after the Cloudflare protection tools");
            }
            for t in &tools[start + 1..start + TOOL_NAMES.len()] {
                assert!(t.input_schema["properties"].get("confirm_token").is_some(), "{} lacks confirm_token", t.name);
            }
        }
        assert_eq!(super::super::tool_permission_scope("cloudflare_protection_status"), "read");
        assert_eq!(super::super::tool_permission_scope("cloudflare_proxy_set"), "manage");
        assert_eq!(super::super::tool_permission_scope("cloudflare_origin_lockdown"), "manage");
        for name in TOOL_NAMES {
            assert_eq!(super::super::tool_required_feature(name), None, "core, like the other Cloudflare tools");
        }
        let args = json!({ "domain": "example.com", "enabled": true });
        assert!(super::super::confirm::consequence("cloudflare_proxy_set", &args).is_some());
        assert!(super::super::confirm::consequence("cloudflare_origin_lockdown", &args).is_some());
        assert!(super::super::confirm::consequence("cloudflare_protection_status", &args).is_none());
    }
}
