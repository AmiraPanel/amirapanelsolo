//! MCP tool for rebooting the server (admin only): "does the server need a
//! reboot?", "reboot it every Sunday at 3", "reboot now" — the same actions
//! as Server → Reboot (services::server_reboot, services::reboot_schedule).

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::reboot_schedule::{self, ScheduleRequest};
use crate::services::server_reboot::{self, RebootMode};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![ToolDef {
        name: "server_reboot".into(),
        description: "Reboot the whole server (admin only). \
            action=status: uptime, last boot, running vs newest installed kernel, whether updates need a \
            reboot, running jobs (backups, restores, transfers, migrations, upgrades), the scheduled reboot \
            setting, its last result and the backup windows to keep clear of. \
            action=graceful: services stop cleanly, then the server restarts (in 5 s). \
            action=force: forceful reboot, ONLY when a graceful reboot did not work — services are killed, \
            unsaved database/mail data may be lost. graceful/force refuse while jobs are running unless \
            ignore_running=true (only if the user agreed to interrupt them). \
            action=schedule_set: the scheduled reboot setting (off by default): enabled=true|false, \
            time=HH:MM (24-hour, server time), repeat=once (the next time it is that time) or weekly with \
            weekday=mon..sun. The panel runs it; a time inside a backup window is refused with the free \
            times; when due it waits for running jobs (up to 2 hours) or skips. enabled=false needs no \
            confirmation. graceful, force and schedule_set with enabled=true take every website, mailbox and \
            this panel offline for a minute or two: the first call returns a preview and a confirm_token — \
            ASK THE USER, and only after they agree call again with the same arguments plus confirm_token. \
            After a reboot, calls fail until the server is back; then call action=status (booted_at changes)."
            .into(),
        input_schema: schema(
            &[("action", "status | graceful | force | schedule_set", str_type())],
            &[
                ("ignore_running", "graceful/force: reboot although jobs are running (the user agreed)", bool_type()),
                ("enabled", "schedule_set: true switches the scheduled reboot on, false off", bool_type()),
                ("time", "schedule_set: HH:MM, 24-hour, server time (e.g. 03:00)", str_type()),
                ("repeat", "schedule_set: once | weekly", str_type()),
                ("weekday", "schedule_set with repeat=weekly: mon | tue | wed | thu | fri | sat | sun", str_type()),
                super::db_client::confirm_param(),
            ],
        ),
    }]
}

/// Server-wide: admins only (Solo's MCP registry has no admin gate).
fn require_admin(user: &AuthUser) -> Result<(), AppError> {
    if user.role == "admin" {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

/// Solo's confirm_token two-step: `None` = confirmed, go ahead.
fn confirm_or_ask(args: &Value, user: &AuthUser, preview: Value) -> Option<ToolsCallResult> {
    let scope = super::confirm::call_scope("server_reboot", args);
    if super::db_client::take_token(args, user, &scope) {
        return None;
    }
    Some(
        super::db_client::require_confirmation(args, user, &scope, preview)
            .unwrap_or_else(|| ToolsCallResult::json(&json!({ "applied": false }))),
    )
}

pub async fn server_reboot(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    let action = args.get("action").and_then(Value::as_str).unwrap_or("status").trim().to_owned();
    match action.as_str() {
        "status" => {
            let st = server_reboot::status(&state.db).await;
            let schedule = reboot_schedule::view(&state.db).await?;
            let mut out = serde_json::to_value(st).unwrap_or_default();
            out["schedule"] = serde_json::to_value(schedule).unwrap_or_default();
            Ok(ToolsCallResult::json(&out))
        }
        "schedule_set" => schedule_set(args, user, state).await,
        _ => reboot_now(&action, args, user, state).await,
    }
}

async fn reboot_now(action: &str, args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let mode = RebootMode::parse(action)?;
    let ignore_running = args.get("ignore_running").and_then(Value::as_bool).unwrap_or(false);
    let running = reboot_schedule::running_jobs(&state.db).await;
    let scope = super::confirm::call_scope("server_reboot", &args);
    if !super::db_client::take_token(&args, user, &scope) {
        let st = server_reboot::status(&state.db).await;
        let preview = json!({
            "what_happens": server_reboot::what_happens(mode),
            "hostname": st.hostname,
            "up_since": st.booted_at,
            "reboot_required": st.reboot_required,
            "newer_kernel_installed": st.newer_kernel_installed,
            "running_jobs": running,
            "running_jobs_note": if running.is_empty() {
                "Nothing is running that a reboot would interrupt."
            } else if ignore_running {
                "These jobs are interrupted by the reboot (ignore_running=true)."
            } else {
                "These jobs are running: the reboot is refused unless the user agrees to interrupt them (then call with ignore_running=true)."
            },
            "next_scheduled": st.scheduled,
            "server_time": st.server_time,
        });
        return Ok(super::db_client::require_confirmation(&args, user, &scope, preview)
            .unwrap_or_else(|| ToolsCallResult::json(&json!({ "applied": false }))));
    }
    if !running.is_empty() && !ignore_running {
        return Ok(ToolsCallResult::json(&json!({
            "status": "refused",
            "reason": format!("Still running: {}. A reboot interrupts it.", reboot_schedule::describe_jobs(&running)),
            "running_jobs": running,
            "next": "Wait until they finish (action=status), or — only if the user agrees to interrupt them — call again with ignore_running=true.",
        })));
    }
    let mut out = server_reboot::perform(state, user, mode, &running, "mcp", None, None).await?;
    out["next"] = json!(
        "The server goes down in a few seconds. Calls fail until it is back (usually 1-3 minutes); then call server_reboot action=status."
    );
    Ok(ToolsCallResult::json(&out))
}

async fn schedule_set(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let Some(enabled) = args.get("enabled").and_then(Value::as_bool) else {
        return Err(AppError::Validation("schedule_set needs enabled=true or enabled=false".into()));
    };
    let s = |k: &str| args.get(k).and_then(Value::as_str).map(str::to_owned);
    let req = ScheduleRequest { enabled, time: s("time"), repeat: s("repeat"), weekday: s("weekday") };
    let current = reboot_schedule::load(&state.db).await?;
    let (enabled, time, repeat, weekday) = reboot_schedule::validate(&req, &current)?;
    if enabled {
        let windows = reboot_schedule::view(&state.db).await?.backup_windows;
        let preview = json!({
            "what_happens": reboot_schedule::describe_request(enabled, time, repeat, weekday),
            "hostname": server_reboot::hostname(),
            "backup_windows": windows,
        });
        if let Some(ask) = confirm_or_ask(&args, user, preview) {
            return Ok(ask);
        }
    }
    let view = reboot_schedule::save(&state.db, user, &req, "mcp", None, None).await?;
    let mut out = serde_json::to_value(&view).unwrap_or_default();
    out["next_step"] = json!(if view.enabled {
        "Tell the user the time under next.at_server_time (server time). schedule_set enabled=false turns it off."
    } else {
        "The scheduled reboot is off."
    });
    Ok(ToolsCallResult::json(&out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_admins_are_refused() {
        let user = AuthUser {
            id: uuid::Uuid::nil(),
            email: "u@example.com".into(),
            role: "user".into(),
            is_api_key: false,
            api_key_id: None,
            api_permissions: None,
        };
        assert!(matches!(require_admin(&user), Err(AppError::Forbidden)));
    }

    /// Core in both editions, listed after the older tools (the Full license
    /// cap keeps counting the same older tools; only the Security Checkup and
    /// bot tools and WordPress Security came later), takes a confirm_token,
    /// manage scope.
    #[test]
    fn listed_last_in_both_editions() {
        for tools in [super::super::all_tool_definitions(), super::super::community_tool_definitions()] {
            let at = tools.iter().position(|t| t.name == "server_reboot").expect("server_reboot");
            assert!(tools[at + 1..].iter().all(|t| t.name.starts_with("security_checkup_") || t.name.starts_with("bot_") || t.name.starts_with("wp_security_") || t.name.starts_with("guard_") || t.name == "ip_reputation_check" || t.name.starts_with("playbook_") || t.name.starts_with("updates_") || t.name.starts_with("db_user_") || t.name == "git_credentials_list" || t.name == "deploy_git" || super::super::NEWEST_TOOLS.contains(&t.name.as_str())));
            let last = &tools[at];
            assert_eq!(last.name, "server_reboot");
            assert!(last.input_schema["properties"].get("confirm_token").is_some());
            assert!(last.description.contains("ASK THE USER"));
        }
        assert_eq!(super::super::tool_permission_scope("server_reboot"), "manage");
        assert_eq!(super::super::tool_required_feature("server_reboot"), None);
    }
}
