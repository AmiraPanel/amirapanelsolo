//! MCP: Server → OS Updates (admin only; services::os_updates):
//! `updates_status` (read), `updates_settings` (view / set, confirmed),
//! `updates_apply_now` (confirmed; automatic class, window class only with
//! include_window=true).

use std::sync::Arc;

use amira_updates::classify::Class;
use amira_updates::policy::SettingsPatch;
use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::os_updates;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, int_type, schema, str_type};

/// The tools of this module (listed last in both editions).
pub const TOOLS: &[&str] = &["updates_status", "updates_settings", "updates_apply_now"];

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "updates_status".into(),
            description: "Operating-system updates of this server (admin only, read-only): the last check, the \
                pending packages by class — automatic (security patches of the same version line, applied as \
                soon as found), window (Docker engine, database servers, the kernel and non-security Ubuntu \
                updates, applied only in the maintenance window), ask_first (new version lines or unknown \
                repositories, never applied by the panel) — the maintenance window (server time), whether a \
                reboot is pending and why, what a window run waits for (backups, Docker builds…), the last \
                run and with history=true the recent runs with their before/after checks."
                .into(),
            input_schema: schema(&[], &[("history", "Also list the recent runs (default false)", bool_type())]),
        },
        ToolDef {
            name: "updates_settings".into(),
            description: "View or change the OS update settings (admin only). action=view (default). action=set \
                with any of: window_start (HH:MM, server time; default 04:00), window_minutes (30-480; default \
                120), automatic_enabled (security patches without restarts), window_enabled (updates that \
                restart workloads, in the window only), ask_first_notify (tell the admins about ask-first \
                updates), reboot_policy (critical_kernel = reboot in the window only for a new kernel that fixes \
                a known exploited or critical issue; never), digest (daily | weekly | off). set: FIRST call \
                without confirm_token returns a preview and the token."
                .into(),
            input_schema: schema(
                &[],
                &[
                    ("action", "view (default) or set", str_type()),
                    ("window_start", "set: HH:MM, 24-hour, server time", str_type()),
                    ("window_minutes", "set: window length in minutes (30-480)", int_type()),
                    ("automatic_enabled", "set: apply automatic security patches", bool_type()),
                    ("window_enabled", "set: apply window updates in the maintenance window", bool_type()),
                    ("ask_first_notify", "set: notify about ask-first updates", bool_type()),
                    ("reboot_policy", "set: critical_kernel or never", str_type()),
                    ("digest", "set: daily, weekly or off", str_type()),
                    super::db_client::confirm_param(),
                ],
            ),
        },
        ToolDef {
            name: "updates_apply_now".into(),
            description: "Apply pending OS updates now (admin only): the automatic class (security patches of \
                the same version line; sites stay up, PHP-FPM and nginx reload gracefully). With \
                include_window=true ALSO the maintenance-window class (Docker engine — containers restart; \
                database servers — restart; kernel — needs a reboot; non-security updates); only when the user \
                explicitly asked for it. Ask-first updates are never applied. Every run checks all sites, \
                containers, failed services and the panel before and after, and rolls back when something got \
                worse. Refused while backups or Docker builds run (window class). Runs in the background: call \
                updates_status to follow it. FIRST call without confirm_token returns a preview and the token."
                .into(),
            input_schema: schema(
                &[],
                &[
                    ("include_window", "Also apply the maintenance-window class now (default false)", bool_type()),
                    super::db_client::confirm_param(),
                ],
            ),
        },
    ]
}

/// Solo's confirm_token two-step: `None` = confirmed, go ahead.
fn confirm_or_ask(name: &str, args: &Value, user: &AuthUser, preview: Value) -> Option<ToolsCallResult> {
    let scope = super::confirm::call_scope(name, args);
    if super::db_client::take_token(args, user, &scope) {
        return None;
    }
    Some(
        super::db_client::require_confirmation(args, user, &scope, preview)
            .unwrap_or_else(|| ToolsCallResult::json(&json!({ "applied": false }))),
    )
}

fn admin(user: &AuthUser) -> Result<(), AppError> {
    if user.role == "admin" {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

pub async fn updates_status(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    admin(user)?;
    let mut v = os_updates::status(state).await?;
    if args.get("history").and_then(Value::as_bool) == Some(true) {
        v["history"] = json!(os_updates::runs(&state.db, 20).await?);
    }
    Ok(ToolsCallResult::json(&v))
}

fn patch_from(args: &Value) -> Result<SettingsPatch, AppError> {
    let s = |k: &str| args.get(k).and_then(Value::as_str).map(str::to_owned);
    let b = |k: &str| args.get(k).and_then(Value::as_bool);
    let minutes = match args.get("window_minutes") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| AppError::Validation("window_minutes must be a whole number of minutes".into()))?,
        ),
    };
    Ok(SettingsPatch {
        window_start: s("window_start"),
        window_minutes: minutes,
        automatic_enabled: b("automatic_enabled"),
        window_enabled: b("window_enabled"),
        ask_first_notify: b("ask_first_notify"),
        reboot_policy: s("reboot_policy"),
        digest: s("digest"),
    })
}

pub async fn updates_settings(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    admin(user)?;
    match args.get("action").and_then(Value::as_str).unwrap_or("view") {
        "view" => Ok(ToolsCallResult::json(&json!({ "settings": os_updates::settings(&state.db).await? }))),
        "set" => {
            let patch = patch_from(&args)?;
            if patch.is_empty() {
                return Err(AppError::BadRequest("set needs at least one setting".into()));
            }
            let (new, changes) = os_updates::preview_settings(&state.db, &patch).await?;
            if changes.is_empty() {
                return Ok(ToolsCallResult::json(&json!({ "changed": false, "settings": new })));
            }
            if let Some(preview) = confirm_or_ask("updates_settings", &args, user, json!({
                "changes": changes,
                "next": "Show this to the user. If they agree, call updates_settings again with the same arguments plus confirm_token.",
            })) {
                return Ok(preview);
            }
            let saved = os_updates::save_settings(&state.db, Some(user.id), &patch, "mcp", None, None).await?;
            Ok(ToolsCallResult::json(&json!({ "changed": true, "changes": changes, "settings": saved })))
        }
        other => Err(AppError::BadRequest(format!("unknown action '{other}' (view or set)"))),
    }
}

pub async fn updates_apply_now(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    admin(user)?;
    let include_window = args.get("include_window").and_then(Value::as_bool) == Some(true);
    let scope = super::confirm::call_scope("updates_apply_now", &args);
    if !super::db_client::take_token(&args, user, &scope) {
        let status = os_updates::status(state).await?;
        let count = |k: &str| status["pending"][k].as_array().map_or(0, Vec::len);
        return Ok(super::db_client::require_confirmation(&args, user, &scope, json!({
            "automatic_pending": count("automatic"),
            "window_pending": if include_window { json!(count("window")) } else { json!("not included") },
            "busy": status["busy"],
            "what_happens": if include_window {
                "Installs the pending automatic AND maintenance-window updates now: Docker engine updates restart the containers, database server updates restart the databases, a new kernel needs a reboot (the panel does not reboot outside the window). Sites, containers, services and the panel are checked before and after; a worse result is rolled back where apt still has the previous version."
            } else {
                "Installs the pending automatic security patches now (same version line; PHP and the web server reload gracefully). Sites, containers, services and the panel are checked before and after; a worse result is rolled back where apt still has the previous version."
            },
            "next": "Show this to the user. If they agree, call updates_apply_now again with the same arguments plus confirm_token.",
        }))
        .unwrap_or_else(|| ToolsCallResult::json(&json!({ "applied": false }))));
    }
    let mut classes = vec![Class::Automatic];
    if include_window {
        classes.push(Class::Window);
    }
    os_updates::spawn_apply(state.clone(), classes, Some(user.id))?;
    Ok(ToolsCallResult::json(&json!({
        "started": true,
        "include_window": include_window,
        "next": "The run takes a few minutes. Call updates_status (history=true) to see the result.",
    })))
}

#[cfg(test)]
mod tests {
    /// Core in both editions, listed last (the Full license cap keeps
    /// counting the same older tools), changes take a confirm_token.
    #[test]
    fn listed_last_in_both_editions_and_scoped() {
        for tools in [super::super::all_tool_definitions(), super::super::community_tool_definitions()] {
            let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).filter(|n| !super::super::NEWEST_TOOLS.contains(n)).collect();
            assert_eq!(&names[names.len() - super::TOOLS.len()..], super::TOOLS);
            for t in tools.iter().filter(|t| super::TOOLS.contains(&t.name.as_str()) && t.name != "updates_status") {
                assert!(t.input_schema["properties"].get("confirm_token").is_some(), "{} lacks confirm_token", t.name);
            }
        }
        assert_eq!(super::super::tool_permission_scope("updates_status"), "read");
        assert_eq!(super::super::tool_permission_scope("updates_settings"), "manage");
        assert_eq!(super::super::tool_permission_scope("updates_apply_now"), "manage");
        assert_eq!(super::super::tool_required_feature("updates_apply_now"), None);
    }
}
