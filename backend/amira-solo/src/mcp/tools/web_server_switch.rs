//! MCP tool for switching the web server (admin only): "which web server
//! runs here?", "what would stop working on MiraServe?", "switch to Nginx" —
//! the same actions as Server → Web Server (services::webserver_switch).

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::webserver_switch;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![ToolDef {
        name: "web_server_switch".into(),
        description: "Switch this server's web server between Nginx and MiraServe (admin only). \
            action=status: the web server now, whether a switch runs, the last switch's result \
            (last_job.state: running | switched | rolled_back | needs_attention | refused) with the end of \
            its log, and pre_check: what the sites use that the other server lacks (items with blocks=true \
            make the switch refuse until they are removed; the others only stop working and come back with \
            Nginx), plus not_available. \
            action=switch with target=nginx|miraserve: every site moves to the other server. Sites stay up \
            except a few seconds; this panel restarts; every site is checked afterwards and everything is put \
            back automatically on any failure. The first call returns a preview and a confirm_token — ASK THE \
            USER, and only after they agree call again with the same arguments plus confirm_token. The switch \
            runs on its own for one to a few minutes: then call action=status every 10-20 seconds until \
            running is false. While it runs, action=status keeps answering; every other call answers 423 \
            ('the web server is being switched'), and for up to a minute nothing answers while the panel \
            restarts: wait and call action=status again. If last_job.state is \
            refused, last_job.message and log say why (often something from pre_check). \
            action=rewrite_snippets (Nginx; optional site=<domain>): write the panel's own Nginx snippets again \
            from the current settings — for a pre_check line \"could not be verified as the panel's\". The first \
            call returns, per file, a diff between the file on disk and what would be written (a line only on \
            disk would be lost) and the files left alone with the reason, plus a confirm_token — SHOW THE DIFFS \
            AND ASK THE USER; only after they agree call again with the same arguments plus confirm_token."
            .into(),
        input_schema: schema(
            &[("action", "status | switch | rewrite_snippets", str_type())],
            &[
                ("target", "switch: nginx | miraserve (the server that is not running now)", str_type()),
                ("site", "rewrite_snippets: only this website (all when not given)", str_type()),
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

pub async fn web_server_switch(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    let action = args.get("action").and_then(Value::as_str).unwrap_or("status").trim().to_owned();
    match action.as_str() {
        "status" => {
            let st = webserver_switch::status(state).await;
            let mut out = serde_json::to_value(&st).unwrap_or_default();
            out["next"] = json!(if st.running {
                "A switch is running: call action=status again in 10-20 seconds."
            } else if st.blocked {
                "pre_check has items with blocks=true: a switch would be refused until they are removed."
            } else {
                "action=switch with target set to the 'target' field starts a switch (after the user confirms)."
            });
            Ok(ToolsCallResult::json(&out))
        }
        "switch" => switch(args, user, state).await,
        "rewrite_snippets" => rewrite_snippets(args, user, state).await,
        other => Err(AppError::Validation(format!("unknown action '{other}' (use status, switch or rewrite_snippets)"))),
    }
}

/// `action=rewrite_snippets`: the plan (diffs) with a confirm token, then
/// the rewrite (services::webserver::snippet_rewrite).
async fn rewrite_snippets(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    use crate::services::webserver::snippet_rewrite::{self, Plan};
    crate::services::webserver::require_nginx("custom_config")?;
    let site = args.get("site").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let plans = snippet_rewrite::plan(&state.config.paths, &state.db, site).await?;
    let rewrites = plans.iter().filter(|p| matches!(p, Plan::Rewrite { .. })).count();
    if rewrites == 0 {
        return Ok(ToolsCallResult::json(&json!({ "applied": false, "files": plans, "next": "Nothing to rewrite: no panel snippet whose setting is on differs from the settings." })));
    }
    // The token is for THIS plan: a plan that changed
    // between the preview and the confirmation needs a new preview.
    let scope = format!("{}|plan:{}", super::confirm::call_scope("web_server_switch", &args), snippet_rewrite::plan_digest(&plans));
    if !super::db_client::take_token(&args, user, &scope) {
        let preview = json!({
            "files": plans,
            "rewrites": rewrites,
            "next": "Show every diff to the user (a line marked '-' only on disk would be lost). If they agree, call again with the same arguments plus confirm_token.",
        });
        return Ok(super::db_client::require_confirmation(&args, user, &scope, preview)
            .unwrap_or_else(|| ToolsCallResult::json(&json!({ "applied": false }))));
    }
    let done = snippet_rewrite::apply(&state.config.paths, &state.db, &plans).await?;
    crate::services::audit::log_action(&state.db, Some(user.id), "web_snippets_rewrite", Some("server"), None, Some(json!({ "site": site, "files": done.written, "via": "mcp" })), None, None).await;
    let next = if done.stopped_at.is_some() {
        "Stopped at the site named in stopped_at (that site and the ones after it were not changed): fix the cause, then run action=rewrite_snippets again."
    } else if done.changed_meanwhile.is_empty() {
        "Done."
    } else {
        "Some files were not written because their setting changed meanwhile: run action=rewrite_snippets again."
    };
    Ok(ToolsCallResult::json(&json!({ "applied": true, "written": done.written, "changed_meanwhile": done.changed_meanwhile, "sites_done": done.sites_done, "stopped_at": done.stopped_at, "files": plans, "next": next })))
}

async fn switch(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let target = webserver_switch::parse_target(args.get("target").and_then(Value::as_str).unwrap_or(""))?;
    let scope = super::confirm::call_scope("web_server_switch", &args);
    if !super::db_client::take_token(&args, user, &scope) {
        let st = webserver_switch::status(state).await;
        if st.target != target.as_str() {
            return Err(AppError::Validation(format!("The web server already is {}.", st.current_label)));
        }
        let preview = json!({
            "what_happens": st.what_happens,
            "from": st.current,
            "to": st.target,
            "can_start_now": st.available && !st.blocked,
            "why_not": st.unavailable_reason,
            "pre_check": st.pre_check,
            "refused_because_of_pre_check": st.blocked,
            "not_available_on_target": st.not_available,
        });
        return Ok(super::db_client::require_confirmation(&args, user, &scope, preview)
            .unwrap_or_else(|| ToolsCallResult::json(&json!({ "applied": false }))));
    }
    let mut out = webserver_switch::start(state, user, target, "mcp", None, None).await?;
    out["next"] = json!(
        "The switch runs on its own (usually one to a few minutes) and restarts this panel: other tools answer 423 meanwhile, and nothing answers for up to a minute during the restart. \
         Call web_server_switch action=status every 10-20 seconds until running is false, then tell the user last_job.state and last_job.message."
    );
    Ok(ToolsCallResult::json(&out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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

    /// Core in both editions, after every older tool (so the Full license
    /// cap keeps counting the same tools; only site_local_proxy came later),
    /// admin scope, takes a confirm_token; status is a read, a switch is not.
    #[test]
    fn listed_last_admin_only_and_gated() {
        for tools in [super::super::all_tool_definitions(), super::super::community_tool_definitions()] {
            let last = &tools[tools.len() - 2];
            assert_eq!(last.name, "web_server_switch");
            assert_eq!(tools[tools.len() - 1].name, "site_local_proxy");
            assert!(last.input_schema["properties"].get("confirm_token").is_some());
            assert!(last.description.contains("ASK THE USER"));
        }
        assert_eq!(super::super::tool_permission_scope("web_server_switch"), "manage");
        assert_eq!(super::super::tool_required_feature("web_server_switch"), None);
        assert!(super::super::requires_admin("web_server_switch"));
        use crate::services::ai_tool_safety::call_only_reads;
        assert!(call_only_reads("web_server_switch", &json!({})));
        assert!(call_only_reads("web_server_switch", &json!({ "action": "status" })));
        assert!(!call_only_reads("web_server_switch", &json!({ "action": "switch", "target": "nginx" })));
        assert!(!call_only_reads("web_server_switch", &json!({ "action": "STATUS" })));
    }
}
