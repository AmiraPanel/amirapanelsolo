//! MCP tools for the Security Checkup (admin only, every edition): run it,
//! read the findings with their recommendations, and apply a safe fix after
//! the user confirmed (services::security_checkup). Ported from Amira Pro.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::audit;
use crate::services::security_checkup::{
    self as checkup, fixes, CheckupContext, Owner, ResultView, Severity, Start, Trigger,
};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "security_checkup_run".into(),
            description: "Run the server's Security Checkup now (admin only): ~37 Amira-specific checks of the panel, \
                SSH, firewall, open ports, nginx, PHP hardening, fail2ban, WAF, Auto-protect, antivirus, rootkit/Lynis \
                results, mail (open relay, SPF/DKIM/DMARC, certificates) and hosting (SSL expiry, PHP end of life, \
                world-writable files, backups). Read-only; takes \
                about a minute. With wait=true (default) it waits up to ~100 s and returns the score and the findings; \
                otherwise call security_checkup_results later. It also runs every day by itself."
                .into(),
            input_schema: schema(&[], &[("wait", "Wait for the result (default true)", bool_type())]),
        },
        ToolDef {
            name: "security_checkup_results".into(),
            description: "The latest Security Checkup (admin only): score 0-100 and grade, findings ordered by severity \
                with what was found, why it matters, the recommended action, whether it is new since the previous run, \
                and whether a safe automatic fix exists (apply it with security_checkup_fix). Accepted risks are listed \
                separately and do not count against the score."
                .into(),
            input_schema: schema(
                &[],
                &[
                    ("include_passed", "Also list the checks that passed (default false)", bool_type()),
                    ("check_id", "Only this check (e.g. system.ssh_root_login)", str_type()),
                ],
            ),
        },
        ToolDef {
            name: "security_checkup_fix".into(),
            description: "Apply the fix a Security Checkup finding offers (admin only), then re-run that check. Only for \
                findings with a fix available in security_checkup_results. It changes server settings, so the \
                first call returns a preview of exactly what will change; show it to the user and call again \
                with the confirm_token only after they agree."
                .into(),
            input_schema: schema(
                &[("check_id", "The finding's check_id (from security_checkup_results)", str_type())],
                &[super::db_client::confirm_param()],
            ),
        },
    ]
}

fn context(state: &AppState) -> CheckupContext {
    CheckupContext::from_config(state.db.clone(), &state.config, Owner::Api)
}

/// A finding for the model: the fields it needs to explain and act.
fn finding_json(v: &ResultView) -> Value {
    let r = &v.result;
    json!({
        "check_id": r.check_id,
        "title": r.title,
        "category": r.category,
        "severity": r.severity,
        "status": r.status,
        "finding": r.finding,
        "why_it_matters": r.why,
        "recommendation": r.recommendation,
        "items": r.details.get("items"),
        "new_since_last_run": r.is_new,
        "fix": r.fix,
        "accepted_risk": v.acceptance.as_ref().filter(|_| v.acceptance_active).map(|a| json!({
            "reason": a.reason, "by": a.accepted_by_email, "expires_at": a.expires_at,
        })),
    })
}

fn severity_rank(v: &ResultView) -> (u8, u8) {
    let sev = Severity::parse(&v.result.severity).unwrap_or(Severity::Info) as u8;
    let status = match v.result.status.as_str() {
        "fail" => 3,
        "warn" => 2,
        "error" => 1,
        _ => 0,
    };
    (sev, status)
}

async fn summary(
    state: &AppState,
    include_passed: bool,
    only: Option<&str>,
) -> Result<Value, AppError> {
    let o = checkup::overview(&state.db).await?;
    let Some(run) = o.latest.clone() else {
        return Ok(json!({
            "has_results": false,
            "running": o.running,
            "hint": "No checkup has completed yet: call security_checkup_run.",
        }));
    };
    let mut views: Vec<&ResultView> = o
        .results
        .iter()
        .filter(|v| only.is_none_or(|c| v.result.check_id == c))
        .collect();
    views.sort_by(|a, b| {
        severity_rank(b)
            .cmp(&severity_rank(a))
            .then(a.result.check_id.cmp(&b.result.check_id))
    });
    let is_finding = |v: &&&ResultView| matches!(v.result.status.as_str(), "fail" | "warn");
    let findings: Vec<Value> = views
        .iter()
        .filter(is_finding)
        .filter(|v| !v.acceptance_active)
        .map(|v| finding_json(v))
        .collect();
    let accepted: Vec<Value> = views
        .iter()
        .filter(is_finding)
        .filter(|v| v.acceptance_active)
        .map(|v| finding_json(v))
        .collect();
    let errors: Vec<Value> = views
        .iter()
        .filter(|v| v.result.status == "error")
        .map(|v| json!({ "check_id": v.result.check_id, "title": v.result.title, "error": v.result.finding }))
        .collect();
    let mut out = json!({
        "has_results": true,
        "score": run.score,
        "grade": run.grade,
        "counts": run.counts,
        "completed_at": run.completed_at,
        "trigger": run.trigger,
        "findings": findings,
        "accepted_risks": accepted,
        "check_errors": errors,
        "running": o.running,
        "schedule": o.schedule,
        "page": "/admin/security/checkup",
    });
    if include_passed {
        out["passed"] = views
            .iter()
            .filter(|v| v.result.status == "pass")
            .map(|v| json!({ "check_id": v.result.check_id, "title": v.result.title, "finding": v.result.finding }))
            .collect();
    }
    Ok(out)
}

pub async fn security_checkup_run(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    let wait = args.get("wait").and_then(Value::as_bool).unwrap_or(true);
    let run = match checkup::start_background(context(state), Trigger::Mcp, Some(user.id)).await? {
        Start::Started(run) => {
            audit::log_action(
                &state.db,
                Some(user.id),
                "security_checkup_run",
                Some("security"),
                None,
                Some(json!({ "run_id": run.id, "via": "mcp" })),
                None,
                None,
            )
            .await;
            run
        }
        Start::AlreadyRunning(run) => run,
    };
    if !wait {
        return Ok(ToolsCallResult::json(&json!({
            "started": true,
            "run_id": run.id,
            "hint": "Call security_checkup_results in about a minute.",
        })));
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(100);
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let current = checkup::get_run(&state.db, run.id)
            .await?
            .ok_or(AppError::NotFound)?;
        match current.status.as_str() {
            "completed" => return Ok(ToolsCallResult::json(&summary(state, false, None).await?)),
            "failed" => {
                return Ok(ToolsCallResult::json(&json!({
                    "completed": false,
                    "error": current.error,
                })))
            }
            _ if tokio::time::Instant::now() >= deadline => {
                return Ok(ToolsCallResult::json(&json!({
                    "completed": false,
                    "run_id": run.id,
                    "progress": format!("{}/{} checks", current.checks_done, current.checks_total),
                    "hint": "Still running; call security_checkup_results in a minute.",
                })))
            }
            _ => {}
        }
    }
}

pub async fn security_checkup_results(
    args: Value,
    _user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    require_admin(_user)?;
    let include_passed = args
        .get("include_passed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let only = args
        .get("check_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    Ok(ToolsCallResult::json(
        &summary(state, include_passed, only).await?,
    ))
}

/// What the confirmation preview shows: the finding and exactly what the fix
/// changes (evaluated fresh, so a blocked or obsolete fix is refused before
/// the user is asked).
pub async fn fix_preview(
    args: &Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<Value, AppError> {
    let check_id = args.get("check_id").and_then(Value::as_str).unwrap_or("");
    let def = checkup::checks::find(check_id)
        .ok_or_else(|| AppError::Validation(format!("Unknown check_id: {check_id}")))?;
    let actor = fixes::Actor {
        id: user.id,
        role: user.role.clone(),
    };
    let offer = fixes::offer_for(&context(state), check_id, &actor).await?;
    if !offer.available {
        return Err(AppError::Validation(format!(
            "The fix for \"{}\" cannot be applied: {}",
            def.title,
            offer.blocked_reason.unwrap_or_default()
        )));
    }
    Ok(json!({ "check": def.title, "fix": offer.label, "what_changes": offer.description }))
}

fn require_admin(user: &AuthUser) -> Result<(), AppError> {
    if user.role == "admin" {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

pub async fn security_checkup_fix(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    // Solo's two-step confirmation (Pro gates this tool in confirm.rs).
    let scope = super::confirm::call_scope("security_checkup_fix", &args);
    if !super::db_client::take_token(&args, user, &scope) {
        let preview = fix_preview(&args, user, state).await?;
        return Ok(super::db_client::require_confirmation(&args, user, &scope, preview)
            .unwrap_or_else(|| ToolsCallResult::json(&json!({ "applied": false }))));
    }
    let check_id = args
        .get("check_id")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::Validation("check_id is required".to_owned()))?
        .to_owned();
    let actor = fixes::Actor {
        id: user.id,
        role: user.role.clone(),
    };
    let report = checkup::fix_and_recheck(context(state), check_id, actor, "mcp").await?;
    Ok(ToolsCallResult::json(&json!({
        "applied": true,
        "fix": report.fix_id,
        "message": report.message,
        "check_passes_now": report.resolved,
        "result": {
            "status": report.result.status,
            "finding": report.result.finding,
            "recommendation": report.result.recommendation,
        },
    })))
}

#[cfg(test)]
mod tests {
    /// Core in both editions, after server_reboot (the Full license cap keeps
    /// counting the same older tools); the fix takes a confirm_token.
    #[test]
    fn core_after_the_older_tools_and_the_fix_is_gated() {
        for tools in [super::super::all_tool_definitions(), super::super::community_tool_definitions()] {
            let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
            let reboot = names.iter().position(|n| *n == "server_reboot").unwrap();
            assert_eq!(&names[reboot + 1..reboot + 4], ["security_checkup_run", "security_checkup_results", "security_checkup_fix"]);
            let fix = tools.iter().find(|t| t.name == "security_checkup_fix").unwrap();
            assert!(fix.input_schema["properties"].get("confirm_token").is_some());
        }
        for (name, scope) in [("security_checkup_run", "manage"), ("security_checkup_results", "read"), ("security_checkup_fix", "manage")] {
            assert_eq!(super::super::tool_permission_scope(name), scope);
            assert_eq!(super::super::tool_required_feature(name), None);
        }
    }
}
