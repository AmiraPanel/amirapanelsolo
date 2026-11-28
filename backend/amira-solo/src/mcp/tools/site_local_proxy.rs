//! MCP tool `site_local_proxy` (admin only, every edition): "send this
//! website to a local app" — the same actions as the domain page's card
//! (services::local_proxy).

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::{audit, local_proxy};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{int_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![ToolDef {
        name: "site_local_proxy".into(),
        description: "Send a website to a local app on this server (admin only): every request to the domain \
            (WebSocket included) goes to http://127.0.0.1:<port>, for a service the panel did not start (a docker \
            compose or a systemd unit run by hand). The target is always 127.0.0.1. \
            action=status: whether it is on, the port, whether something listens there, blocked_by (an app, \
            container or load balancer of the panel already serves the domain), and hand_written_files (Nginx files \
            of the site the panel did not write). \
            action=set with port (1024-65535; the panel's own, database and mail ports are refused): a port nothing \
            listens on is taken, with a warning. action=clear: the website serves its files again, as before. \
            set and clear return a preview (what_visitors_get) and a confirm_token first — ASK THE USER, and only \
            after they agree call again with the same arguments plus confirm_token. The setting survives a switch of \
            web server (Nginx <-> MiraServe)."
            .into(),
        input_schema: schema(
            &[("domain", "The website, e.g. app.example.com", str_type()), ("action", "status | set | clear", str_type())],
            &[("port", "set: the port on 127.0.0.1 (1024-65535)", int_type()), super::db_client::confirm_param()],
        ),
    }]
}

/// Server-level power (any loopback port): admins only.
fn require_admin(user: &AuthUser) -> Result<(), AppError> {
    if user.role == "admin" { Ok(()) } else { Err(AppError::Forbidden) }
}

/// The arguments the tool takes (`confirm` is the old confirmation switch
/// every tool still ignores). Any other is refused, never ignored without
/// a word (a `host`, for one: the target is always 127.0.0.1).
const ARGS: [&str; 5] = ["domain", "action", "port", "confirm_token", "confirm"];

fn refuse_unknown_args(args: &Value) -> Result<(), AppError> {
    let Some(o) = args.as_object() else {
        return Err(AppError::Validation("the arguments must be an object".to_owned()));
    };
    match o.keys().find(|k| !ARGS.contains(&k.as_str())) {
        Some(k) => Err(AppError::Validation(format!(
            "unknown argument '{k}' (site_local_proxy takes domain, action, port and confirm_token; the target is always 127.0.0.1)"
        ))),
        None => Ok(()),
    }
}

/// The port argument: a whole number (a string of digits is taken too).
fn port_arg(args: &Value) -> Result<i64, AppError> {
    match args.get("port") {
        Some(Value::Number(n)) => n.as_i64().ok_or_else(|| AppError::Validation("The port must be a number from 1024 to 65535.".to_owned())),
        Some(Value::String(s)) => s.trim().parse().map_err(|_| AppError::Validation("The port must be a number from 1024 to 65535.".to_owned())),
        _ => Err(AppError::Validation("action=set needs port (the app's port on 127.0.0.1, 1024-65535)".to_owned())),
    }
}

pub async fn site_local_proxy(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    refuse_unknown_args(&args)?;
    let name = args.get("domain").and_then(Value::as_str).unwrap_or("").trim().to_owned();
    if name.is_empty() {
        return Err(AppError::Validation("domain is required".to_owned()));
    }
    let domain = super::resolve_domain(&name, user, state).await?;
    let action = args.get("action").and_then(Value::as_str).unwrap_or("status").trim().to_owned();
    match action.as_str() {
        "status" => Ok(ToolsCallResult::json(&local_proxy::status(&state.db, &state.config, &domain).await?)),
        "set" | "clear" => {
            let port = if action == "set" { Some(port_arg(&args)?) } else { None };
            let scope = super::confirm::call_scope("site_local_proxy", &args);
            if !super::db_client::take_token(&args, user, &scope) {
                // The same checks as the change: a call that would be refused
                // is refused now, not after the user agreed.
                let preview = match port {
                    Some(p) => local_proxy::preview_set(&state.db, &state.config, &domain, p).await?,
                    None => local_proxy::preview_clear(&state.db, &state.config, &domain).await?,
                };
                if port.is_none() && !preview.enabled {
                    return Ok(ToolsCallResult::json(&json!({ "applied": false, "status": preview, "next": "It is not on: nothing to clear." })));
                }
                let body = json!({
                    "what_happens": preview.what_visitors_get,
                    "warnings": preview.warnings,
                    "hand_written_files": preview.hand_written_files,
                    "web_server": preview.web_server,
                    "next": "Show this to the user. If they agree, call site_local_proxy again with the same arguments plus confirm_token.",
                });
                return Ok(super::db_client::require_confirmation(&args, user, &scope, body)
                    .unwrap_or_else(|| ToolsCallResult::json(&json!({ "applied": false }))));
            }
            let st = match port {
                Some(p) => local_proxy::set(&state.db, &state.config, &domain, p).await?,
                None => local_proxy::clear(&state.db, &state.config, &domain).await?,
            };
            if st.changed == Some(true) || port.is_some() {
                audit::log_action(
                    &state.db,
                    Some(user.id),
                    if port.is_some() { "domain_local_proxy_set" } else { "domain_local_proxy_clear" },
                    Some("domain"),
                    Some(domain.id),
                    Some(json!({ "domain": domain.domain, "port": st.port, "via": "mcp" })),
                    None,
                    None,
                )
                .await;
            }
            Ok(ToolsCallResult::json(&json!({ "applied": true, "status": st })))
        }
        other => Err(AppError::Validation(format!("unknown action '{other}' (use status, set or clear)"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_port_is_a_number() {
        assert_eq!(port_arg(&json!({ "port": 18877 })).unwrap(), 18877);
        assert_eq!(port_arg(&json!({ "port": "3084" })).unwrap(), 3084);
        assert!(port_arg(&json!({ "port": "x" })).is_err());
        assert!(port_arg(&json!({ "port": 1.5 })).is_err());
        assert!(port_arg(&json!({})).unwrap_err().to_string().contains("needs port"));
    }

    #[test]
    fn unknown_arguments_are_refused() {
        assert!(refuse_unknown_args(&json!({ "domain": "a.test", "action": "set", "port": 18877, "confirm_token": "t" })).is_ok());
        assert!(refuse_unknown_args(&json!({ "domain": "a.test" })).is_ok());
        let err = refuse_unknown_args(&json!({ "domain": "a.test", "action": "set", "port": 18877, "host": "10.0.0.1" })).unwrap_err();
        assert!(matches!(&err, AppError::Validation(m) if m.contains("'host'")), "{err}");
        assert!(refuse_unknown_args(&json!(["a.test"])).is_err());
        // Every argument of the schema is taken.
        let def = tool_definitions().remove(0);
        for k in def.input_schema["properties"].as_object().unwrap().keys() {
            assert!(ARGS.contains(&k.as_str()), "{k}");
        }
    }

    #[test]
    fn non_admins_are_refused() {
        let user = AuthUser { id: uuid::Uuid::nil(), email: "u@example.com".into(), role: "user".into(), is_api_key: false, api_key_id: None, api_permissions: None };
        assert!(matches!(require_admin(&user), Err(AppError::Forbidden)));
    }

    /// Core in both editions, the newest tool (last, so the Full license cap
    /// keeps counting the same tools), admin scope, takes a confirm_token;
    /// status is a read, set and clear are not.
    #[test]
    fn listed_last_admin_only_and_gated() {
        for tools in [super::super::all_tool_definitions(), super::super::community_tool_definitions()] {
            let last = tools.last().expect("tools");
            assert_eq!(last.name, "site_local_proxy");
            assert!(last.input_schema["properties"].get("confirm_token").is_some());
            assert!(last.description.contains("ASK THE USER"));
        }
        assert_eq!(super::super::tool_required_feature("site_local_proxy"), None);
        assert!(super::super::requires_admin("site_local_proxy"));
        use crate::services::ai_tool_safety::call_only_reads;
        assert!(call_only_reads("site_local_proxy", &json!({ "domain": "a.test" })));
        assert!(call_only_reads("site_local_proxy", &json!({ "domain": "a.test", "action": "status" })));
        assert!(!call_only_reads("site_local_proxy", &json!({ "domain": "a.test", "action": "set", "port": 18877 })));
        assert!(!call_only_reads("site_local_proxy", &json!({ "domain": "a.test", "action": "clear" })));
    }
}
