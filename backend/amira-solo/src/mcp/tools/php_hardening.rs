//! MCP: PHP Hardening per account (services::php_hardening), every edition.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::php_hardening;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![ToolDef {
        name: "php_hardening".into(),
        description: "PHP hardening (admin only): with it on, the websites' PHP cannot run system commands \
            (exec, shell_exec, system, passthru, proc_open, popen, pcntl_exec are disabled in the account's \
            PHP-FPM pools) and only reads files in the account's home (open_basedir, always on), so an uploaded \
            web shell does far less. On by default for every account; switching it off is kept as the admin's \
            choice. action='view' (default): every account with php_hardened. action='set' with account \
            (username) and on=true/false: applied at once (PHP-FPM reloaded). A few apps need the functions \
            (Composer/Artisan started from the web, some backup or PDF plugins): if a site breaks after \
            hardening, set on=false. WP-CLI, Composer and cron jobs run from the command line are not affected. \
            set: the FIRST call returns a preview and a confirm_token — ask the user, then call again with it."
            .into(),
        input_schema: schema(
            &[],
            &[
                ("action", "view (default) or set", str_type()),
                ("account", "set: the account's username (or Linux user)", str_type()),
                ("on", "set: true to harden, false to allow the functions", bool_type()),
                super::db_client::confirm_param(),
            ],
        ),
    }]
}

pub async fn php_hardening(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    if user.role != "admin" {
        return Err(AppError::Forbidden);
    }
    let action = args.get("action").and_then(Value::as_str).unwrap_or("view").trim();
    let overview = php_hardening::overview(&state.db).await?;
    match action {
        "view" => Ok(ToolsCallResult::json(&serde_json::to_value(&overview).unwrap_or_default())),
        "set" => {
            let on = args.get("on").and_then(Value::as_bool).ok_or_else(|| AppError::BadRequest("on is required".into()))?;
            let name = args.get("account").and_then(Value::as_str).map(str::trim).unwrap_or("");
            let account = overview
                .accounts
                .iter()
                .find(|a| a.username.eq_ignore_ascii_case(name) || a.system_username == name)
                .or_else(|| (overview.accounts.len() == 1 && name.is_empty()).then(|| &overview.accounts[0]))
                .ok_or_else(|| AppError::BadRequest(format!("No account '{name}' (see php_hardening action=view)")))?;
            let scope = super::confirm::call_scope("php_hardening", &args);
            if !super::db_client::take_token(&args, user, &scope) {
                let preview = json!({
                    "account": account.username,
                    "currently_hardened": account.php_hardened,
                    "what_happens": if on {
                        "The account's websites can no longer run system commands from PHP (PHP-FPM is reloaded)."
                    } else {
                        "The account's websites may run system commands from PHP again — a web shell could too."
                    },
                });
                return Ok(super::db_client::require_confirmation(&args, user, &scope, preview)
                    .unwrap_or_else(|| ToolsCallResult::json(&json!({ "applied": false }))));
            }
            Ok(ToolsCallResult::json(&php_hardening::set(&state.db, account.account_id, on, Some(user.id)).await?))
        }
        other => Err(AppError::BadRequest(format!("unknown action '{other}' (view or set)"))),
    }
}

#[cfg(test)]
mod tests {
    /// Core in both editions, takes a confirm_token, manage scope.
    #[test]
    fn listed_in_both_editions_and_gated() {
        for tools in [super::super::all_tool_definitions(), super::super::community_tool_definitions()] {
            let t = tools.iter().find(|t| t.name == "php_hardening").expect("php_hardening listed");
            assert!(t.input_schema["properties"].get("confirm_token").is_some());
        }
        assert_eq!(super::super::tool_permission_scope("php_hardening"), "manage");
        assert_eq!(super::super::tool_required_feature("php_hardening"), None);
    }
}
