//! MCP tools for the hacked-mailbox defence (same names and flow as Amira
//! Pro 1.25.0): sending limits (`email_sending_status`,
//! `email_sending_manage`) and mailbox login protection
//! (`email_login_security`, `email_login_lock`). Pause, deleting held mail
//! and a login lock go through the confirmation gate (`confirm`).

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::{audit, mail_limits, mail_login_guard as guard};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, int_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "email_sending_status".into(),
            description: "Outgoing mail: the sending limits (recipients per hour and per day for each mailbox, and \
                for the whole server — every mailbox and script together; mail over a limit is put on hold instead \
                of sent), per-mailbox overrides and paused senders, mail on hold grouped by sender, and the top \
                senders of the last hour and 24 hours. A paused mailbox (often paused automatically because it tried \
                to send about twice its limit: probably hacked) has everything it sends held. Read-only. Change with \
                email_sending_manage."
                .into(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "email_sending_manage".into(),
            description: "Manage outgoing mail. action=set_limit (email, per_hour/per_day; -1 = unlimited, omitted = \
                the default); remove_limit (email: back to the defaults); set_defaults (mailbox_hour, mailbox_day, \
                server_hour, server_day, enabled, auto_pause; omitted values stay); pause / resume (email: pause \
                holds everything it sends — for a hacked mailbox; change its password too); release_held (sender: \
                send its held mail now) / delete_held (sender: delete its held mail for good — for spam from a \
                hacked mailbox). Look first with email_sending_status."
                .into(),
            input_schema: schema(
                &[("action", "set_limit, remove_limit, set_defaults, pause, resume, release_held or delete_held", str_type())],
                &[
                    ("email", "The mailbox (or sender) address (set_limit, remove_limit, pause, resume)", str_type()),
                    ("per_hour", "Recipients per hour (set_limit; -1 unlimited)", int_type()),
                    ("per_day", "Recipients per day (set_limit; -1 unlimited)", int_type()),
                    ("mailbox_hour", "Default per mailbox per hour (set_defaults)", int_type()),
                    ("mailbox_day", "Default per mailbox per day (set_defaults)", int_type()),
                    ("server_hour", "Whole server per hour (set_defaults)", int_type()),
                    ("server_day", "Whole server per day (set_defaults)", int_type()),
                    ("enabled", "Sending limits on/off (set_defaults)", bool_type()),
                    ("auto_pause", "Pause a mailbox that tries to send about twice its limit (set_defaults)", bool_type()),
                    ("sender", "Sender address of the held mail (release_held, delete_held)", str_type()),
                    ("reason", "Why (pause)", str_type()),
                ],
            ),
        },
        ToolDef {
            name: "email_login_security".into(),
            description: "Login security of the mailboxes. Without email: every mailbox with failed IMAP/POP3/SMTP \
                logins in the last 24 hours, a login lock, a weak password or a recent attack, worst first — \
                failures_24h, ips_24h (distinct source IPs), under_attack (password guessing detected: many failures \
                from many IPs, which fail2ban's per-IP bans do not stop), login_lock, password_weak, last login IP — \
                plus the detection settings. With email: that mailbox in detail — failed logins per hour (48 h) with \
                sample IPs, and every IP it logged in from (protocol imap/pop3/smtp/webmail, first/last seen). \
                check_password=true also tests whether its password is a common one or built from the address (the \
                answer never says which); it also lists address_locks: source addresses the mailbox is locked for. \
                The list also has shared_addresses: per source address with successful logins (offices, schools, \
                mobile networks behind one NAT address) good_logins, mailboxes, unknown_user_failures (usernames that \
                are not a mailbox: a mistyped setup), wrong_password_failures, failing_mailboxes and the decision — \
                shared (fail2ban does not ban it for one device: unknown usernames only notify the owner, wrong \
                passwords lock just that mailbox for that address), spraying (wrong passwords for 3+ mailboxes: banned \
                as usual) or not_shared (fail2ban as usual) — plus the mailboxes locked for one address, the recent \
                notifications and the settings. Read-only apart from storing the password result. Lock or unlock \
                (also lifts address locks) with email_login_lock."
                .into(),
            input_schema: schema(
                &[],
                &[
                    ("email", "One mailbox in detail (default: the list)", str_type()),
                    ("check_password", "With email: test the password against common ones (default false)", bool_type()),
                    ("all", "List every mailbox, not only those with something to show (default false)", bool_type()),
                ],
            ),
        },
        ToolDef {
            name: "email_login_lock".into(),
            description: "Limit where a mailbox can log in from (IMAP, POP3 and SMTP sending), or lift the limit. \
                mode=known_ips: only the IPs it logged in from in the last 30 days (stops password guessing from new \
                IPs; a phone on a new network is blocked too). mode=webmail_only: only the panel's webmail (for a \
                mailbox that is probably compromised). mode=unlock lifts it (and any lock of the mailbox for single \
                shared addresses). The panel's webmail always keeps \
                working. hours: how long (default: until unlocked). Tell the user to change the password when it is \
                weak or the mailbox may be compromised (email_update_password)."
                .into(),
            input_schema: schema(
                &[("email", "The mailbox", str_type()), ("mode", "known_ips, webmail_only or unlock", str_type())],
                &[("hours", "Lock for this many hours (1-720; default until unlocked)", int_type())],
            ),
        },
    ]
}

fn require_admin(user: &AuthUser) -> Result<(), AppError> {
    if user.role == "admin" {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

fn arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, AppError> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| AppError::BadRequest(format!("'{key}' is required for this action")))
}

fn int_arg(args: &Value, key: &str) -> Option<i32> {
    args.get(key).and_then(Value::as_i64).map(|v| i32::try_from(v).unwrap_or(i32::MAX))
}

pub async fn email_sending_status(_args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    Ok(ToolsCallResult::json(&mail_limits::status(&state.db).await?))
}

/// For the confirmation preview of pause / delete_held.
pub async fn sending_preview(args: &Value, state: &Arc<AppState>) -> Result<Value, AppError> {
    let action = arg(args, "action")?;
    match action {
        "delete_held" | "release_held" => {
            let sender = arg(args, "sender")?.to_ascii_lowercase();
            let held = mail_limits::held(&state.db).await?;
            let h = held.iter().find(|h| h.sender == sender);
            Ok(json!({
                "sender": sender,
                "messages": h.map_or(0, |h| h.messages),
                "recipients": h.map_or(0, |h| h.recipients),
                "sample_recipients": h.map(|h| &h.sample_recipients),
            }))
        }
        _ => Ok(json!({ "action": action, "email": args.get("email") })),
    }
}

pub async fn email_sending_manage(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    let action = arg(&args, "action")?;
    let db = &state.db;
    let out = match action {
        "set_limit" => {
            let limit = mail_limits::Limit {
                email: arg(&args, "email")?.to_owned(),
                per_hour: int_arg(&args, "per_hour"),
                per_day: int_arg(&args, "per_day"),
                paused: false,
                reason: None,
                updated_at: chrono::Utc::now(),
            };
            json!(mail_limits::set_limit(db, &limit).await?)
        }
        "remove_limit" => {
            mail_limits::remove_limit(db, arg(&args, "email")?).await?;
            json!({ "removed": true })
        }
        "set_defaults" => {
            let mut s = mail_limits::settings(db).await;
            if let Some(v) = int_arg(&args, "mailbox_hour") { s.mailbox_hour = v; }
            if let Some(v) = int_arg(&args, "mailbox_day") { s.mailbox_day = v; }
            if let Some(v) = int_arg(&args, "server_hour") { s.server_hour = v; }
            if let Some(v) = int_arg(&args, "server_day") { s.server_day = v; }
            if let Some(v) = args.get("enabled").and_then(Value::as_bool) { s.enabled = v; }
            if let Some(v) = args.get("auto_pause").and_then(Value::as_bool) { s.auto_pause = v; }
            json!(mail_limits::save_settings(db, &s).await?)
        }
        "pause" | "resume" => {
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .filter(|r| !r.trim().is_empty())
                .map_or_else(|| format!("{} by {} (AI assistant)", if action == "pause" { "Paused" } else { "Resumed" }, user.email), str::to_owned);
            mail_limits::set_paused(db, arg(&args, "email")?, action == "pause", &reason).await?;
            json!({ "paused": action == "pause" })
        }
        "release_held" | "delete_held" => {
            let n = mail_limits::act_on_held(arg(&args, "sender")?, action == "release_held").await?;
            json!({ "messages": n })
        }
        other => return Err(AppError::BadRequest(format!("Unknown action '{other}'"))),
    };
    audit::log_action(db, Some(user.id), &format!("mail_sending_{action}"), Some("email"), None,
        Some(json!({ "args": args, "via": "mcp" })), None, None).await;
    Ok(ToolsCallResult::json(&out))
}

pub async fn email_login_security(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    if let Some(email) = args.get("email").and_then(Value::as_str).filter(|v| !v.trim().is_empty()) {
        let id = guard::find_by_address(&state.db, email).await?;
        if args.get("check_password").and_then(Value::as_bool) == Some(true) {
            guard::check_password(&state.db, id).await?;
        }
        return Ok(ToolsCallResult::json(&guard::detail(&state.db, id).await?));
    }
    let all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
    let rows = guard::list(&state.db, all).await?;
    Ok(ToolsCallResult::json(&json!({
        "under_attack": rows.iter().filter(|r| r.under_attack).count(),
        "locked": rows.iter().filter(|r| r.login_lock.is_some()).count(),
        "mailboxes": rows,
        "settings": guard::settings(&state.db).await,
        "shared_addresses": match crate::services::mail_shared_ip::status(&state.db).await {
            Ok(s) => json!(s),
            Err(e) => json!({ "error": e.to_string() }),
        },
    })))
}

fn lock_args(args: &Value) -> Result<(Option<&str>, Option<i64>), AppError> {
    let mode = match arg(args, "mode")? {
        "unlock" => None,
        m @ ("known_ips" | "webmail_only") => Some(m),
        other => return Err(AppError::BadRequest(format!("mode must be known_ips, webmail_only or unlock, not '{other}'"))),
    };
    Ok((mode, args.get("hours").and_then(Value::as_i64)))
}

/// For the confirmation preview: what stays allowed.
pub async fn lock_preview(args: &Value, state: &Arc<AppState>) -> Result<Value, AppError> {
    let email = arg(args, "email")?;
    let id = guard::find_by_address(&state.db, email).await?;
    let (mode, hours) = lock_args(args)?;
    let d = guard::detail(&state.db, id).await?;
    let known: Vec<&str> = d
        .logins
        .iter()
        .filter(|l| l.protocol != "webmail" && l.last_seen > chrono::Utc::now() - chrono::Duration::days(30))
        .map(|l| l.ip.as_str())
        .collect();
    Ok(json!({
        "mailbox": email,
        "mode": mode.unwrap_or("unlock"),
        "hours": hours,
        "still_allowed": match mode {
            Some("known_ips") => json!({ "webmail": true, "ips": known }),
            Some(_) => json!({ "webmail": true, "ips": [] }),
            None => json!("everywhere"),
        },
        "failures_24h": d.row.failures_24h,
    }))
}

pub async fn email_login_lock(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    let email = arg(&args, "email")?;
    let id = guard::find_by_address(&state.db, email).await?;
    let (mode, hours) = lock_args(&args)?;
    guard::set_lock(&state.db, state.config.email.as_ref(), id, mode, hours, &format!("Locked by {} (AI assistant)", user.email))
        .await?;
    audit::log_action(
        &state.db,
        Some(user.id),
        if mode.is_some() { "email_login_locked" } else { "email_login_unlocked" },
        Some("email"),
        Some(id),
        Some(json!({ "email": email, "mode": mode, "hours": hours, "via": "mcp" })),
        None,
        None,
    )
    .await;
    let d = guard::detail(&state.db, id).await?;
    Ok(ToolsCallResult::json(&json!({
        "email": email,
        "login_lock": d.row.login_lock,
        "login_lock_until": d.row.login_lock_until,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_modes_are_checked() {
        assert_eq!(lock_args(&json!({ "mode": "unlock" })).unwrap(), (None, None));
        assert_eq!(lock_args(&json!({ "mode": "known_ips", "hours": 24 })).unwrap(), (Some("known_ips"), Some(24)));
        assert!(lock_args(&json!({ "mode": "everything" })).is_err());
        assert!(lock_args(&json!({})).is_err());
    }

    /// Core tools in both editions, listed last (the Full license cap keeps
    /// counting the same older tools), changes gated and manage-scoped.
    #[test]
    fn listed_last_gated_and_scoped() {
        for tools in [super::super::all_tool_definitions(), super::super::community_tool_definitions()] {
            let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
            // Only server_reboot (also core) and the newer Security Checkup /
            // IP reputation / bot tools came after them.
            let end = names.iter().position(|n| *n == "server_reboot").expect("server_reboot");
            assert_eq!(names[end], "server_reboot");
            assert_eq!(&names[end - 4..end], ["email_sending_status", "email_sending_manage", "email_login_security", "email_login_lock"]);
            for t in &tools[end - 4..end] {
                let gated = t.input_schema["properties"].get("confirm_token").is_some();
                assert_eq!(gated, t.name == "email_sending_manage" || t.name == "email_login_lock", "{}", t.name);
            }
        }
        assert_eq!(super::super::tool_permission_scope("email_sending_status"), "read");
        assert_eq!(super::super::tool_permission_scope("email_login_security"), "read");
        assert_eq!(super::super::tool_permission_scope("email_sending_manage"), "manage");
        assert_eq!(super::super::tool_permission_scope("email_login_lock"), "manage");
        use super::super::confirm::consequence;
        assert!(consequence("email_sending_manage", &json!({ "action": "pause" })).is_some());
        assert!(consequence("email_sending_manage", &json!({ "action": "delete_held" })).is_some());
        assert!(consequence("email_sending_manage", &json!({ "action": "release_held" })).is_none());
        assert!(consequence("email_login_lock", &json!({ "mode": "known_ips" })).is_some());
        assert!(consequence("email_login_lock", &json!({ "mode": "unlock" })).is_none());
    }

    #[test]
    fn four_tools_with_pro_names() {
        let names: Vec<String> = tool_definitions().into_iter().map(|t| t.name).collect();
        assert_eq!(names, ["email_sending_status", "email_sending_manage", "email_login_security", "email_login_lock"]);
    }
}
