//! The user confirms before the AI destroys anything.
//!
//! Deleting a site, an app, files, a container, a mailbox, DNS records,
//! restoring a backup over the live site, sending a mail campaign… cannot be
//! undone. Every such call goes through [`gate`] in `dispatch_tool`: without
//! a `confirm_token` nothing happens and the AI gets a preview of what would
//! be lost plus a token bound to this user, this tool and these exact
//! arguments (see `db_client::require_confirmation`). Only the repeat call
//! with that token runs the tool. `db_query` keeps its own, richer gate in
//! `db_client`. Same flow and tool names as Amira Pro (amira-api
//! `mcp::tools::confirm`).

use std::sync::Arc;

use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::db_client;

/// What the tool would do, when the call needs the user's confirmation.
/// `None` for calls that are safe to run at once.
pub fn consequence(name: &str, args: &Value) -> Option<&'static str> {
    let action = args.get("action").and_then(Value::as_str).unwrap_or("");
    Some(match (name, action) {
        ("cpanel_export", "link") => {
            "Creates a private download link for this export (the sites' files, mail, and databases with \
             password hashes). Anyone holding the link can download it until it expires; it is meant for an \
             Amira Pro server's cPanel import."
        }
        ("delete_domain", _) => {
            "Deletes the website: its Nginx config, SSL certificate, DNS zone, and everything \
             attached to it in the panel (apps, mailboxes, DNS records, redirects). The document root stays on disk."
        }
        ("delete_app", _) => "Stops and deletes the app; the site stops answering through it.",
        ("delete_files", _) => "Deletes the file or folder (with everything inside) for good.",
        ("docker_remove", _) => "Stops and deletes the container; data not in a volume is lost.",
        ("docker_prune", _) => {
            "Deletes unused Docker images, build cache and unused networks on the server \
             (never a container or a volume); removed images are downloaded or rebuilt again when needed."
        }
        // Pro gates these two inside the tools (database_apps); Solo's tools
        // had no gate, so they go through the common one.
        ("delete_database", _) => "Deletes the database and its user: all tables and data, permanently.",
        ("update_database_password", _) => {
            "Changes the database user's password: websites and apps that connect with the old password \
             stop working until their configuration is updated."
        }
        ("email_delete_account", _) => "Deletes the mailbox and every message in it.",
        ("email_delete_forwarder", _) => "Deletes the forwarder; mail to it stops being forwarded.",
        ("dns_delete_record", _) => "Deletes the DNS record; anything relying on it stops resolving.",
        ("delete_redirect", _) => "Deletes the redirect.",
        ("db_user_delete", _) => "Deletes the database user: apps that log in with it stop working.",
        ("db_user_revoke", _) => "Removes the user's access to the database: apps that use it there stop working.",
        ("db_user_password", _) => {
            "Changes the database user's password: apps that log in with the old one stop working until updated."
        }
        ("cloudflare_link", _)
            if args.get("confirm").and_then(Value::as_bool) == Some(true)
                && args.get("replace").and_then(Value::as_array).is_some_and(|a| !a.is_empty()) =>
        {
            "Deletes the Cloudflare records listed under details.replaced (deleted_at_cloudflare) and \
             creates the panel's records in their place: those names then point at this server."
        }
        ("cloudflare_proxy_set", _) if args.get("enabled").and_then(Value::as_bool) == Some(false) => {
            "Stops sending the website's visitors through Cloudflare: they reach this server directly and \
             Cloudflare's firewall no longer protects the site. Origin lockdown is removed first."
        }
        ("cloudflare_proxy_set", _) => {
            "Sends the website's visitors through Cloudflare's proxy (the records under details change to \
             proxied): Cloudflare's firewall then checks every request, and visitors see Cloudflare's \
             addresses instead of this server's."
        }
        ("cloudflare_origin_lockdown", _) if args.get("enabled").and_then(Value::as_bool) == Some(false) => {
            "Removes origin lockdown: the website accepts visitors that use the server's IP address directly again."
        }
        ("cloudflare_origin_lockdown", _) => {
            "Locks the website to Cloudflare: every request that does not come through Cloudflare (or the \
             Tunnel) gets 403, so nobody can bypass Cloudflare's firewall by using the server's IP address."
        }
        ("email_login_lock", _) if args.get("mode").and_then(Value::as_str) != Some("unlock") => {
            "Limits where the mailbox can log in from (details.still_allowed): its mail apps on other networks \
             stop receiving and sending until it is unlocked or the lock runs out."
        }
        ("email_sending_manage", "delete_held") => {
            "Deletes for good every message on hold from that sender (details.messages); they are never delivered."
        }
        ("email_sending_manage", "pause") => {
            "Holds everything the mailbox sends from now on, until resumed; the held mail is sent only if \
             someone releases it."
        }
        ("cron_delete", _) => "Deletes the scheduled task.",
        ("delete_ssh_key", _) => "Removes the SSH key; logins with it stop working.",
        ("firewall_delete_rule", _) => "Deletes the firewall rule.",
        ("security_quarantine_delete", _) => "Deletes the quarantined file for good.",
        ("restore_backup", _) => "Overwrites the current files and databases with the backup's copy.",
        ("wp_security_fix", _) => {
            "Changes the WordPress sites listed under details.sites: applies the listed fixes where a site has that \
             problem (file permissions, Nginx rules, wp-config.php constants); with update_plugins, backs up \
             each site and updates its plugins. planted_admins takes the administrator role away from the accounts \
             the scan listed; backdoor_files moves the listed files and plugins to the quarantine (restorable); \
             wp2shell_core installs the minor WordPress core update."
        }
        ("email_marketing_send_campaign", _) => "Sends the campaign to every subscriber of its list. Sent mail cannot be recalled.",
        ("manage_backup_destination", "delete") => "Deletes the backup destination.",
        ("wp_content" | "wp_theme" | "wp_plugin" | "wp_menu" | "wp_option" | "wp_media" | "wp_user", "delete") => {
            "Deletes it from WordPress."
        }
        ("wp_menu", "remove_item") => "Removes the item from the WordPress menu.",
        ("wp_database", "search_replace") => "Rewrites matching text in every table of the WordPress database.",
        ("wp_database", "import") | ("wp_export_import", "import") => {
            "Imports into the WordPress site, overwriting what is there."
        }
        ("upload_open", _) if args.get("import_into").and_then(Value::as_str).is_some_and(|d| !d.trim().is_empty()) => {
            "After the upload, runs the SQL dump in the named database: tables the dump drops or \
             creates are replaced with its contents."
        }
        _ => return None,
    })
}

/// Advertise `confirm_token` on every tool that may need it, so the model
/// knows the two-step flow before its first call.
pub fn annotate(tools: &mut [ToolDef]) {
    for t in tools.iter_mut() {
        if !gated_tool(&t.name) {
            continue;
        }
        let (key, desc, ty) = db_client::confirm_param();
        if let Some(props) = t.input_schema.get_mut("properties").and_then(Value::as_object_mut) {
            if props.contains_key(key) {
                continue;
            }
            let mut p = ty;
            if let Some(o) = p.as_object_mut() {
                o.insert("description".into(), json!(desc));
            }
            props.insert(key.into(), p);
        }
        t.description.push_str(
            " Destructive: NOT done on the first call — it returns a preview and a confirm_token; \
             show the preview to the user and only after they agree call again with the same \
             arguments plus confirm_token.",
        );
    }
}

/// Tools for which some call (any, or a destructive `action`) is gated.
fn gated_tool(name: &str) -> bool {
    ["delete", "remove_item", "search_replace", "import", "delete_held", "pause", ""]
        .iter()
        .any(|a| consequence(name, &json!({ "action": a })).is_some())
}

/// `None` to go ahead (no confirmation needed, or the token matches);
/// otherwise the preview to hand back instead of running the tool.
pub async fn gate(
    name: &str,
    args: &Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<Option<ToolsCallResult>, AppError> {
    let Some(what) = consequence(name, args) else {
        return Ok(None);
    };
    let mut call = args.clone();
    if let Some(o) = call.as_object_mut() {
        o.remove("confirm_token");
    }
    let scope = format!("tool:{name}:{}", canonical(&call));
    if db_client::take_token(args, user, &scope) {
        return Ok(None);
    }
    let mut preview = json!({ "tool": name, "what_happens": what, "arguments": redact(call) });
    if let Some(details) = details(name, args, user, state).await? {
        preview["details"] = details;
    }
    Ok(db_client::require_confirmation(args, user, &scope, preview))
}

/// What exactly would be lost, for the common cases. Also checks the target
/// exists and is the user's, so the AI does not ask the user to confirm a
/// call that would fail anyway.
async fn details(name: &str, args: &Value, user: &AuthUser, state: &Arc<AppState>) -> Result<Option<Value>, AppError> {
    let s = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let database = |k: &str| -> Result<Uuid, AppError> {
        s(k).parse().map_err(|_| AppError::BadRequest(format!("{k} must be a valid UUID")))
    };
    Ok(match name {
        "delete_domain" => {
            let d = super::resolve_domain(&s("domain"), user, state).await?;
            let (apps, mailboxes, records, redirects): (i64, i64, i64, i64) = sqlx::query_as(
                "SELECT (SELECT count(*) FROM apps WHERE domain_id = $1 AND status != 'deleted'), \
                        (SELECT count(*) FROM email_accounts WHERE domain_id = $1), \
                        (SELECT count(*) FROM dns_records WHERE domain_id = $1), \
                        (SELECT count(*) FROM url_redirects WHERE domain_id = $1)",
            )
            .bind(d.id)
            .fetch_one(&state.db)
            .await?;
            // What cloudflare_cleanup=true would remove (only when the panel
            // manages records there).
            let cloudflare = match super::resolve_encryption_key(state) {
                Some(key) => {
                    let p = crate::services::cloudflare_zones::cleanup_preview(&state.db, &state.http_client, &key, &d, user.role == "admin").await?;
                    let cleanup = args.get("cloudflare_cleanup").and_then(Value::as_bool) == Some(true);
                    (!p.candidates.is_empty() || p.error.is_some()).then(|| {
                        json!({
                            "zone": p.zone,
                            "cleanup_requested": cleanup,
                            "would_remove": p.candidates.iter().filter(|c| c.default_selected).map(|c| json!({
                                "name": c.name, "type": c.record_type, "kind": c.kind, "origin": c.origin, "action": c.action,
                            })).collect::<Vec<_>>(),
                            "left_alone": p.candidates.iter().filter(|c| !c.default_selected).map(|c| json!({
                                "name": c.name, "type": c.record_type, "origin": c.origin, "action": c.action,
                            })).collect::<Vec<_>>(),
                            "error": p.error,
                        })
                    })
                }
                None => None,
            };
            Some(json!({
                "domain": d.domain,
                "apps": apps,
                "mailboxes": mailboxes,
                "dns_records": records,
                "redirects": redirects,
                "document_root": d.document_root,
                "cloudflare": cloudflare,
            }))
        }
        // An app / a container, or a Docker Compose stack named by its project
        // or domain: the handler removes either, so the preview finds either.
        "delete_app" => match super::database_apps::lookup_app(&s("app_name"), user, state).await {
            Ok(a) => Some(json!({ "app": a.name, "type": a.app_type, "port": a.port, "status": a.status })),
            Err(e) => Some(stack_preview(&s("app_name"), user, state).await?.ok_or(e)?),
        },
        "docker_remove" => match super::docker::resolve_container(&s("container_name"), user, state).await {
            Ok(c) => Some(json!({ "container": c.name, "image": format!("{}:{}", c.image, c.tag), "status": c.status, "volumes": c.volumes })),
            Err(e) => Some(stack_preview(&s("container_name"), user, state).await?.ok_or(e)?),
        },
        "delete_database" | "update_database_password" => {
            let d = crate::services::databases::get_database(&state.db, database("database_id")?, user.id).await?;
            Some(json!({ "database": d.name, "engine": d.db_type, "user": d.db_user, "size_mb": d.size_mb }))
        }
        "cloudflare_link" => Some(super::cloudflare_zones::replace_preview(args, user, state).await?),
        "email_login_lock" => Some(super::mail_protection::lock_preview(args, state).await?),
        "email_sending_manage" => Some(super::mail_protection::sending_preview(args, state).await?),
        "cloudflare_proxy_set" | "cloudflare_origin_lockdown" => {
            Some(super::cloudflare_protection::preview(name, args, user, state).await?)
        }
        "delete_files" => {
            super::resolve_domain(&s("domain"), user, state).await?;
            Some(json!({ "domain": s("domain"), "path": s("path") }))
        }
        _ => None,
    })
}

/// The confirmation scope of a whole call: the tool and its arguments,
/// without the token itself (nor the old `confirm` switch, so a model that
/// still sends it gets the same code on both calls). For tools that keep their
/// own richer preview (cloudflare_tunnel_route, cloudflare_access_protect).
/// The removal preview of a Compose stack named `name`, if there is one.
async fn stack_preview(name: &str, user: &AuthUser, state: &Arc<AppState>) -> Result<Option<Value>, AppError> {
    let Some(stack) = crate::services::compose_stacks::find_for(&state.db, user, name).await? else { return Ok(None) };
    let ports = crate::services::compose_stacks::host_ports(&state.db, &stack).await;
    Ok(Some(crate::services::compose_stacks::removal_preview(&stack, &ports)))
}

pub(super) fn call_scope(name: &str, args: &Value) -> String {
    let mut call = args.clone();
    if let Some(o) = call.as_object_mut() {
        o.remove("confirm_token");
        o.remove("confirm");
    }
    format!("tool:{name}:{}", canonical(&call))
}

/// Arguments with object keys sorted, so the same request always yields the
/// same token whatever order the model writes the keys in.
fn canonical(v: &Value) -> String {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<_> = m.keys().collect();
                keys.sort();
                let mut out = Map::new();
                for k in keys {
                    out.insert(k.clone(), sort(&m[k]));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    sort(v).to_string()
}

/// Secrets do not belong in a preview the user is shown.
fn redact(mut v: Value) -> Value {
    if let Some(o) = v.as_object_mut() {
        for (k, val) in o.iter_mut() {
            if ["password", "secret", "token", "api_key", "content", "zone_content", "files"].contains(&k.as_str()) {
                *val = json!("[not shown]");
            }
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destructive_calls_are_gated_and_safe_ones_are_not() {
        assert!(consequence("delete_domain", &json!({"domain": "a.com"})).is_some());
        assert!(consequence("wp_plugin", &json!({"action": "delete"})).is_some());
        assert!(consequence("wp_plugin", &json!({"action": "install"})).is_none());
        assert!(consequence("list_domains", &json!({})).is_none());
        assert!(consequence("deploy_nodejs", &json!({})).is_none());
        assert!(gated_tool("wp_plugin") && gated_tool("delete_app") && !gated_tool("wp_info"));
    }

    #[test]
    fn call_scope_ignores_the_token_and_the_old_switch() {
        let a = call_scope("cloudflare_tunnel_route", &json!({"hostname": "a.com", "enabled": true}));
        let b = call_scope(
            "cloudflare_tunnel_route",
            &json!({"enabled": true, "hostname": "a.com", "confirm": true, "confirm_token": "x"}),
        );
        assert_eq!(a, b);
        assert_ne!(a, call_scope("cloudflare_tunnel_route", &json!({"hostname": "a.com", "enabled": true, "replace_records": true})));
        assert_ne!(a, call_scope("cloudflare_access_protect", &json!({"hostname": "a.com", "enabled": true})));
    }

    #[test]
    fn key_order_does_not_change_the_request() {
        assert_eq!(canonical(&json!({"b": 1, "a": {"y": 2, "x": 3}})), canonical(&json!({"a": {"x": 3, "y": 2}, "b": 1})));
    }

    /// delete_domain used to run on `confirm: true`; that flag no longer
    /// skips the gate — only the confirm_token does.
    #[test]
    fn delete_domain_is_gated_even_with_the_old_confirm_flag() {
        assert!(gated_tool("delete_domain"));
        assert!(consequence("delete_domain", &json!({"domain": "a.com", "confirm": true})).is_some());
        let tools = super::super::all_tool_definitions();
        let t = tools.iter().find(|t| t.name == "delete_domain").expect("delete_domain is listed");
        assert!(t.input_schema["properties"].get("confirm_token").is_some());
        assert!(t.input_schema["properties"].get("confirm").is_none());
        assert!(!t.description.contains("confirm=true"));
    }

    /// cloudflare_link: `confirm` stays the preview/apply switch; only a
    /// confirmed call that replaces records needs the token.
    #[test]
    fn cloudflare_link_gates_only_replacements() {
        assert!(consequence("cloudflare_link", &json!({"zone": "a.com"})).is_none());
        assert!(consequence("cloudflare_link", &json!({"zone": "a.com", "confirm": true})).is_none());
        assert!(consequence("cloudflare_link", &json!({"zone": "a.com", "replace": ["a.com"]})).is_none());
        assert!(consequence("cloudflare_link", &json!({"zone": "a.com", "confirm": true, "replace": ["a.com"]})).is_some());
    }

    /// Every gated tool is advertised with confirm_token, in every list.
    #[test]
    fn every_listed_gated_tool_advertises_confirm_token() {
        for tools in [super::super::all_tool_definitions(), super::super::community_tool_definitions()] {
            for t in tools.iter().filter(|t| gated_tool(&t.name)) {
                assert!(t.input_schema["properties"].get("confirm_token").is_some(), "{} lacks confirm_token", t.name);
            }
        }
    }

    #[test]
    fn previews_hide_secrets() {
        let v = redact(json!({"database_id": "x", "password": "hunter2"}));
        assert_eq!(v["password"], "[not shown]");
        assert_eq!(v["database_id"], "x");
    }
}
