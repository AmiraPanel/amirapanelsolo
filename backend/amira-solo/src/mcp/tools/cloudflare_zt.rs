//! MCP tools for Cloudflare Zero Trust (admin only): tunnel status, route a
//! hostname through the tunnel, protect a hostname with Cloudflare Access.
//! Changes are two-step: the first call returns a preview; the same call
//! with the preview's `confirm_token` applies it (after the user agreed). Same logic as the
//! Zero Trust page (services::cloudflare_tunnel, services::cloudflare_access)
//! and the same tools as amira-api.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::audit;
use crate::services::cloudflare_access as access;
use crate::services::cloudflare_tunnel as tunnel;
use crate::services::cloudflare_zt as zt;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, schema, str_type};

fn str_list() -> Value {
    json!({ "type": "array", "items": { "type": "string" } })
}

/// Names of the tools in this module.
pub const TOOL_NAMES: &[&str] = &[
    "cloudflare_tunnel_status",
    "cloudflare_tunnel_route",
    "cloudflare_access_protect",
];

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "cloudflare_tunnel_status".into(),
            description: "Cloudflare Tunnel and Access status for this server (admin only): whether a tunnel is set up, \
                its health and connectors, cloudflared on the server, which hostnames (panel, webmail, sites) are served \
                through the tunnel and their DNS state, tunnel-only mode, whether the Cloudflare token has the Tunnel/Access/DNS \
                permissions, and how visitor IPs are trusted."
                .into(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "cloudflare_tunnel_route".into(),
            description: "Serve a hostname of this server (a site, the panel or the webmail host) through the Cloudflare \
                Tunnel, or stop doing so (admin only). Adds/removes the tunnel ingress rule and the proxied CNAME \
                <tunnel-id>.cfargotunnel.com; never overwrites DNS records that point elsewhere, and replaces A/AAAA \
                records pointing at this server only with replace_records=true (they are restored on removal). FIRST call \
                without confirm to get a preview, show it to the user, then call again with the same arguments plus its confirm_token."
                .into(),
            input_schema: schema(
                &[
                    ("hostname", "Host name, e.g. shop.example.com", str_type()),
                    ("enabled", "true = serve through the tunnel, false = stop", bool_type()),
                ],
                &[
                    ("origin", "Sites only: auto (default), https or http — how cloudflared reaches nginx", str_type()),
                    ("replace_records", "Allow replacing A/AAAA records that point at this server with the tunnel CNAME", bool_type()),
                    ("service", "For another local service (custom route): e.g. http://127.0.0.1:8080", str_type()),
                    super::db_client::confirm_param(),
                ],
            ),
        },
        ToolDef {
            name: "cloudflare_access_protect".into(),
            description: "Protect a hostname (optionally a path) with Cloudflare Access (admin only): visitors sign in at \
                Cloudflare (allowed emails, email domains, one-time PIN, or identity providers of the Zero Trust account) \
                before reaching it. For the panel host, machine paths (MCP, webhooks, OAuth, Let's Encrypt) stay reachable \
                unless bypass_machine_paths=false; the Amira login still applies. FIRST call without confirm to get a preview, \
                show it to the user, then call again with the same arguments plus its confirm_token."
                .into(),
            input_schema: schema(
                &[("hostname", "Host name to protect, e.g. panel.example.com", str_type())],
                &[
                    ("path", "Only this path, e.g. /wp-admin (default: the whole host)", str_type()),
                    ("emails", "Allowed email addresses", str_list()),
                    ("email_domains", "Allowed email domains, e.g. example.com", str_list()),
                    ("one_time_pin", "Allow sign-in with a one-time PIN sent by email", bool_type()),
                    ("idp_ids", "Identity provider ids (see cloudflare_tunnel_status → access)", str_list()),
                    ("session_duration", "e.g. 24h (default), 30m, 168h", str_type()),
                    ("bypass_machine_paths", "Keep MCP/webhooks/OAuth/ACME paths reachable (default true)", bool_type()),
                    super::db_client::confirm_param(),
                ],
            ),
        },
    ]
}

/// Server-wide features: admins only (Solo's MCP registry has no admin gate).
fn require_admin(user: &AuthUser) -> Result<(), AppError> {
    if user.role == "admin" {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

async fn token(state: &Arc<AppState>) -> Result<zt::AdminToken, AppError> {
    let key = zt::encryption_key(&state.config)?;
    zt::require_admin_token(&state.db, &key).await
}

pub async fn cloudflare_tunnel_status(
    _args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    let mut status = zt::status_view(&state.db, &state.http_client, &state.config).await?;
    let key = zt::encryption_key(&state.config)?;
    let tok = zt::admin_token(&state.db, &key).await?;
    let routes = tunnel::routes_view(
        &state.db,
        &state.http_client,
        &tunnel::server_ips(&state.config),
        tok.as_ref(),
    )
    .await?;
    status["hostnames"] = json!(routes
        .candidates
        .iter()
        .map(|c| json!({
            "hostname": c.hostname, "kind": c.kind, "owner": c.owner,
            "through_tunnel": c.route.is_some(), "dns": c.dns.state,
            "supported": c.supported, "reason": c.reason,
        }))
        .collect::<Vec<_>>());
    status["unmanaged_rules"] = json!(routes.unmanaged_rules);
    if status["tunnel"].is_object() {
        status["tunnel_only"] =
            serde_json::to_value(tunnel::tunnel_only_view(&state.db, &state.http_client).await?)
                .unwrap_or_default();
    }
    if let Some(t) = tok.as_ref() {
        if let Ok(acc) = zt::work_account(&state.db, &state.http_client, t).await {
            status["access"] = match access::overview(
                &state.db,
                &state.http_client,
                t,
                &acc,
                &axum::http::HeaderMap::new(),
            )
            .await
            {
                Ok(v) => json!({
                    "team_domain": v.team_domain,
                    "identity_providers": v.identity_providers,
                    "apps": v.apps,
                    "enforce_panel": v.enforce_panel,
                }),
                Err(e) => json!({ "error": e.to_string() }),
            };
        }
    }
    Ok(ToolsCallResult::json(&status))
}

pub async fn cloudflare_tunnel_route(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    let req = tunnel::RouteRequest {
        hostname: args
            .get("hostname")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        enabled: args.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        origin: args
            .get("origin")
            .and_then(Value::as_str)
            .map(str::to_owned),
        replace_records: args
            .get("replace_records")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        service: args
            .get("service")
            .and_then(Value::as_str)
            .map(str::to_owned),
    };
    let tok = token(state).await?;
    let scope = super::confirm::call_scope("cloudflare_tunnel_route", &args);
    if !super::db_client::take_token(&args, user, &scope) {
        let p = tunnel::preview(
            &state.db,
            &state.http_client,
            &tunnel::server_ips(&state.config),
            &tok,
            &req,
        )
        .await?;
        if p.blocked {
            let next = "This cannot be applied as asked; explain the actions to the user.";
            return Ok(ToolsCallResult::json(&json!({ "preview": true, "plan": p, "next": next })));
        }
        let next = if p.needs_replace_confirmation {
            "The A/AAAA record(s) pointing at this server must be replaced. Show this to the user; only if they agree, call again with replace_records=true (that returns a new preview and confirm_token)."
        } else {
            "Show this to the user. If they agree, call cloudflare_tunnel_route again with the same arguments plus confirm_token."
        };
        if let Some(ask) = super::db_client::require_confirmation(&args, user, &scope, json!({ "plan": p, "next": next })) {
            return Ok(ask);
        }
    }
    let (route, notes) = tunnel::apply(
        &state.db,
        &state.http_client,
        &tunnel::server_ips(&state.config),
        &tok,
        &req,
    )
    .await?;
    audit::log_action(
        &state.db,
        Some(user.id),
        if req.enabled {
            "cloudflare_tunnel_route_add"
        } else {
            "cloudflare_tunnel_route_remove"
        },
        Some("cloudflare"),
        None,
        Some(json!({ "hostname": req.hostname, "via": "mcp", "notes": notes })),
        None,
        None,
    )
    .await;
    Ok(ToolsCallResult::json(
        &json!({ "done": true, "route": route, "notes": notes }),
    ))
}

pub async fn cloudflare_access_protect(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    require_admin(user)?;
    let list = |k: &str| -> Vec<String> {
        args.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let req = access::AccessRequest {
        hostname: args
            .get("hostname")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        path: args.get("path").and_then(Value::as_str).map(str::to_owned),
        emails: list("emails"),
        email_domains: list("email_domains"),
        one_time_pin: args
            .get("one_time_pin")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        idp_ids: list("idp_ids"),
        session_duration: args
            .get("session_duration")
            .and_then(Value::as_str)
            .unwrap_or("24h")
            .to_owned(),
        bypass_machine_paths: args
            .get("bypass_machine_paths")
            .and_then(Value::as_bool)
            .unwrap_or(true),
    };
    let tok = token(state).await?;
    let acc = zt::work_account(&state.db, &state.http_client, &tok).await?;
    let scope = super::confirm::call_scope("cloudflare_access_protect", &args);
    if !super::db_client::take_token(&args, user, &scope) {
        let p = access::preview(&state.db, &state.http_client, &tok, &acc, &req).await?;
        if p.blocked {
            let next = "This cannot be applied; explain why to the user.";
            return Ok(ToolsCallResult::json(&json!({ "preview": true, "plan": p, "next": next })));
        }
        let next = "Show this to the user. If they agree, call cloudflare_access_protect again with the same arguments plus confirm_token.";
        if let Some(ask) = super::db_client::require_confirmation(&args, user, &scope, json!({ "plan": p, "next": next })) {
            return Ok(ask);
        }
    }
    let (app, notes) =
        access::protect(&state.db, &state.http_client, &tok, &acc, user.id, &req).await?;
    audit::log_action(
        &state.db,
        Some(user.id),
        "cloudflare_access_protect",
        Some("cloudflare"),
        None,
        Some(json!({ "hostname": req.hostname, "path": req.path, "app": app.id, "via": "mcp" })),
        None,
        None,
    )
    .await;
    Ok(ToolsCallResult::json(
        &json!({ "done": true, "app": app, "notes": notes }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definitions_match_the_names() {
        let defs = tool_definitions();
        assert_eq!(
            defs.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
            TOOL_NAMES
        );
    }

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
        let admin = AuthUser {
            role: "admin".into(),
            ..user
        };
        assert!(require_admin(&admin).is_ok());
    }
}
