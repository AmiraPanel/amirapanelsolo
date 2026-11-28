//! MCP Cloudflare tools: zones and their link status, link (preview, then
//! apply with `confirm: true`; replacing records also needs the
//! `confirm_token` from confirm::gate), unlink, token check. Same names and rules as
//! Amira Pro (services::cloudflare_zones); Solo has one global token.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::cloudflare_token::{self, CfFeature};
use crate::services::cloudflare_zones::{self, LinkRequest};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, schema, str_type};

fn str_array_type() -> Value {
    json!({ "type": "array", "items": { "type": "string" } })
}

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "cloudflare_zones".to_owned(),
            description: "List every Cloudflare zone the panel's token can reach, with plan, status, whether \
                          the nameservers point at Cloudflare (ns_ok), whether the token may edit DNS there, \
                          record counts, and which panel domains live under each zone and whether they are \
                          linked (synced)."
                .to_owned(),
            input_schema: schema(
                &[],
                &[
                    ("search", "Only zones or domains containing this text", str_type()),
                    ("refresh", "Bypass the 2-minute zone cache", bool_type()),
                ],
            ),
        },
        ToolDef {
            name: "cloudflare_link".to_owned(),
            description: "Link panel domains to a Cloudflare zone and sync their DNS records there. Without \
                          confirm=true nothing is written: returns the preview (records to create, to adopt \
                          because Cloudflare already has them, to update because the panel manages them, and \
                          conflicts left unchanged because the name holds something else in Cloudflare). Show \
                          it to the user; call again with confirm=true to apply. Existing Cloudflare records \
                          are never overwritten unless the panel already manages them — except where the user \
                          agrees: a conflict marked replaceable (only A/AAAA/CNAME records in the way, e.g. the \
                          registrar's parking page after buying a domain) is replaced when its hostname is in \
                          `replace`. Never pass `replace` without asking the user first; a call with replace and \
                          confirm=true returns a confirm_token and the exact records that would be deleted. Do \
                          not ask the user to edit DNS by hand for a replaceable conflict."
                .to_owned(),
            input_schema: schema(
                &[("zone", "Cloudflare zone name (e.g. 'example.com') or zone id", str_type())],
                &[
                    ("domains", "Panel domains to link (default: every panel domain under the zone)", str_array_type()),
                    ("domain", "One panel domain to link (alternative to 'domains')", str_type()),
                    ("confirm", "true to apply the previewed changes", bool_type()),
                    ("replace", "Hostnames whose replaceable conflicts the user agreed to replace, e.g. ['example.com', 'www.example.com']", str_array_type()),
                    ("confirm_token", super::db_client::confirm_param().1, str_type()),
                ],
            ),
        },
        ToolDef {
            name: "cloudflare_unlink".to_owned(),
            description: "Stop syncing a domain to Cloudflare. Nothing is deleted at Cloudflare: its records \
                          stay as they are, they are just no longer managed by the panel."
                .to_owned(),
            input_schema: schema(&[("domain", "Panel domain name", str_type())], &[]),
        },
        ToolDef {
            name: "cloudflare_token_check".to_owned(),
            description: "Check the Cloudflare API token: valid/active, its permissions and which panel features \
                          they cover (zone list, DNS, Tunnel, Access) with what is missing, IP-allowlist problems \
                          (error 9109: the token must allow BOTH this server's IPv4 and IPv6), this server's \
                          egress IPs, and a link that opens Cloudflare's create-token page pre-filled."
                .to_owned(),
            input_schema: schema(
                &[],
                &[("features", "Subset of: zones, dns, tunnel, access (default all)", str_array_type())],
            ),
        },
    ]
}

fn key(state: &Arc<AppState>) -> Result<[u8; 32], AppError> {
    super::resolve_encryption_key(state)
        .ok_or_else(|| AppError::Internal("backups.encryption_key not configured".to_owned()))
}

pub async fn cloudflare_zones(args: Value, _user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let refresh = args.get("refresh").and_then(Value::as_bool).unwrap_or(false);
    let search = args.get("search").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
    let resp = cloudflare_zones::list_zones(&state.db, &state.http_client, &key(state)?, refresh).await?;
    if !resp.token_set {
        return Ok(ToolsCallResult::json(&json!({
            "token_set": false,
            "hint": "No Cloudflare token: add one under Settings → DNS (Global Cloudflare Token).",
        })));
    }
    if let Some(e) = &resp.error {
        return Ok(ToolsCallResult::json(&json!({ "error": e })));
    }
    let zones: Vec<Value> = resp
        .zones
        .iter()
        .filter(|z| search.is_empty() || z.zone.name.contains(&search) || z.domains.iter().any(|d| d.domain.contains(&search)))
        .map(|z| {
            json!({
                "zone": z.zone.name,
                "zone_id": z.zone.id,
                "status": z.zone.status,
                "plan": z.zone.plan,
                "ns_ok": z.ns_ok,
                "can_edit_dns": z.can_edit_dns,
                "record_count": z.record_count,
                "linked": z.linked,
                "last_sync_at": z.last_sync_at,
                "domains": z.domains.iter().map(|d| json!({
                    "domain": d.domain,
                    "linked": d.linked,
                    "linked_elsewhere": d.linked_elsewhere,
                    "sync_status": d.sync_status,
                    "last_sync_error": d.last_sync_error,
                    "managed_records": d.managed_records,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(ToolsCallResult::json(&json!({ "total": resp.total, "shown": zones.len(), "zones": zones })))
}

/// The zone and link request a `cloudflare_link` call names: the listed
/// domains, or every panel domain under the zone not linked elsewhere.
async fn link_request(
    args: &Value,
    user: &AuthUser,
    state: &Arc<AppState>,
    key: &[u8; 32],
) -> Result<(cloudflare_zones::ZoneInfo, LinkRequest), AppError> {
    let zone_arg = args
        .get("zone")
        .and_then(Value::as_str)
        .filter(|z| !z.trim().is_empty())
        .ok_or_else(|| AppError::BadRequest("zone is required".to_owned()))?;
    let handle = cloudflare_zones::global_token(&state.db, key)
        .await?
        .ok_or_else(|| AppError::Validation("No Cloudflare token is set (Settings → DNS)".to_owned()))?;
    let zone = cloudflare_zones::resolve_zone(&state.http_client, &handle.token, zone_arg).await?;

    let mut names: Vec<String> = args
        .get("domains")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default();
    if let Some(d) = args.get("domain").and_then(Value::as_str).filter(|d| !d.is_empty()) {
        names.push(d.to_owned());
    }
    let mut domain_ids = Vec::new();
    if names.is_empty() {
        let list = cloudflare_zones::list_zones(&state.db, &state.http_client, key, false).await?;
        if let Some(row) = list.zones.iter().find(|r| r.zone.id == zone.id) {
            domain_ids.extend(row.domains.iter().filter(|d| d.linked_elsewhere.is_none()).map(|d| d.domain_id));
        }
        if domain_ids.is_empty() {
            return Err(AppError::Validation(format!(
                "No panel domain lives under {}. Create one first (create_domain), then link it.",
                zone.name
            )));
        }
    } else {
        for n in &names {
            domain_ids.push(super::resolve_domain(n, user, state).await?.id);
        }
    }
    Ok((zone, LinkRequest { domain_ids, replace: replace_arg(args) }))
}

pub async fn cloudflare_link(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let key = key(state)?;
    let (zone, req) = link_request(&args, user, state, &key).await?;
    // A confirmed call with `replace` deletes records at Cloudflare: it only
    // gets here after the user confirmed the exact list (confirm::gate).
    if args.get("confirm").and_then(Value::as_bool) != Some(true) {
        let plans = cloudflare_zones::preview(&state.db, &state.http_client, &key, &zone.id, &req).await?;
        let replaceable = replaceable_names(&plans);
        let mut out = json!({
            "preview": true,
            "zone": zone.name,
            "what_happens": "Nothing was written. Show this to the user; call again with confirm=true to link and apply.",
            "domains": plans,
        });
        if !replaceable.is_empty() {
            out["replaceable_conflicts"] = json!(replaceable);
            out["next_step"] = json!(
                "Cloudflare already has other address records at these names (see 'existing' and 'parking'). \
                 Ask the user whether to replace them. If they agree, call again with confirm=true and \
                 replace set to those hostnames."
            );
        }
        return Ok(ToolsCallResult::json(&out));
    }
    let outcomes = cloudflare_zones::apply(&state.db, &state.http_client, &key, Some(user.id), &zone.id, &req).await?;
    Ok(ToolsCallResult::json(&json!({ "applied": true, "zone": zone.name, "domains": outcomes })))
}

/// `replace` argument: hostnames, lower-case, de-duplicated.
fn replace_arg(args: &Value) -> Vec<String> {
    let mut names: Vec<String> = args
        .get("replace")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase()).collect())
        .unwrap_or_default();
    names.retain(|n| !n.is_empty());
    names.sort();
    names.dedup();
    names
}

/// Hostnames with a conflict the user could agree to replace.
fn replaceable_names(plans: &[cloudflare_zones::DomainPlan]) -> Vec<String> {
    let mut names: Vec<String> = plans
        .iter()
        .flat_map(|p| p.items.iter())
        .filter(|i| matches!(i.action, cloudflare_zones::PlanAction::Conflict { replaceable: true, .. }))
        .map(|i| i.record.name.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// For the confirmation preview: what a `replace` call would delete and
/// create, from a fresh plan.
pub async fn replace_preview(args: &Value, user: &AuthUser, state: &Arc<AppState>) -> Result<Value, AppError> {
    let key = key(state)?;
    let (zone, req) = link_request(args, user, state, &key).await?;
    let plans = cloudflare_zones::preview(&state.db, &state.http_client, &key, &zone.id, &req).await?;
    let mut replaced = Vec::new();
    let mut still_conflicting = Vec::new();
    for item in plans.iter().flat_map(|p| p.items.iter()) {
        match &item.action {
            cloudflare_zones::PlanAction::Replace { replaces, .. } => replaced.push(json!({
                "name": item.record.name,
                "deleted_at_cloudflare": replaces,
                "new_record": format!("{} {}", item.record.record_type, item.record.content),
            })),
            cloudflare_zones::PlanAction::Conflict { existing, .. } => still_conflicting.push(json!({
                "name": item.record.name,
                "record": format!("{} {}", item.record.record_type, item.record.content),
                "cloudflare_has": existing,
            })),
            _ => {}
        }
    }
    if replaced.is_empty() {
        return Err(AppError::Validation(
            "Nothing to replace: none of the names in `replace` has a replaceable conflict (call without replace to see the preview)".to_owned(),
        ));
    }
    Ok(json!({ "zone": zone.name, "replaced": replaced, "left_unchanged": still_conflicting }))
}

pub async fn cloudflare_unlink(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let name = args
        .get("domain")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let domain = super::resolve_domain(name, user, state).await?;
    cloudflare_zones::unlink(&state.db, Some(user.id), domain.id).await?;
    // Lockdown only makes sense while the panel watches the records.
    crate::services::cloudflare_protection::forget(&state.config.paths, &domain.domain).await;
    Ok(ToolsCallResult::json(&json!({
        "unlinked": domain.domain,
        "note": "Records at Cloudflare were left as they are.",
    })))
}

pub async fn cloudflare_token_check(args: Value, _user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let features: Vec<CfFeature> = args
        .get("features")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).filter_map(CfFeature::parse).collect())
        .unwrap_or_default();
    let key = key(state)?;
    let Some(handle) = cloudflare_zones::global_token(&state.db, &key).await? else {
        return Ok(ToolsCallResult::json(&json!({
            "token_set": false,
            "create_token_url": cloudflare_token::create_token_url(&[CfFeature::Zones, CfFeature::Dns], "Amira Solo"),
            "hint": "No Cloudflare token: create one with the link, then add it under Settings → DNS.",
        })));
    };
    let report = cloudflare_token::check(&state.http_client, &handle.token, &features).await?;
    Ok(ToolsCallResult::json(&json!({ "token_set": true, "report": report })))
}
