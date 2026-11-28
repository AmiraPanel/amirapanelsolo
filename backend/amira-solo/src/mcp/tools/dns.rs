//! MCP tools for DNS record management and URL redirects.

use std::sync::Arc;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::dns::{CreateDnsRecordRequest, UpdateDnsRecordRequest};
use crate::models::redirect::CreateRedirectRequest;
use crate::models::AuthUser;
use crate::services::web_apply::{self, RuleTable};
use crate::services::{dns, nginx, redirects};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, int_type, resolve_domain, resolve_encryption_key, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        // ── DNS tools ──
        ToolDef {
            name: "dns_list_records".to_owned(),
            description: "List all DNS records for a domain.".to_owned(),
            input_schema: schema(
                &[("domain", "Domain name", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "dns_create_record".to_owned(),
            description: "Create a DNS record for a domain.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("record_type", "Record type (A, AAAA, CNAME, MX, TXT, SRV, NS, CAA)", str_type()),
                    ("name", "Record name (e.g. '@' or 'www')", str_type()),
                    ("content", "Record content/value", str_type()),
                ],
                &[
                    ("ttl", "TTL in seconds (default 3600)", int_type()),
                    ("priority", "Priority (for MX/SRV records)", int_type()),
                    ("cf_proxied", "Cloudflare proxy (if CF integration active). Leave out to use the domain's proxy default for website names (mail and service names stay DNS only)", bool_type()),
                ],
            ),
        },
        ToolDef {
            name: "dns_update_record".to_owned(),
            description: "Update an existing DNS record.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("record_id", "UUID of the DNS record to update", str_type()),
                ],
                &[
                    ("content", "New record content/value", str_type()),
                    ("ttl", "New TTL in seconds", int_type()),
                    ("priority", "New priority", int_type()),
                    ("cf_proxied", "Enable/disable Cloudflare proxy. Leave out to keep the proxy status Cloudflare has", bool_type()),
                ],
            ),
        },
        ToolDef {
            name: "dns_delete_record".to_owned(),
            description: "Delete a DNS record.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("record_id", "UUID of the DNS record to delete", str_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "dns_import_zone".to_owned(),
            description: "Import DNS records from BIND zone file format. Parses line-by-line and creates records. Use dry_run=true to preview without creating.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("zone_content", "BIND zone file content", str_type()),
                ],
                &[
                    ("dry_run", "Preview only, don't create records (default false)", bool_type()),
                ],
            ),
        },
        // ── Redirect tools ──
        ToolDef {
            name: "list_redirects".to_owned(),
            description: "List all URL redirects for a domain.".to_owned(),
            input_schema: schema(
                &[("domain", "Domain name", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "create_redirect".to_owned(),
            description: "Create a URL redirect for a domain. On the MiraServe variant `scope` chooses what is redirected: one exact path (default), a folder with everything below it, the whole site to another host, or www to the bare domain (or back); regular expressions are an Nginx feature.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("source_path", "Source path (e.g. '/old-page'; for scope 'folder' the folder, e.g. '/old'; ignored for 'site' and the www scopes — send '/')", str_type()),
                    ("destination_url", "Destination URL (for scope 'folder': the new folder or host, e.g. '/new' or 'https://new.example.com'; for 'site': 'https://new.example.com'; ignored for the www scopes — send '/')", str_type()),
                ],
                &[
                    ("redirect_type", "301 (permanent) or 302 (temporary), default 301", int_type()),
                    ("is_regex", "Treat source_path as regex pattern (Nginx only)", bool_type()),
                    ("scope", "MiraServe variant only: 'path' (default), 'folder' (/old/a/b -> /new/a/b), 'site' (every path, to another host), 'www_to_apex', 'apex_to_www'", str_type()),
                    ("keep_query", "MiraServe variant only: keep the visitor's query string. Default true", bool_type()),
                ],
            ),
        },
        ToolDef {
            name: "delete_redirect".to_owned(),
            description: "Delete a URL redirect.".to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    ("redirect_id", "UUID of the redirect to delete", str_type()),
                ],
                &[],
            ),
        },
    ]
}

// ── DNS handlers ──

pub async fn dns_list_records(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let records = dns::list_records(&state.db, domain.id).await?;
    Ok(ToolsCallResult::json(&records))
}

pub async fn dns_create_record(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let record_type = args
        .get("record_type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("record_type is required".to_owned()))?;
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("name is required".to_owned()))?;
    let content = args
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("content is required".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS not configured".to_owned()))?;
    let enc_key = resolve_encryption_key(state);

    let req = CreateDnsRecordRequest {
        record_type: record_type.to_owned(),
        name: name.to_owned(),
        content: content.to_owned(),
        ttl: args.get("ttl").and_then(|v| v.as_i64()).map(|v| v as i32),
        priority: args
            .get("priority")
            .and_then(|v| v.as_i64())
            .map(|v| v as i32),
        cf_proxied: args.get("cf_proxied").and_then(|v| v.as_bool()),
    };

    let record = dns::create_record(
        &state.db,
        domain.id,
        req,
        dns_config,
        &state.http_client,
        enc_key.as_ref(), super::acts_as_admin(user))
    .await?;
    Ok(ToolsCallResult::json(&record))
}

pub async fn dns_update_record(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let record_id: Uuid = args
        .get("record_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("record_id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("record_id must be a valid UUID".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS not configured".to_owned()))?;
    let enc_key = resolve_encryption_key(state);

    let req = UpdateDnsRecordRequest {
        content: args
            .get("content")
            .and_then(|v| v.as_str())
            .map(|s| s.to_owned()),
        ttl: args.get("ttl").and_then(|v| v.as_i64()).map(|v| v as i32),
        priority: args
            .get("priority")
            .and_then(|v| v.as_i64())
            .map(|v| v as i32),
        cf_proxied: args.get("cf_proxied").and_then(|v| v.as_bool()),
    };

    let record = dns::update_record(
        &state.db,
        domain.id,
        record_id,
        req,
        dns_config,
        &state.http_client,
        enc_key.as_ref(),
        super::acts_as_admin(user),
    )
    .await?;
    Ok(ToolsCallResult::json(&record))
}

pub async fn dns_delete_record(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let record_id: Uuid = args
        .get("record_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("record_id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("record_id must be a valid UUID".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS not configured".to_owned()))?;
    let enc_key = resolve_encryption_key(state);

    let result = dns::delete_record(
        &state.db,
        domain.id,
        record_id,
        dns_config,
        &state.http_client,
        enc_key.as_ref(),
        super::acts_as_admin(user),
    )
    .await?;
    Ok(ToolsCallResult::json(&result))
}

pub async fn dns_import_zone(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let zone_content = args
        .get("zone_content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("zone_content is required".to_owned()))?;
    let dry_run = args
        .get("dry_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let domain = resolve_domain(domain_name, user, state).await?;
    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS not configured".to_owned()))?;
    let enc_key = resolve_encryption_key(state);

    let mut created = 0u32;
    let mut skipped = 0u32;
    let mut errors: Vec<String> = Vec::new();
    let mut default_ttl: i32 = 3600;

    for line in zone_content.lines() {
        let line = line.trim();
        // Skip empty lines and comments
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        // Strip inline comments
        let line = line.split(';').next().unwrap_or(line).trim();
        if line.is_empty() {
            continue;
        }
        // Handle $TTL directive (supports BIND time suffixes: 1d, 1h, 1w, etc.)
        if line.starts_with("$TTL") {
            if let Some(ttl_str) = line.split_whitespace().nth(1) {
                default_ttl = parse_bind_ttl(ttl_str).unwrap_or(default_ttl);
            }
            continue;
        }
        // Skip $ORIGIN and other directives
        if line.starts_with('$') {
            skipped += 1;
            continue;
        }

        // Parse BIND record: name [TTL] [IN] TYPE rdata...
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            skipped += 1;
            continue;
        }

        let rec_name = parts[0];
        let mut idx = 1;
        let mut ttl = default_ttl;

        // Optional TTL (numeric or BIND time suffix like 3600, 1h, 1d)
        if idx < parts.len() {
            if let Some(parsed_ttl) = parse_bind_ttl(parts[idx]) {
                ttl = parsed_ttl;
                idx += 1;
            }
        }
        // Optional IN class
        if idx < parts.len() && parts[idx].eq_ignore_ascii_case("IN") {
            idx += 1;
        }

        if idx >= parts.len() {
            skipped += 1;
            continue;
        }

        let record_type = parts[idx].to_uppercase();
        idx += 1;

        // Skip SOA records
        if record_type == "SOA" {
            skipped += 1;
            continue;
        }

        if idx >= parts.len() {
            skipped += 1;
            continue;
        }

        let rdata: Vec<&str> = parts[idx..].to_vec();

        // Parse priority for MX/SRV, then remaining content
        let (priority, actual_content) = if record_type == "MX" || record_type == "SRV" {
            if let Some(pri) = rdata.first().and_then(|p| p.parse::<i32>().ok()) {
                if rdata.len() > 1 {
                    (Some(pri), rdata[1..].join(" "))
                } else {
                    (Some(pri), String::new())
                }
            } else {
                (None, rdata.join(" "))
            }
        } else {
            (None, rdata.join(" "))
        };

        if actual_content.is_empty() {
            skipped += 1;
            continue;
        }

        if dry_run {
            created += 1;
            continue;
        }

        let req = CreateDnsRecordRequest {
            record_type: record_type.clone(),
            name: rec_name.to_owned(),
            content: actual_content,
            ttl: Some(ttl),
            priority,
            cf_proxied: None,
        };

        match dns::create_record(
            &state.db,
            domain.id,
            req,
            dns_config,
            &state.http_client,
            enc_key.as_ref(), super::acts_as_admin(user))
        .await
        {
            Ok(_) => created += 1,
            Err(e) => errors.push(format!("{rec_name} {record_type}: {e}")),
        }
    }

    Ok(ToolsCallResult::json(&json!({
        "records_created": created,
        "skipped": skipped,
        "errors": errors,
        "dry_run": dry_run,
    })))
}

// ── Redirect handlers ──

pub async fn list_redirects(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;
    let list = redirects::list_redirects(&state.db, domain.id, domain.account_id).await?;
    Ok(ToolsCallResult::json(&list))
}

pub async fn create_redirect(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let source_path = args
        .get("source_path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("source_path is required".to_owned()))?;
    let destination_url = args
        .get("destination_url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("destination_url is required".to_owned()))?;

    let redirect_type = args
        .get("redirect_type")
        .and_then(|v| v.as_i64())
        .unwrap_or(301) as i32;
    if !matches!(redirect_type, 301 | 302) {
        return Err(AppError::BadRequest(
            "redirect_type must be 301 or 302".into(),
        ));
    }
    let is_regex = args
        .get("is_regex")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let domain = resolve_domain(domain_name, user, state).await?;

    let req = CreateRedirectRequest {
        source_path: source_path.to_owned(),
        destination_url: destination_url.to_owned(),
        redirect_type,
        is_regex,
        scope: args.get("scope").and_then(|v| v.as_str()).map(str::to_owned),
        keep_query: args.get("keep_query").and_then(|v| v.as_bool()),
    };

    let copy = web_apply::copy_rows(&state.db, RuleTable::Redirects, domain.id).await?;
    let redirect =
        redirects::create_redirect(&state.db, domain.account_id, domain.id, &req).await?;
    apply_redirects(state, &copy, domain.id, domain.account_id, &domain.domain).await?;

    Ok(ToolsCallResult::json(&redirect))
}

pub async fn delete_redirect(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let redirect_id: Uuid = args
        .get("redirect_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("redirect_id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("redirect_id must be a valid UUID".to_owned()))?;

    let domain = resolve_domain(domain_name, user, state).await?;

    // Verify the redirect belongs to this domain before deleting.
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM url_redirects WHERE id = $1 AND domain_id = $2)",
    )
    .bind(redirect_id)
    .bind(domain.id)
    .fetch_one(&state.db)
    .await?;
    if !exists {
        return Err(AppError::NotFound);
    }

    let copy = web_apply::copy_rows(&state.db, RuleTable::Redirects, domain.id).await?;
    redirects::delete_redirect(&state.db, redirect_id, domain.id, domain.account_id).await?;
    apply_redirects(state, &copy, domain.id, domain.account_id, &domain.domain).await?;

    Ok(ToolsCallResult::json(&json!({"deleted": true})))
}

/// Write the site's redirects and reload; on an error the domain's rows go
/// back to `copy` (services::web_apply).
async fn apply_redirects(state: &Arc<AppState>, copy: &web_apply::RowCopy, domain_id: Uuid, account_id: Uuid, domain: &str) -> Result<(), AppError> {
    let outcome = async {
        redirects::sync_redirects(&state.db, domain_id, account_id, &state.config.paths, domain).await?;
        nginx::reload_nginx().await
    }
    .await;
    web_apply::undo_on_error(&state.db, copy, domain, outcome, || redirects::sync_redirects(&state.db, domain_id, account_id, &state.config.paths, domain)).await
}

/// Parse a BIND-style TTL value (plain seconds or with suffix: s/m/h/d/w).
fn parse_bind_ttl(s: &str) -> Option<i32> {
    // Pure numeric
    if let Ok(n) = s.parse::<i32>() {
        return Some(n);
    }
    // Single suffix: 86400, 1d, 12h, 30m, 1w
    let s = s.to_lowercase();
    let (num_part, multiplier) = if let Some(n) = s.strip_suffix('w') {
        (n, 604800)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86400)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1)
    } else {
        return None;
    };
    num_part.parse::<i32>().ok().map(|n| n * multiplier)
}
