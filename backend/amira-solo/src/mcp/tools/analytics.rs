//! MCP tools for site analytics — domain summary, daily/hourly stats, server overview.

use std::sync::Arc;

use serde_json::Value;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::analytics;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{int_type, resolve_domain, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "analytics_domain_summary".into(),
            description: "Get a website's analytics for the last 24 hours, 7 days and 30 days, \
                measured from the server's access logs (no tracking script). Each period has: \
                visitors (unique people, bots excluded; for 7d/30d unique visitors per day added up), \
                page views, requests, bot requests, bandwidth, average and p95 response time, \
                server error rate, the change against the period before, top pages, referrers, \
                browsers, operating systems and devices."
                .into(),
            input_schema: schema(&[("domain", "Domain name", str_type())], &[]),
        },
        ToolDef {
            name: "analytics_daily_stats".into(),
            description: "Get daily traffic statistics for a domain over a period. \
                Per day: unique visitors, page views, requests, bot requests, bandwidth, \
                HTTP status breakdown, average and p95 response time (for charting)."
                .into(),
            input_schema: schema(
                &[("domain", "Domain name", str_type())],
                &[("days", "Number of days (default 30, max 90)", int_type())],
            ),
        },
        ToolDef {
            name: "analytics_hourly_stats".into(),
            description: "Get today's (UTC) hourly traffic breakdown for a domain: \
                unique visitors, page views, requests, bot requests, bandwidth, status codes \
                and response times per hour."
                .into(),
            input_schema: schema(&[("domain", "Domain name", str_type())], &[]),
        },
        ToolDef {
            name: "analytics_server_overview".into(),
            description: "Get the traffic of every website on the server: totals for the last \
                24 hours, 7 days and 30 days, and per site visitors, page views, change against \
                the period before, average response time, error rate and bot share \
                (sites for the chosen range, default 30d)."
                .into(),
            input_schema: schema(
                &[],
                &[("range", "Range for the per-site list: 24h, 7d, 30d (default) or 90d", str_type())],
            ),
        },
    ]
}

// ── Handlers ──────────────────────────────────────────────────────────────

/// The site analytics of one range without the chart series, top lists cut
/// to 10 entries.
fn compact(data: &crate::models::analytics::DomainAnalytics) -> Value {
    let mut v = serde_json::to_value(data).unwrap_or(Value::Null);
    if let Some(obj) = v.as_object_mut() {
        obj.remove("series");
        obj.remove("domain_id");
        obj.remove("domain");
        let change = match (
            obj.get("summary").and_then(|s| s["visitors"].as_i64()),
            obj.get("previous").and_then(|s| s["visitors"].as_i64()),
        ) {
            (Some(cur), Some(prev)) => analytics::change_pct(cur, prev),
            _ => None,
        };
        obj.insert("visitors_change_pct".into(), serde_json::json!(change));
        for key in ["top_pages", "referrers", "browsers", "os", "devices"] {
            if let Some(Value::Array(a)) = obj.get_mut(key) {
                a.truncate(10);
            }
        }
    }
    v
}

pub async fn analytics_domain_summary(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".into()))?;
    let domain = resolve_domain(domain_name, user, state).await?;
    let mut out = serde_json::Map::new();
    out.insert("domain".into(), Value::from(domain.domain.clone()));
    out.insert(
        "note".into(),
        Value::from("Measured from the server's access logs: no tracking script, no cookies. Bots are excluded from visitors and page views. Visitors and page views are counted from visitors_since on; earlier days have no visitor data (null)."),
    );
    for (key, range) in [
        ("last_24h", analytics::Range::Hours24),
        ("last_7d", analytics::Range::Days(7)),
        ("last_30d", analytics::Range::Days(30)),
    ] {
        let data = analytics::get_domain_analytics(&state.db, domain.id, &domain.domain, range).await?;
        out.insert(key.into(), compact(&data));
    }
    Ok(ToolsCallResult::json(&Value::Object(out)))
}

pub async fn analytics_daily_stats(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".into()))?;
    let days = args
        .get("days")
        .and_then(|v| v.as_i64())
        .unwrap_or(30)
        .clamp(1, 90) as i32;
    let domain = resolve_domain(domain_name, user, state).await?;
    let stats = analytics::get_domain_daily_stats(&state.db, domain.id, days).await?;
    Ok(ToolsCallResult::json(&stats))
}

pub async fn analytics_hourly_stats(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".into()))?;
    let domain = resolve_domain(domain_name, user, state).await?;
    let stats = analytics::get_domain_hourly_stats(&state.db, domain.id).await?;
    Ok(ToolsCallResult::json(&stats))
}

pub async fn analytics_server_overview(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let range = analytics::Range::parse(Some(
        args.get("range").and_then(|v| v.as_str()).unwrap_or("30d"),
    ))?;
    // Admins see every site; anyone else only their own.
    let account = (user.role != "admin").then_some(user.id);
    let mut out = serde_json::Map::new();
    for (key, r) in [
        ("today", analytics::Range::Hours24),
        ("last_7d", analytics::Range::Days(7)),
        ("last_30d", analytics::Range::Days(30)),
    ] {
        let o = analytics::get_analytics_overview(&state.db, r, account).await?;
        out.insert(key.into(), serde_json::to_value(&o.totals).unwrap_or(Value::Null));
    }
    let o = analytics::get_analytics_overview(&state.db, range, account).await?;
    out.insert("range".into(), Value::from(o.range));
    out.insert("sites".into(), serde_json::to_value(&o.sites).unwrap_or(Value::Null));
    out.insert(
        "note".into(),
        Value::from("today = the last 24 hours. visitors over several days = unique visitors per day, added up. error_rate = share of 5xx responses."),
    );
    Ok(ToolsCallResult::json(&Value::Object(out)))
}
