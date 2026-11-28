//! Security routes added with the Solo ↔ Pro parity work (Batch 1), kept out
//! of `routes/security.rs` so the two can change independently. Mounted
//! under `/api/v1/admin` (admin only):
//!
//! - `GET  /security/events/types`        event catalogue (Notifications page)
//! - `POST /security/events/acknowledge-all`
//! - `GET  /fail2ban/whitelist`           never-ban list
//! - `POST /fail2ban/whitelist/add`       `{ ip }`
//! - `POST /fail2ban/whitelist/remove`    `{ ip }`
//! - `GET  /security/rbl/status`          one latest check per server IP
//! - `POST /security/rbl/lookup`          `{ ip }`, any public IP, not stored

use std::sync::Arc;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::security::RblListResult;
use crate::services::{audit, fail2ban_whitelist, rbl_monitor, security_events};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/security/events/types", get(event_types))
        .route("/security/events/acknowledge-all", post(acknowledge_all))
        .route("/fail2ban/whitelist", get(whitelist_get))
        .route("/fail2ban/whitelist/add", post(whitelist_add))
        .route("/fail2ban/whitelist/remove", post(whitelist_remove))
        .route("/security/rbl/status", get(rbl_status))
        .route("/security/rbl/lookup", post(rbl_lookup))
}

// ── Events ──────────────────────────────────────────────────────────────

/// The event types the panel really records (notification filters,
/// dashboard labels), plus the severities.
async fn event_types(_admin: RequireAdmin) -> Json<Value> {
    let types: Vec<Value> = security_events::EVENT_TYPES
        .iter()
        .map(|(t, label)| json!({ "type": t, "label": label }))
        .collect();
    Json(json!({
        "event_types": types,
        "severities": security_events::SEVERITIES,
    }))
}

async fn acknowledge_all(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, AppError> {
    let result = sqlx::query("UPDATE security_events SET acknowledged = TRUE WHERE NOT acknowledged")
        .execute(&state.db)
        .await?;
    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "acknowledge_events",
        Some("security"),
        None,
        Some(json!({ "all": true, "acknowledged_count": result.rows_affected() })),
        None,
        None,
    )
    .await;
    Ok(Json(json!({ "acknowledged": result.rows_affected() })))
}

// ── Fail2ban never-ban list ─────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct IpBody {
    ip: String,
}

/// `{ ips, system }`: `ips` = the system entries first, then the panel's
/// list (what the Firewall page shows); `system` = the fixed ones.
fn whitelist_json(entries: Vec<String>) -> Value {
    let mut ips: Vec<String> = fail2ban_whitelist::SYSTEM_ENTRIES.iter().map(|s| (*s).to_owned()).collect();
    ips.extend(entries);
    json!({ "ips": ips, "system": fail2ban_whitelist::SYSTEM_ENTRIES })
}

async fn whitelist_get(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, AppError> {
    Ok(Json(whitelist_json(fail2ban_whitelist::list(&state.db).await?)))
}

async fn whitelist_add(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(body): Json<IpBody>,
) -> Result<Json<Value>, AppError> {
    let entries = fail2ban_whitelist::add(&state.db, &body.ip).await?;
    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "fail2ban_whitelist_add",
        Some("security"),
        None,
        Some(json!({ "ip": body.ip.trim() })),
        None,
        None,
    )
    .await;
    Ok(Json(whitelist_json(entries)))
}

async fn whitelist_remove(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(body): Json<IpBody>,
) -> Result<Json<Value>, AppError> {
    let entries = fail2ban_whitelist::remove(&state.db, &body.ip).await?;
    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "fail2ban_whitelist_remove",
        Some("security"),
        None,
        Some(json!({ "ip": body.ip.trim() })),
        None,
        None,
    )
    .await;
    Ok(Json(whitelist_json(entries)))
}

// ── RBL ─────────────────────────────────────────────────────────────────

/// One check, with plain verdict fields for the page: `listed_count`,
/// `answered` (lists that replied), `verdict` (`listed` | `clean` |
/// `not_checked` when no list answered) and each listing's removal page.
fn check_json(ip: &str, results: &[RblListResult], checked_at: Option<chrono::DateTime<chrono::Utc>>) -> Value {
    let (listed, answered) = rbl_monitor::summarize(results);
    let verdict = if listed > 0 {
        "listed"
    } else if answered == 0 {
        "not_checked"
    } else {
        "clean"
    };
    json!({
        "ip_address": ip,
        "checked_at": checked_at,
        "listed_count": listed,
        "total_lists": answered,
        "verdict": verdict,
        "listings": results.iter().map(|r| json!({
            "provider": r.provider,
            "listed": r.listed,
            "detail": r.detail,
            "failed": rbl_monitor::lookup_failed(r),
            "delist_url": rbl_monitor::delist_url(&r.provider),
        })).collect::<Vec<_>>(),
    })
}

/// The server's public IPs and the latest stored check of each (one card
/// per IP on the RBL page).
async fn rbl_status(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, AppError> {
    let server_ips =
        rbl_monitor::monitored_ips(&state.config.security.server_ips, state.config.dns.as_ref()).await;
    let mut checks = Vec::with_capacity(server_ips.len());
    for ip in &server_ips {
        match rbl_monitor::get_latest(&state.db, ip).await? {
            Some(c) => {
                let results: Vec<RblListResult> = serde_json::from_value(c.listings.clone()).unwrap_or_default();
                checks.push(check_json(ip, &results, Some(c.checked_at)));
            }
            None => checks.push(json!({ "ip_address": ip, "checked_at": null, "verdict": "never" })),
        }
    }
    Ok(Json(json!({ "server_ips": server_ips, "checks": checks })))
}

/// Check any public IP (a sender's, a gateway's) without storing it.
async fn rbl_lookup(
    _admin: RequireAdmin,
    Json(body): Json<IpBody>,
) -> Result<Json<Value>, AppError> {
    let ip = body.ip.trim();
    let addr: std::net::IpAddr = ip
        .parse()
        .map_err(|_| AppError::Validation(format!("'{ip}' is not an IP address")))?;
    if !rbl_monitor::is_public_ip(addr) {
        return Err(AppError::Validation(format!(
            "{addr} is a private address; blocklists only list public ones"
        )));
    }
    let results = rbl_monitor::check_ip_any(&addr.to_string()).await?;
    Ok(Json(check_json(&addr.to_string(), &results, Some(chrono::Utc::now()))))
}
