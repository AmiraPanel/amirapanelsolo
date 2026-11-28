//! MCP tools for server monitoring — resources, services, alerts.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::monitoring::{AlertQuery, MetricsHistoryQuery};
use crate::models::AuthUser;
use crate::services::monitoring;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, int_type, schema, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "monitor_resources".into(),
            description: "Get current server resource usage (CPU, RAM, disk, network, load, uptime) and optionally historical metrics.".into(),
            input_schema: schema(
                &[],
                &[
                    ("metric_type", "Historical metric type: 'cpu', 'ram', 'disk', 'network', 'io' (omit for current snapshot only)", str_type()),
                    ("range", "Time range for history: '1h', '24h', '7d', '30d' (default '24h')", str_type()),
                ],
            ),
        },
        ToolDef {
            name: "monitor_list_services".into(),
            description: "List status of all managed services (web server, mysql, the PostgreSQL clusters postgresql@16-main and postgresql@16-userdata, redis, etc.). Each has status \
                          'running', 'down' (meant to run but not running — a problem) or 'off (optional)' (an optional \
                          service such as ClamAV or Docker switched off on purpose, e.g. to save memory on a small server — \
                          not a problem).".into(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "monitor_manage_service".into(),
            description: "Start, stop, or restart a managed service.".into(),
            input_schema: schema(
                &[
                    ("service", "Service name (e.g. 'nginx', 'mysql', 'redis')", str_type()),
                    ("action", "Action: 'start', 'stop', 'restart'", str_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "monitor_get_alerts".into(),
            description: "List system alerts (resource thresholds, service failures, security events).".into(),
            input_schema: schema(
                &[],
                &[
                    ("acknowledged", "Filter: true=acknowledged only, false=unacknowledged only", bool_type()),
                    ("limit", "Max results (default 50)", int_type()),
                ],
            ),
        },
        ToolDef {
            name: "monitor_acknowledge_alert".into(),
            description: "Acknowledge a system alert by its ID.".into(),
            input_schema: schema(
                &[("alert_id", "Alert ID to acknowledge", int_type())],
                &[],
            ),
        },
        ToolDef {
            name: "monitor_top_processes".into(),
            description: "List top processes by CPU and memory usage.".into(),
            input_schema: schema(&[], &[]),
        },
    ]
}

// ── Handlers ──────────────────────────────────────────────────────────────

pub async fn monitor_resources(
    args: Value,
    _user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let snapshot = monitoring::get_server_snapshot(&state.db).await?;

    // If metric_type is provided, also return historical data
    if let Some(metric_type) = args.get("metric_type").and_then(|v| v.as_str()) {
        let range = args.get("range").and_then(|v| v.as_str()).unwrap_or("24h");
        let query = MetricsHistoryQuery {
            metric_type: metric_type.to_owned(),
            range: range.to_owned(),
        };
        let history = monitoring::get_metrics_history(&state.db, query).await?;
        return Ok(ToolsCallResult::json(&json!({
            "current": snapshot,
            "history": history,
        })));
    }

    Ok(ToolsCallResult::json(&snapshot))
}

pub async fn monitor_list_services(
    _args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let statuses = monitoring::get_service_statuses().await?;
    Ok(ToolsCallResult::json(&statuses))
}

pub async fn monitor_manage_service(
    args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let service = args
        .get("service")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("service is required".into()))?;
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("action is required".into()))?;
    let status = monitoring::manage_service(service, action).await?;
    Ok(ToolsCallResult::json(&status))
}

pub async fn monitor_get_alerts(
    args: Value,
    _user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let query = AlertQuery {
        acknowledged: args.get("acknowledged").and_then(|v| v.as_bool()),
        limit: args.get("limit").and_then(|v| v.as_i64()),
    };
    let alerts = monitoring::list_alerts(&state.db, query).await?;
    let unacked = monitoring::get_unacknowledged_count(&state.db).await?;
    Ok(ToolsCallResult::json(&json!({
        "alerts": alerts,
        "unacknowledged_count": unacked,
    })))
}

pub async fn monitor_acknowledge_alert(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let alert_id = args
        .get("alert_id")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| AppError::BadRequest("alert_id is required".into()))?;
    monitoring::acknowledge_alert(&state.db, alert_id, user.id).await?;
    Ok(ToolsCallResult::json(
        &json!({"acknowledged": true, "alert_id": alert_id}),
    ))
}

pub async fn monitor_top_processes(
    _args: Value,
    _user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let processes = monitoring::get_top_processes().await?;
    Ok(ToolsCallResult::json(&processes))
}
