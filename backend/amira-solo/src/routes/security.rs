use axum::extract::{Path, Query, State};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use std::sync::Arc;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::security::{
    AcknowledgeEventsRequest, ActiveToggleRequest, AuditLogPurgeQuery, AuditLogQuery, AuditLogResponse,
    DbScanRequest, DbScanResult, EnhancedScanRequest,
    Fail2banStatus, Fail2banUnbanRequest, FirewallDeleteRequest,
    FirewallLogResponse, FirewallRuleRequest, FirewallStatus,
    FirewallToggleRequest, IpBlocklist, IpBlocklistRequest, IpCheckRequest, IpCheckResult,
    KillProcessRequest, LynisAudit, NotificationChannel, NotificationChannelRequest,
    QuarantineActionRequest, QuarantinedFile, RblCheck, RootkitScan, RootkitScanRequest,
    ScanHistoryQuery, ScanHistoryResponse, ScanSchedule, ScanScheduleRequest, SecurityDashboard,
    SecurityEventQuery, SecurityEventResponse, SuspiciousProcess, VirusScan, WafConfig,
    WafConfigUpdate, WafEventQuery, WafEventResponse, WafException, WafExceptionRequest,
};
use crate::services::{
    audit, db_scanner, fail2ban, firewall, ipdb, lynis, modsecurity, notifications,
    process_monitor, rbl_monitor, rootkit_scanner, security_dashboard, security_scanner, web_guard,
};
use crate::state::AppState;

// -- Pagination defaults (reused for inline queries) --------------------------

const DEFAULT_PAGE: i64 = 1;
const DEFAULT_PER_PAGE: i64 = 50;
const MAX_PER_PAGE: i64 = 200;


pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // -- Existing routes --------------------------------------------------
        .route("/firewall/status", get(firewall_status))
        .route("/firewall/toggle", post(firewall_toggle))
        .route(
            "/firewall/rules",
            post(firewall_add_rule).delete(firewall_delete_rule),
        )
        .route("/fail2ban/status", get(fail2ban_status))
        .route("/fail2ban/unban", post(fail2ban_unban))
        .route("/audit-log", get(list_audit_log).delete(purge_audit_log))
        // -- Security dashboard -----------------------------------------------
        .route("/security/dashboard", get(security_dashboard_handler))
        // -- Threat map, GeoIP, security summary (ported from Amira Pro) ------
        .route("/security/threat-map", get(threat_map))
        .route("/security/threat-map/location", put(threat_map_location))
        .route("/security/geoip", post(geoip_lookup))
        .route("/security/notifications/summary", get(get_security_summary).put(set_security_summary))
        .route("/security/notifications/summary/send", post(send_security_summary))
        // -- Enhanced scanning ------------------------------------------------
        .route("/security/scan", post(enhanced_scan))
        .route("/security/scan/history", get(scan_history))
        .route("/security/scan/{id}", get(get_scan))
        // -- Quarantine -------------------------------------------------------
        .route("/security/quarantine", get(list_quarantine))
        .route("/security/quarantine/{id}/action", post(quarantine_action))
        // -- Scan schedules ---------------------------------------------------
        .route(
            "/security/scan/schedules",
            post(create_scan_schedule).get(list_scan_schedules),
        )
        .route(
            "/security/scan/schedules/{id}",
            put(update_scan_schedule).delete(delete_scan_schedule),
        )
        // -- Firewall logs ----------------------------------------------------
        .route("/firewall/logs", get(firewall_logs))
        .route("/firewall/logs/stats", get(firewall_log_stats))
        // -- Lynis audit ------------------------------------------------------
        .route("/security/lynis/run", post(lynis_run))
        .route("/security/lynis/latest", get(lynis_latest))
        .route("/security/lynis/history", get(lynis_history))
        .route("/security/lynis/{id}", get(lynis_get))
        // -- Rootkit scanner --------------------------------------------------
        .route("/security/rootkit/scan", post(rootkit_scan))
        .route("/security/rootkit/latest", get(rootkit_latest))
        .route("/security/rootkit/history", get(rootkit_history))
        .route("/security/rootkit/{id}", get(rootkit_get))
        // -- IP blocklists ----------------------------------------------------
        .route(
            "/security/blocklists",
            get(list_blocklists).post(create_blocklist),
        )
        .route(
            "/security/blocklists/{id}",
            put(update_blocklist).delete(delete_blocklist),
        )
        .route("/security/blocklists/{id}/refresh", post(refresh_blocklist))
        .route("/security/blocklists/{id}/toggle", post(toggle_blocklist))
        .route("/security/blocklists/{id}/entries", get(blocklist_entries))
        // -- IP check ---------------------------------------------------------
        .route("/security/ip-check", post(ip_check))
        // -- WAF (ModSecurity) ------------------------------------------------
        .route(
            "/security/waf/config",
            get(waf_get_config).put(waf_update_config),
        )
        .route("/security/waf/events", get(waf_events))
        .route(
            "/security/waf/rules/{rule_id}/disable",
            post(waf_disable_rule),
        )
        .route(
            "/security/waf/rules/{rule_id}/enable",
            post(waf_enable_rule),
        )
        .route(
            "/security/waf/exceptions",
            get(waf_list_exceptions).post(waf_create_exception),
        )
        .route("/security/waf/exceptions/preview", post(waf_preview_exception))
        .route("/security/waf/exceptions/{id}", delete(waf_delete_exception))
        // -- RBL monitor ------------------------------------------------------
        .route("/security/rbl/check", post(rbl_check))
        .route("/security/rbl/latest", get(rbl_latest))
        .route("/security/rbl/history", get(rbl_history))
        // -- Process monitor --------------------------------------------------
        .route("/security/processes/suspicious", get(suspicious_processes))
        .route("/security/processes/kill", post(kill_process))
        // -- Notifications ----------------------------------------------------
        .route(
            "/security/notifications/channels",
            get(list_notification_channels).post(create_notification_channel),
        )
        .route(
            "/security/notifications/channels/{id}",
            put(update_notification_channel).delete(delete_notification_channel),
        )
        .route(
            "/security/notifications/channels/{id}/test",
            post(test_notification_channel),
        )
        // -- ClamAV management ------------------------------------------------
        .route("/security/clamav/status", get(clamav_status))
        .route("/security/clamav/install", post(clamav_install))
        .route("/security/clamav/daemon/enable", post(clamav_daemon_enable))
        .route(
            "/security/clamav/daemon/disable",
            post(clamav_daemon_disable),
        )
        // -- DB scanner -------------------------------------------------------
        .route("/security/db-scan", post(db_scan))
        .route("/security/db-scan/latest/{db_type}", get(db_scan_latest))
        // -- Security events --------------------------------------------------
        .route("/security/events", get(list_security_events))
        .route("/security/events/acknowledge", post(acknowledge_events))
}

// =============================================================================
// Existing handlers
// =============================================================================

/// GET /firewall/status -- retrieve current UFW firewall status and rules.
async fn firewall_status(_admin: RequireAdmin) -> Result<Json<FirewallStatus>, AppError> {
    let status = firewall::get_status().await?;
    Ok(Json(status))
}

/// POST /firewall/toggle -- enable or disable the UFW firewall.
async fn firewall_toggle(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<FirewallToggleRequest>,
) -> Result<Json<FirewallStatus>, AppError> {
    if req.enabled {
        firewall::enable().await?;
    } else {
        firewall::disable().await?;
    }

    let ip = crate::services::real_ip::client_ip_behind_proxy(&headers);
    let ip = ip.as_deref();
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        if req.enabled {
            "firewall_enable"
        } else {
            "firewall_disable"
        },
        Some("firewall"),
        None,
        Some(serde_json::json!({ "enabled": req.enabled })),
        ip,
        ua,
    )
    .await;

    let status = firewall::get_status().await?;
    Ok(Json(status))
}

/// POST /firewall/rules -- add a firewall allow or deny rule.
async fn firewall_add_rule(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<FirewallRuleRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let action = req.action.to_lowercase();
    if action != "allow" && action != "deny" {
        return Err(AppError::Validation(
            "action must be 'allow' or 'deny'".to_owned(),
        ));
    }

    let from_any = req.from.eq_ignore_ascii_case("any");

    match (action.as_str(), from_any) {
        ("allow", true) => {
            let port = req.port.as_deref().ok_or_else(|| {
                AppError::Validation("port is required when from is 'any'".to_owned())
            })?;
            firewall::allow_port(port, req.comment.as_deref()).await?;
        }
        ("deny", true) => {
            let port = req.port.as_deref().ok_or_else(|| {
                AppError::Validation("port is required when from is 'any'".to_owned())
            })?;
            firewall::deny_port(port, req.comment.as_deref()).await?;
        }
        ("allow", false) => {
            firewall::allow_ip(&req.from, req.port.as_deref(), req.comment.as_deref()).await?;
        }
        ("deny", false) => {
            firewall::deny_ip(&req.from, req.port.as_deref(), req.comment.as_deref()).await?;
        }
        _ => unreachable!(),
    }

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "firewall_add_rule",
        Some("firewall"),
        None,
        Some(serde_json::json!({
            "action": req.action,
            "from": req.from,
            "port": req.port,
            "comment": req.comment,
        })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "success": true })))
}

/// DELETE /firewall/rules -- delete a firewall rule by its numbered position.
async fn firewall_delete_rule(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<FirewallDeleteRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    firewall::delete_rule(req.rule_number).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "firewall_delete_rule",
        Some("firewall"),
        None,
        Some(serde_json::json!({ "rule_number": req.rule_number })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// GET /fail2ban/status -- retrieve Fail2ban status across all jails.
async fn fail2ban_status(_admin: RequireAdmin) -> Result<Json<Fail2banStatus>, AppError> {
    let status = fail2ban::get_status().await?;
    Ok(Json(status))
}

/// POST /fail2ban/unban -- unban an IP address from a specific Fail2ban jail.
async fn fail2ban_unban(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<Fail2banUnbanRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    fail2ban::unban_ip(&req.jail, &req.ip).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "fail2ban_unban",
        Some("fail2ban"),
        None,
        Some(serde_json::json!({ "jail": req.jail, "ip": req.ip })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "unbanned": true })))
}

/// GET /audit-log -- list audit log entries with optional filters and pagination.
async fn list_audit_log(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<AuditLogQuery>,
) -> Result<Json<AuditLogResponse>, AppError> {
    let response = audit::list_entries(&state.db, query).await?;
    Ok(Json(response))
}

/// DELETE /audit-log -- purge audit log entries older than N days.
async fn purge_audit_log(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<AuditLogPurgeQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let days = match query.older_than_days {
        Some(d) if d >= 0 => d,
        Some(_) => {
            return Err(AppError::BadRequest(
                "older_than_days must be non-negative".into(),
            ));
        }
        None => {
            // Read from panel_settings, default 90.
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT value FROM panel_settings WHERE key = 'audit_log_retention_days'",
            )
            .fetch_optional(&state.db)
            .await?
            .flatten()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(90)
        }
    };

    let deleted = audit::purge_entries(&state.db, days).await?;

    // Log the purge action itself.
    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "purge_audit_log",
        Some("audit_log"),
        None,
        Some(serde_json::json!({ "older_than_days": days, "deleted": deleted })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({
        "deleted": deleted,
        "older_than_days": days,
    })))
}

// =============================================================================
// Security dashboard
// =============================================================================

/// GET /security/dashboard -- aggregated security overview for the admin UI.
async fn security_dashboard_handler(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<SecurityDashboard>, AppError> {
    let dashboard = security_dashboard::get_dashboard(&state.db).await?;
    Ok(Json(dashboard))
}

// =============================================================================
// Enhanced virus scanning
// =============================================================================

/// POST /security/scan -- start an enhanced ClamAV scan (optional
/// quarantine) in the background.
///
/// Answers 202 with the `running` scan; the page polls
/// `GET /security/scan/{id}` (a scan can take longer than nginx keeps a
/// request open). MCP and the schedules still wait for the result
/// (`security_scanner::start_scan`).
async fn enhanced_scan(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<EnhancedScanRequest>,
) -> Result<(axum::http::StatusCode, Json<VirusScan>), AppError> {
    let admin_id = admin.0.id;
    let scan = security_scanner::create_scan(
        &state.db,
        &req,
        &state.config.security.quarantine_dir,
        Some(admin_id),
    )
    .await?;

    audit::log_action(
        &state.db,
        Some(admin_id),
        "security_scan",
        Some("security"),
        None,
        Some(serde_json::json!({
            "scan_id": scan.id,
            "path": req.path,
            "quarantine": req.quarantine,
        })),
        None,
        None,
    )
    .await;

    let job = scan.clone();
    let st = state.clone();
    let quarantine = req.quarantine;
    tokio::spawn(async move {
        let _permit = st.scan_semaphore.clone().acquire_owned().await;
        let sec = &st.config.security;
        match security_scanner::execute_scan(
            &st.db,
            &sec.clamscan_path,
            &job,
            quarantine,
            &sec.quarantine_dir,
            Some(admin_id),
        )
        .await
        {
            Ok(done) => tracing::info!(scan_id = done.id, infected = done.infected_files, status = %done.status, "virus scan finished"),
            Err(e) => tracing::error!(scan_id = job.id, error = %e, "virus scan failed"),
        }
    });

    Ok((axum::http::StatusCode::ACCEPTED, Json(scan)))
}

/// GET /security/scan/{id} -- one scan (the page polls this while it runs).
async fn get_scan(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<VirusScan>, AppError> {
    Ok(Json(security_scanner::get_scan(&state.db, id).await?))
}

/// GET /security/scan/history -- list virus scan history with pagination.
async fn scan_history(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<ScanHistoryQuery>,
) -> Result<Json<ScanHistoryResponse>, AppError> {
    let response = security_scanner::list_scans(&state.db, query).await?;
    Ok(Json(response))
}

// =============================================================================
// Quarantine management
// =============================================================================

/// GET /security/quarantine -- list all quarantined files.
async fn list_quarantine(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<QuarantinedFile>>, AppError> {
    let files = security_scanner::list_quarantine(&state.db).await?;
    Ok(Json(files))
}

/// POST /security/quarantine/{id}/action -- restore or delete a quarantined file.
async fn quarantine_action(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<QuarantineActionRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    match req.action.as_str() {
        "restore" => {
            security_scanner::restore_quarantined(&state.db, id, admin.0.id).await?;
        }
        "delete" => {
            security_scanner::delete_quarantined(&state.db, id, admin.0.id).await?;
        }
        _ => {
            return Err(AppError::Validation(
                "action must be 'restore' or 'delete'".to_owned(),
            ));
        }
    }

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "quarantine_action",
        Some("security"),
        None,
        Some(serde_json::json!({
            "quarantine_id": id,
            "action": req.action,
        })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "success": true })))
}

// =============================================================================
// Scan schedules
// =============================================================================

/// POST /security/scan/schedules -- create a new scheduled scan.
async fn create_scan_schedule(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ScanScheduleRequest>,
) -> Result<Json<ScanSchedule>, AppError> {
    let schedule = security_scanner::create_schedule(&state.db, req, Some(admin.0.id)).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "create_scan_schedule",
        Some("security"),
        None,
        Some(serde_json::json!({
            "schedule_id": schedule.id,
            "scan_path": schedule.scan_path,
            "frequency": schedule.frequency,
        })),
        None,
        None,
    )
    .await;

    Ok(Json(schedule))
}

/// GET /security/scan/schedules -- list all scan schedules.
async fn list_scan_schedules(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ScanSchedule>>, AppError> {
    let schedules = security_scanner::list_schedules(&state.db).await?;
    Ok(Json(schedules))
}

/// PUT /security/scan/schedules/{id} -- update a scan schedule.
async fn update_scan_schedule(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<ScanScheduleRequest>,
) -> Result<Json<ScanSchedule>, AppError> {
    let schedule = security_scanner::update_schedule(&state.db, id, req).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "update_scan_schedule",
        Some("security"),
        None,
        Some(serde_json::json!({ "schedule_id": id })),
        None,
        None,
    )
    .await;

    Ok(Json(schedule))
}

/// DELETE /security/scan/schedules/{id} -- delete a scan schedule.
async fn delete_scan_schedule(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, AppError> {
    security_scanner::delete_schedule(&state.db, id).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "delete_scan_schedule",
        Some("security"),
        None,
        Some(serde_json::json!({ "schedule_id": id })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "deleted": true })))
}

// =============================================================================
// Firewall logs
// =============================================================================

/// GET /firewall/logs -- list parsed UFW log entries with pagination.
async fn firewall_logs(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<crate::models::security::FirewallLogFilterQuery>,
) -> Result<Json<FirewallLogResponse>, AppError> {
    let page = query.page.max(DEFAULT_PAGE);
    let per_page = query.per_page.clamp(1, MAX_PER_PAGE);
    let offset = (page - 1) * per_page;

    let filter = crate::models::security::FirewallLogFilter::from_query(
        query.action.as_deref(),
        query.src_ip.as_deref(),
        query.dst_port,
    )?;

    const FILTER: &str = "WHERE ($1::TEXT IS NULL OR action = $1) \
                          AND ($2::TEXT IS NULL OR src_ip LIKE $2) \
                          AND ($3::INT IS NULL OR dst_port = $3)";

    let logs = sqlx::query_as::<_, crate::models::security::FirewallLogEntry>(&format!(
        "SELECT id, action, direction, src_ip, dst_ip, src_port, dst_port, protocol, \
                interface, logged_at \
         FROM firewall_logs {FILTER} \
         ORDER BY logged_at DESC, id DESC LIMIT $4 OFFSET $5"
    ))
    .bind(filter.action.as_deref())
    .bind(filter.src_pattern.as_deref())
    .bind(filter.dst_port)
    .bind(per_page)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;

    let total =
        sqlx::query_scalar::<_, i64>(&format!("SELECT COUNT(*) FROM firewall_logs {FILTER}"))
            .bind(filter.action.as_deref())
            .bind(filter.src_pattern.as_deref())
            .bind(filter.dst_port)
            .fetch_one(&state.db)
            .await?;

    Ok(Json(FirewallLogResponse {
        logs,
        total,
        page,
        per_page,
    }))
}

/// GET /firewall/logs/stats -- firewall log statistics for the last 24 hours
/// (rate-limited connections count as blocked), plus whether the UFW log can
/// be read at all (an empty page otherwise looks like a quiet firewall).
async fn firewall_log_stats(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::models::security::FirewallLogStatsDetail>, AppError> {
    let counts = sqlx::query_as::<_, (i64, i64)>(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE action IN ('BLOCK', 'LIMIT'))::BIGINT AS blocked_24h,
            COUNT(*) FILTER (WHERE action = 'ALLOW')::BIGINT AS allowed_24h
        FROM firewall_logs
        WHERE logged_at >= NOW() - INTERVAL '24 hours'
        "#,
    )
    .fetch_one(&state.db)
    .await?;

    let top_blocked = sqlx::query_as::<_, (String, i64)>(
        r#"
        SELECT src_ip, COUNT(*) AS cnt
        FROM firewall_logs
        WHERE action IN ('BLOCK', 'LIMIT')
          AND logged_at >= NOW() - INTERVAL '24 hours'
          AND src_ip IS NOT NULL
        GROUP BY src_ip
        ORDER BY cnt DESC
        LIMIT 10
        "#,
    )
    .fetch_all(&state.db)
    .await?;

    let top_blocked_ips = top_blocked
        .into_iter()
        .map(|(ip, count)| crate::models::security::IpCount { ip, count })
        .collect();

    let last_parsed_at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT updated_at FROM firewall_log_offset WHERE id = 1")
            .fetch_optional(&state.db)
            .await?;

    // The panel runs as the same user as its log parser task, so what it can
    // open, the parser can read.
    let log_source = match tokio::fs::File::open("/var/log/ufw.log").await {
        Ok(_) => "ok",
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing",
        Err(_) => "unreadable",
    };

    Ok(Json(crate::models::security::FirewallLogStatsDetail {
        blocked_24h: counts.0,
        allowed_24h: counts.1,
        top_blocked_ips,
        log_source,
        last_parsed_at,
    }))
}

// =============================================================================
// Lynis security audit
// =============================================================================

/// POST /security/lynis/run -- start a Lynis system audit in the background.
///
/// Answers 202 with the `running` audit; the page polls
/// `GET /security/lynis/{id}`. If an audit is already running, that one is
/// returned (Lynis refuses to run twice at once).
async fn lynis_run(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<(axum::http::StatusCode, Json<LynisAudit>), AppError> {
    let sec = &state.config.security;
    if let Some(running) = lynis::running_audit(&state.db, sec.lynis_timeout_secs).await? {
        return Ok((axum::http::StatusCode::ACCEPTED, Json(running)));
    }
    let audit = lynis::create_audit(&state.db, Some(admin.0.id)).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "lynis_audit",
        Some("security"),
        None,
        Some(serde_json::json!({ "audit_id": audit.id })),
        None,
        None,
    )
    .await;

    let st = state.clone();
    let audit_id = audit.id;
    tokio::spawn(async move {
        let _permit = st.scan_semaphore.clone().acquire_owned().await;
        let sec = &st.config.security;
        match lynis::execute_audit(&st.db, &sec.lynis_path, sec.lynis_timeout_secs, audit_id).await {
            Ok(done) => tracing::info!(audit_id, hardening_index = ?done.hardening_index, status = %done.status, "lynis audit finished"),
            Err(e) => tracing::error!(audit_id, error = %e, "lynis audit failed"),
        }
    });

    Ok((axum::http::StatusCode::ACCEPTED, Json(audit)))
}

/// GET /security/lynis/latest -- retrieve the most recent completed Lynis audit.
async fn lynis_latest(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Option<LynisAudit>>, AppError> {
    let audit = lynis::get_latest(&state.db).await?;
    Ok(Json(audit))
}

/// GET /security/lynis/history -- list recent Lynis audit history.
async fn lynis_history(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<Vec<LynisAudit>>, AppError> {
    let limit = query.limit.unwrap_or(DEFAULT_PER_PAGE);
    let audits = lynis::list_audits(&state.db, limit).await?;
    Ok(Json(audits))
}

/// GET /security/lynis/{id} -- retrieve a specific Lynis audit by ID.
async fn lynis_get(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<LynisAudit>, AppError> {
    let audit = lynis::get_audit(&state.db, id).await?;
    Ok(Json(audit))
}

// =============================================================================
// Rootkit scanner
// =============================================================================

/// Rootkit scan response enriched with known-safe classification.
#[derive(serde::Serialize)]
struct ClassifiedRootkitScan {
    #[serde(flatten)]
    scan: RootkitScan,
    classified_findings: Vec<rootkit_scanner::ClassifiedFinding>,
    known_safe_count: i32,
}

fn classify_scan(scan: RootkitScan) -> ClassifiedRootkitScan {
    let raw_findings: Vec<String> = scan
        .findings
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_owned()))
                .collect()
        })
        .unwrap_or_default();
    let classified = rootkit_scanner::classify_findings(&raw_findings);
    let known_safe_count = classified.iter().filter(|c| c.known_safe).count() as i32;
    ClassifiedRootkitScan {
        scan,
        classified_findings: classified,
        known_safe_count,
    }
}

/// POST /security/rootkit/scan -- start a rootkit scan (rkhunter or
/// chkrootkit) in the background.
///
/// Answers 202 with the `running` scan; the page polls
/// `GET /security/rootkit/{id}`. A second request for a scanner that is
/// already running returns the running scan.
async fn rootkit_scan(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<RootkitScanRequest>,
) -> Result<(axum::http::StatusCode, Json<ClassifiedRootkitScan>), AppError> {
    let sec = &state.config.security;
    if !rootkit_scanner::SCANNERS.contains(&req.scanner.as_str()) {
        return Err(AppError::Validation(
            "scanner must be 'rkhunter' or 'chkrootkit'".to_owned(),
        ));
    }
    if let Some(running) =
        rootkit_scanner::running_scan(&state.db, &req.scanner, sec.rootkit_timeout_secs).await?
    {
        return Ok((axum::http::StatusCode::ACCEPTED, Json(classify_scan(running))));
    }
    let scan = rootkit_scanner::create_scan(&state.db, &req.scanner, Some(admin.0.id)).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "rootkit_scan",
        Some("security"),
        None,
        Some(serde_json::json!({ "scan_id": scan.id, "scanner": req.scanner })),
        None,
        None,
    )
    .await;

    let st = state.clone();
    let scan_id = scan.id;
    let scanner = req.scanner.clone();
    tokio::spawn(async move {
        let _permit = st.scan_semaphore.clone().acquire_owned().await;
        let sec = &st.config.security;
        let result = if scanner == "rkhunter" {
            rootkit_scanner::execute_rkhunter(&st.db, &sec.rkhunter_path, sec.rootkit_timeout_secs, scan_id).await
        } else {
            rootkit_scanner::execute_chkrootkit(&st.db, &sec.chkrootkit_path, sec.rootkit_timeout_secs, scan_id).await
        };
        match result {
            Ok(done) => tracing::info!(scan_id, scanner = %done.scanner, status = %done.status, "rootkit scan finished"),
            Err(e) => tracing::error!(scan_id, error = %e, "rootkit scan failed"),
        }
    });

    Ok((axum::http::StatusCode::ACCEPTED, Json(classify_scan(scan))))
}

/// GET /security/rootkit/{id} -- one rootkit scan (polled while it runs).
async fn rootkit_get(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<ClassifiedRootkitScan>, AppError> {
    let scan = rootkit_scanner::get_scan(&state.db, id).await?;
    Ok(Json(classify_scan(scan)))
}

/// GET /security/rootkit/latest -- retrieve the most recent rootkit scan.
async fn rootkit_latest(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Option<ClassifiedRootkitScan>>, AppError> {
    let scan = rootkit_scanner::get_latest(&state.db).await?;
    Ok(Json(scan.map(classify_scan)))
}

/// GET /security/rootkit/history -- list rootkit scan history.
async fn rootkit_history(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<Vec<ClassifiedRootkitScan>>, AppError> {
    let limit = query.limit.unwrap_or(DEFAULT_PER_PAGE);
    let scans = rootkit_scanner::list_scans(&state.db, limit).await?;
    Ok(Json(scans.into_iter().map(classify_scan).collect()))
}

// =============================================================================
// IP blocklists
// =============================================================================

/// GET /security/blocklists -- list all IP blocklist sources.
async fn list_blocklists(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<IpBlocklist>>, AppError> {
    let lists = ipdb::list_blocklists(&state.db).await?;
    Ok(Json(lists))
}

/// POST /security/blocklists -- create a new IP blocklist source.
/// A blocklist switched on (or made active) must not make the active
/// blocklists more than MiraServe takes: refused (422) before anything is
/// changed, naming it (under the caller's change lock).
async fn refuse_oversized_feed(db: &sqlx::PgPool, id: i64, name: &str) -> Result<(), AppError> {
    match crate::services::ip_filters::feed_refusal(db, id, None).await? {
        Some(why) => Err(AppError::Validation(format!("The IP blocklist '{name}' stays off: with it MiraServe could not enforce the active blocklists ({why}). Switch off or shorten another blocklist first"))),
        None => Ok(()),
    }
}

async fn create_blocklist(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<IpBlocklistRequest>,
) -> Result<Json<IpBlocklist>, AppError> {
    web_guard::require_rules("ip_rules")?;
    let blocklist = ipdb::create_blocklist(&state.db, req).await?;

    // Download it and start blocking right away instead of waiting for the
    // hourly updater (a failed download is retried there).
    if blocklist.is_active {
        let st = state.clone();
        let id = blocklist.id;
        tokio::spawn(async move {
            // Checked before anything is stored (web_guard::refresh_feed). A
            // new list MiraServe could not enforce with the others is
            // switched off again, with an alert — never a list that looks
            // active while every later apply fails.
            match web_guard::refresh_feed(&st.db, &st.config.paths, id).await {
                Ok(r) => {
                    if let Some(why) = r.pending {
                        tracing::warn!(blocklist_id = id, "the new blocklist is not applied yet; owed: {why}");
                    }
                }
                Err(web_guard::FeedError::Refused(msg)) => {
                    let off = match web_guard::begin().await {
                        Ok(_tx) => ipdb::set_active(&st.db, id, false).await.map(|_| ()),
                        Err(e) => Err(e),
                    };
                    if let Err(e) = off {
                        tracing::error!(blocklist_id = id, error = %e, "the new blocklist could not be switched off");
                    }
                    let msg = format!("{msg}. The new list was switched off");
                    tracing::warn!(blocklist_id = id, "{msg}");
                    web_guard::feed_alert(&st.db, id, &msg).await;
                }
                Err(web_guard::FeedError::Deferred(msg)) => tracing::info!(blocklist_id = id, "{msg}"),
                Err(web_guard::FeedError::Failed(e)) => tracing::warn!(blocklist_id = id, error = %e, "first download of a new blocklist failed"),
            }
        });
    }

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "create_blocklist",
        Some("security"),
        None,
        Some(serde_json::json!({
            "blocklist_id": blocklist.id,
            "name": blocklist.name,
        })),
        None,
        None,
    )
    .await;

    Ok(Json(blocklist))
}

/// PUT /security/blocklists/{id} -- update an IP blocklist source.
async fn update_blocklist(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<IpBlocklistRequest>,
) -> Result<Json<IpBlocklist>, AppError> {
    web_guard::require_rules("ip_rules")?;
    let tx = web_guard::begin().await?;
    let before = ipdb::get_blocklist(&state.db, id).await?;
    if req.is_active == Some(true) && !before.is_active {
        refuse_oversized_feed(&state.db, id, &before.name).await?;
    }
    let blocklist = ipdb::update_blocklist(&state.db, id, req).await?;
    if let Err(e) = tx.apply(&state.db, &state.config.paths).await {
        // MiraServe: the change is taken back (the previous lists stay in
        // force). Nginx: as before.
        if crate::services::webserver::is_miraserve() {
            let back = IpBlocklistRequest { name: before.name.clone(), source_url: before.source_url.clone(), update_frequency_hours: before.update_frequency_hours, is_active: Some(before.is_active) };
            if let Err(re) = ipdb::update_blocklist(&state.db, id, back).await {
                tracing::error!(blocklist_id = id, error = %re, "the blocklist change could not be taken back");
            }
        }
        return Err(e);
    }

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "update_blocklist",
        Some("security"),
        None,
        Some(serde_json::json!({ "blocklist_id": id })),
        None,
        None,
    )
    .await;

    Ok(Json(blocklist))
}

/// DELETE /security/blocklists/{id} -- delete an IP blocklist and its entries.
async fn delete_blocklist(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, AppError> {
    let tx = web_guard::begin().await?;
    ipdb::delete_blocklist(&state.db, id).await?;
    // Its addresses leave the blocklist: they are unblocked. On MiraServe
    // a failed apply is owed (the list is deleted either way).
    let pending = tx.apply_committed(&state.db, &state.config.paths).await?;
    drop(tx);

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "delete_blocklist",
        Some("security"),
        None,
        Some(serde_json::json!({ "blocklist_id": id })),
        None,
        None,
    )
    .await;

    let mut out = serde_json::json!({ "deleted": true });
    if let Some(why) = pending {
        out["warning"] = serde_json::json!(format!("{} ({why})", web_guard::REMOVAL_PENDING));
    }
    Ok(Json(out))
}

/// POST /security/blocklists/{id}/toggle -- turn a blocklist on or off
/// (off unblocks its addresses; the entries stay stored).
async fn toggle_blocklist(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<ActiveToggleRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Off is a removal: always allowed (as a delete is).
    if req.active {
        web_guard::require_rules("ip_rules")?;
    }
    let tx = web_guard::begin().await?;
    let current = ipdb::get_blocklist(&state.db, id).await?;
    let was = current.is_active;
    if req.active && !was {
        refuse_oversized_feed(&state.db, id, &current.name).await?;
    }
    let blocklist = ipdb::set_active(&state.db, id, req.active).await?;
    let mut warning = None;
    if req.active || !crate::services::webserver::is_miraserve() {
        if let Err(e) = tx.apply(&state.db, &state.config.paths).await {
            if crate::services::webserver::is_miraserve() && !was {
                if let Err(re) = ipdb::set_active(&state.db, id, was).await {
                    tracing::error!(blocklist_id = id, error = %re, "the blocklist switch could not be taken back");
                }
            }
            return Err(e);
        }
    } else {
        // Off is a removal: it stands; a failed apply is owed.
        warning = tx.apply_committed(&state.db, &state.config.paths).await?;
    }
    drop(tx);

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "toggle_blocklist",
        Some("security"),
        None,
        Some(serde_json::json!({ "blocklist_id": id, "active": req.active })),
        None,
        None,
    )
    .await;

    let mut out = serde_json::to_value(&blocklist).map_err(|e| AppError::Internal(e.to_string()))?;
    if let Some(why) = warning {
        out["warning"] = serde_json::json!(format!("{} ({why})", web_guard::REMOVAL_PENDING));
    }
    Ok(Json(out))
}

/// POST /security/blocklists/{id}/refresh -- download and replace blocklist
/// entries, then load the merged list into nginx.
async fn refresh_blocklist(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, AppError> {
    web_guard::require_rules("ip_rules")?;
    // Checked before anything is stored: entries MiraServe could not enforce
    // with the other active lists are refused (422), the previous ones stay.
    let outcome = match web_guard::refresh_feed(&state.db, &state.config.paths, id).await {
        Ok(o) => o,
        Err(web_guard::FeedError::Refused(msg)) => {
            web_guard::note_feed_refused(&state.db, id).await;
            return Err(AppError::Validation(msg));
        }
        Err(web_guard::FeedError::Deferred(msg)) => return Err(AppError::Unavailable(msg)),
        Err(web_guard::FeedError::Failed(e)) => return Err(e),
    };
    let pending = outcome.pending.clone();
    let count = outcome.entries;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "refresh_blocklist",
        Some("security"),
        None,
        Some(serde_json::json!({
            "blocklist_id": id,
            "entries_loaded": count,
        })),
        None,
        None,
    )
    .await;

    let mut out = serde_json::json!({
        "success": true,
        "entries_loaded": count,
        "skipped": outcome.skipped,
    });
    if let Some(why) = pending {
        out["warning"] = serde_json::json!(format!("Downloaded; MiraServe enforces the new entries once its address lists are applied again (tried every minute): {why}"));
    }
    Ok(Json(out))
}

/// GET /security/blocklists/{id}/entries -- list entries for a specific blocklist.
async fn blocklist_entries(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Query(query): Query<PaginationQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let page = query.page.unwrap_or(DEFAULT_PAGE);
    let per_page = query.per_page.unwrap_or(DEFAULT_PER_PAGE);

    let (entries, total) = ipdb::list_entries(&state.db, id, page, per_page).await?;

    Ok(Json(serde_json::json!({
        "entries": entries,
        "total": total,
        "page": page,
        "per_page": per_page,
    })))
}

// =============================================================================
// IP check
// =============================================================================

/// POST /security/ip-check -- check if an IP is on any active blocklist.
async fn ip_check(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<IpCheckRequest>,
) -> Result<Json<IpCheckResult>, AppError> {
    let result = ipdb::check_ip(&state.db, &req.ip).await?;
    Ok(Json(result))
}

// =============================================================================
// Bot protection
// =============================================================================







// =============================================================================
// WAF (ModSecurity)
// =============================================================================

/// GET /security/waf/config -- retrieve the current WAF configuration.
async fn waf_get_config(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<WafConfig>, AppError> {
    let config = modsecurity::get_config(&state.db).await?;
    Ok(Json(config))
}

/// PUT /security/waf/config -- update the WAF configuration.
async fn waf_update_config(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<WafConfigUpdate>,
) -> Result<Json<WafConfig>, AppError> {
    let before = modsecurity::get_config(&state.db).await?.enabled;
    let switched = req.enabled;
    let config = modsecurity::update_config(&state.db, req).await?;

    // Regenerate and write the config file; when that fails the switch is
    // put back.
    if let Err(e) = modsecurity::generate_config(&state.db).await {
        let _ = modsecurity::update_config(&state.db, crate::models::security::WafConfigUpdate { enabled: Some(before), paranoia_level: None, disabled_rules: None }).await;
        return Err(e);
    }
    // The switch covers every website, when it changed.
    if let Some(enabled) = switched.filter(|e| *e != before) {
        modsecurity::apply_to_sites(&state.db, &state.config.paths, enabled).await?;
    }

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "waf_update_config",
        Some("security"),
        None,
        Some(serde_json::json!({
            "enabled": config.enabled,
            "paranoia_level": config.paranoia_level,
        })),
        None,
        None,
    )
    .await;

    Ok(Json(config))
}

/// GET /security/waf/events -- list WAF events with pagination.
async fn waf_events(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<WafEventQuery>,
) -> Result<Json<WafEventResponse>, AppError> {
    let response = modsecurity::list_events(&state.db, query).await?;
    Ok(Json(response))
}

/// POST /security/waf/rules/{rule_id}/disable -- add a rule to the disabled list.
async fn waf_disable_rule(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(rule_id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    modsecurity::disable_rule(&state.db, &rule_id).await?;
    modsecurity::generate_config(&state.db).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "waf_disable_rule",
        Some("security"),
        None,
        Some(serde_json::json!({ "rule_id": rule_id })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "disabled": true })))
}

/// POST /security/waf/rules/{rule_id}/enable -- remove a rule from the disabled list.
async fn waf_enable_rule(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(rule_id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    modsecurity::enable_rule(&state.db, &rule_id).await?;
    modsecurity::generate_config(&state.db).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "waf_enable_rule",
        Some("security"),
        None,
        Some(serde_json::json!({ "rule_id": rule_id })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "enabled": true })))
}

/// GET /security/waf/exceptions -- per-site WAF exceptions, newest first.
async fn waf_list_exceptions(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<WafException>>, AppError> {
    Ok(Json(modsecurity::list_exceptions(&state.db).await?))
}

/// POST /security/waf/exceptions/preview -- validate and show the exact
/// rule that would be written, without creating anything.
async fn waf_preview_exception(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<WafExceptionRequest>,
) -> Result<Json<modsecurity::PreparedException>, AppError> {
    Ok(Json(modsecurity::prepare_exception(&state.db, &req).await?))
}

/// POST /security/waf/exceptions -- create an exception and load it
/// (`nginx -t` + reload; the previous file is restored if nginx refuses).
async fn waf_create_exception(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<WafExceptionRequest>,
) -> Result<Json<WafException>, AppError> {
    let prepared = modsecurity::prepare_exception(&state.db, &req).await?;
    let ex = modsecurity::create_exception(&state.db, &prepared, admin.0.id).await?;
    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "waf_exception_add",
        Some("security"),
        Some(ex.id),
        Some(serde_json::json!({
            "domain": ex.domain,
            "rule_id": ex.rule_id,
            "target": ex.target,
            "path_prefix": ex.path_prefix,
            "via": "panel",
        })),
        None,
        None,
    )
    .await;
    Ok(Json(ex))
}

/// DELETE /security/waf/exceptions/{id} -- remove an exception.
async fn waf_delete_exception(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<uuid::Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ex = modsecurity::get_exception(&state.db, id).await?;
    modsecurity::delete_exception(&state.db, id).await?;
    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "waf_exception_remove",
        Some("security"),
        Some(id),
        Some(serde_json::json!({
            "domain": ex.domain,
            "rule_id": ex.rule_id,
            "target": ex.target,
            "path_prefix": ex.path_prefix,
            "via": "panel",
        })),
        None,
        None,
    )
    .await;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

// =============================================================================
// RBL monitor
// =============================================================================

/// The public IPs the server sends mail from (services::rbl_monitor::monitored_ips).
pub(crate) async fn rbl_server_ips(state: &AppState) -> Vec<String> {
    rbl_monitor::monitored_ips(&state.config.security.server_ips, state.config.dns.as_ref()).await
}

/// POST /security/rbl/check -- run an RBL check for the server's IP(s).
async fn rbl_check(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<RblCheck>>, AppError> {
    let server_ips = rbl_server_ips(&state).await;
    if server_ips.is_empty() {
        return Err(AppError::Validation(
            "No public IP address was found for this server. Set security.server_ips in /opt/amira-solo/config/solo.toml.".to_owned(),
        ));
    }
    let mut results = Vec::with_capacity(server_ips.len());

    for ip in &server_ips {
        let check = rbl_monitor::run_check(&state.db, ip).await?;
        results.push(check);
    }

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "rbl_check",
        Some("security"),
        None,
        Some(serde_json::json!({
            "ips_checked": server_ips,
            "total_listed": results.iter().map(|r| r.listed_count).sum::<i32>(),
        })),
        None,
        None,
    )
    .await;

    Ok(Json(results))
}

/// GET /security/rbl/latest -- get the latest RBL check for the primary server IP.
async fn rbl_latest(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Option<RblCheck>>, AppError> {
    // No public address known yet: "not checked" rather than an error.
    let Some(primary_ip) = rbl_server_ips(&state).await.into_iter().next() else {
        return Ok(Json(None));
    };
    let check = rbl_monitor::get_latest(&state.db, &primary_ip).await?;
    Ok(Json(check))
}

/// GET /security/rbl/history -- list recent RBL checks.
async fn rbl_history(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<Vec<RblCheck>>, AppError> {
    let limit = query.limit.unwrap_or(DEFAULT_PER_PAGE);
    let checks = rbl_monitor::list_checks(&state.db, limit).await?;
    Ok(Json(checks))
}

// =============================================================================
// Process monitor
// =============================================================================

/// GET /security/processes/suspicious -- scan and list suspicious processes.
async fn suspicious_processes(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<SuspiciousProcess>>, AppError> {
    let detections = process_monitor::scan_processes(&state.db).await?.current;
    Ok(Json(detections))
}

/// POST /security/processes/kill -- kill a suspicious process by PID.
async fn kill_process(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<KillProcessRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    process_monitor::kill_process(&state.db, req.pid).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "kill_process",
        Some("security"),
        None,
        Some(serde_json::json!({ "pid": req.pid })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "killed": true })))
}

// =============================================================================
// Notification channels
// =============================================================================

/// GET /security/notifications/channels -- list all notification channels.
async fn list_notification_channels(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<NotificationChannel>>, AppError> {
    let channels = notifications::list_channels(&state.db).await?;
    Ok(Json(channels))
}

/// POST /security/notifications/channels -- create a new notification channel.
async fn create_notification_channel(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<NotificationChannelRequest>,
) -> Result<Json<NotificationChannel>, AppError> {
    let channel = notifications::create_channel(&state.db, req, state.config.backups.as_ref().and_then(|b| b.encryption_key.as_ref()).and_then(|k| crate::services::crypto::parse_encryption_key(k).ok()).as_ref()).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "create_notification_channel",
        Some("security"),
        None,
        Some(serde_json::json!({
            "channel_id": channel.id,
            "name": channel.name,
            "type": channel.channel_type,
        })),
        None,
        None,
    )
    .await;

    Ok(Json(channel))
}

/// PUT /security/notifications/channels/{id} -- update a notification channel.
async fn update_notification_channel(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Json(req): Json<NotificationChannelRequest>,
) -> Result<Json<NotificationChannel>, AppError> {
    let channel = notifications::update_channel(&state.db, id, req, state.config.backups.as_ref().and_then(|b| b.encryption_key.as_ref()).and_then(|k| crate::services::crypto::parse_encryption_key(k).ok()).as_ref()).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "update_notification_channel",
        Some("security"),
        None,
        Some(serde_json::json!({ "channel_id": id })),
        None,
        None,
    )
    .await;

    Ok(Json(channel))
}

/// DELETE /security/notifications/channels/{id} -- delete a notification channel.
async fn delete_notification_channel(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, AppError> {
    notifications::delete_channel(&state.db, id).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "delete_notification_channel",
        Some("security"),
        None,
        Some(serde_json::json!({ "channel_id": id })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// POST /security/notifications/channels/{id}/test -- send a test notification.
async fn test_notification_channel(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, AppError> {
    notifications::test_channel(&state.db, &state.http_client, id, state.config.backups.as_ref().and_then(|b| b.encryption_key.as_ref()).and_then(|k| crate::services::crypto::parse_encryption_key(k).ok()).as_ref())
        .await
        .map_err(notifications::delivery_error_for_test)?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "test_notification_channel",
        Some("security"),
        None,
        Some(serde_json::json!({ "channel_id": id })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "sent": true })))
}

// =============================================================================
// Database security scanner
// =============================================================================

/// POST /security/db-scan -- run a database security scan (MySQL or PostgreSQL).
async fn db_scan(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<DbScanRequest>,
) -> Result<Json<DbScanResult>, AppError> {
    let result = match req.db_type.as_str() {
        "mysql" => {
            let mysql = state
                .config
                .mysql
                .as_ref()
                .ok_or_else(|| AppError::BadRequest("MySQL is not configured".to_owned()))?;
            db_scanner::scan_mysql(
                &state.db,
                &mysql.host,
                mysql.port,
                &mysql.root_user,
                &mysql.root_password,
            )
            .await?
        }
        "postgresql" => {
            let pg = state.config.postgres_user.as_ref().ok_or_else(|| {
                AppError::BadRequest("PostgreSQL user cluster is not configured".to_owned())
            })?;
            db_scanner::scan_postgresql(
                &state.db,
                &pg.host,
                pg.port,
                &pg.admin_user,
                &pg.admin_password,
            )
            .await?
        }
        _ => {
            return Err(AppError::Validation(
                "db_type must be 'mysql' or 'postgresql'".to_owned(),
            ));
        }
    };

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "db_scan",
        Some("security"),
        None,
        Some(serde_json::json!({
            "scan_id": result.id,
            "db_type": req.db_type,
            "warnings": result.warnings_count,
            "critical": result.critical_count,
        })),
        None,
        None,
    )
    .await;

    Ok(Json(result))
}

/// GET /security/db-scan/latest/{db_type} -- get the latest DB scan for a type.
async fn db_scan_latest(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(db_type): Path<String>,
) -> Result<Json<Option<DbScanResult>>, AppError> {
    if db_type != "mysql" && db_type != "postgresql" {
        return Err(AppError::Validation(
            "db_type must be 'mysql' or 'postgresql'".to_owned(),
        ));
    }

    let result = db_scanner::get_latest(&state.db, &db_type).await?;
    Ok(Json(result))
}

// =============================================================================
// Security events
// =============================================================================

/// GET /security/events -- list security events with pagination and filters.
async fn list_security_events(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<SecurityEventQuery>,
) -> Result<Json<SecurityEventResponse>, AppError> {
    let page = query.page.max(DEFAULT_PAGE);
    let per_page = query.per_page.clamp(1, MAX_PER_PAGE);
    let offset = (page - 1) * per_page;

    // Build the query dynamically based on filters.
    let mut conditions = Vec::new();
    let mut bind_idx = 0u32;

    if query.severity.is_some() {
        bind_idx += 1;
        conditions.push(format!("severity = ${bind_idx}"));
    }
    if query.event_type.is_some() {
        bind_idx += 1;
        conditions.push(format!("event_type = ${bind_idx}"));
    }
    if query.acknowledged.is_some() {
        bind_idx += 1;
        conditions.push(format!("acknowledged = ${bind_idx}"));
    }

    let where_clause = if conditions.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", conditions.join(" AND "))
    };

    let count_sql = format!("SELECT COUNT(*) FROM security_events {where_clause}");
    let select_sql = format!(
        r#"
        SELECT id, event_type, severity, source, account_id, ip_address,
               details, acknowledged, created_at
        FROM security_events
        {where_clause}
        ORDER BY created_at DESC
        LIMIT ${} OFFSET ${}
        "#,
        bind_idx + 1,
        bind_idx + 2,
    );

    // Execute the count query.
    let mut count_query = sqlx::query_scalar::<_, i64>(&count_sql);
    if let Some(ref severity) = query.severity {
        count_query = count_query.bind(severity);
    }
    if let Some(ref event_type) = query.event_type {
        count_query = count_query.bind(event_type);
    }
    if let Some(acknowledged) = query.acknowledged {
        count_query = count_query.bind(acknowledged);
    }
    let total = count_query.fetch_one(&state.db).await?;

    // Execute the data query.
    let mut data_query = sqlx::query_as::<_, crate::models::security::SecurityEvent>(&select_sql);
    if let Some(ref severity) = query.severity {
        data_query = data_query.bind(severity);
    }
    if let Some(ref event_type) = query.event_type {
        data_query = data_query.bind(event_type);
    }
    if let Some(acknowledged) = query.acknowledged {
        data_query = data_query.bind(acknowledged);
    }
    data_query = data_query.bind(per_page).bind(offset);
    let events = data_query.fetch_all(&state.db).await?;

    Ok(Json(SecurityEventResponse {
        events,
        total,
        page,
        per_page,
    }))
}

/// POST /security/events/acknowledge -- acknowledge security events by ID.
async fn acknowledge_events(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<AcknowledgeEventsRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    if req.event_ids.is_empty() {
        return Err(AppError::Validation("event_ids cannot be empty".to_owned()));
    }

    // Build placeholder list: $1, $2, ... $N.
    let placeholders: Vec<String> = (1..=req.event_ids.len()).map(|i| format!("${i}")).collect();
    let sql = format!(
        "UPDATE security_events SET acknowledged = TRUE WHERE id IN ({})",
        placeholders.join(", ")
    );

    let mut query = sqlx::query(&sql);
    for id in &req.event_ids {
        query = query.bind(id);
    }
    let result = query.execute(&state.db).await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "acknowledge_events",
        Some("security"),
        None,
        Some(serde_json::json!({
            "event_ids": req.event_ids,
            "acknowledged_count": result.rows_affected(),
        })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({
        "acknowledged": result.rows_affected(),
    })))
}

// =============================================================================
// ClamAV management handlers
// =============================================================================

/// GET /security/clamav/status — check ClamAV installation and daemon status.
async fn clamav_status(
    _admin: RequireAdmin,
) -> Result<Json<crate::models::security::ClamavStatus>, AppError> {
    let status = crate::services::clamav::get_status().await;
    Ok(Json(status))
}

/// POST /security/clamav/install — install ClamAV packages (on-demand mode).
async fn clamav_install(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    crate::services::clamav::install_packages().await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "clamav_installed",
        Some("system"),
        None,
        None,
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({
        "success": true,
        "message": "ClamAV installed. On-demand scanning (clamscan) is available. Enable the daemon from the panel for real-time scanning."
    })))
}

/// POST /security/clamav/daemon/enable — start and enable clamd daemon.
async fn clamav_daemon_enable(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Check if clamscan is even installed.
    let status = crate::services::clamav::get_status().await;
    if !status.installed {
        return Err(AppError::BadRequest(
            "ClamAV is not installed. Install it first.".into(),
        ));
    }

    // Warn if less than recommended RAM.
    if status.total_ram_mb < status.recommended_ram_mb {
        tracing::warn!(
            total_ram_mb = status.total_ram_mb,
            recommended_mb = status.recommended_ram_mb,
            "Enabling clamd daemon with less than recommended RAM"
        );
    }

    crate::services::clamav::enable_daemon().await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "clamav_daemon_enabled",
        Some("system"),
        None,
        Some(serde_json::json!({
            "total_ram_mb": status.total_ram_mb,
            "available_ram_mb": status.available_ram_mb,
        })),
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({
        "success": true,
        "message": "ClamAV daemon enabled. Real-time scanning and Rspamd integration are now active."
    })))
}

/// POST /security/clamav/daemon/disable — stop and disable clamd daemon.
async fn clamav_daemon_disable(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    crate::services::clamav::disable_daemon().await?;

    audit::log_action(
        &state.db,
        Some(admin.0.id),
        "clamav_daemon_disabled",
        Some("system"),
        None,
        None,
        None,
        None,
    )
    .await;

    Ok(Json(serde_json::json!({
        "success": true,
        "message": "ClamAV daemon disabled. On-demand scanning (clamscan) still works. ~900MB RAM freed."
    })))
}

// =============================================================================
// Shared query parameter structs
// =============================================================================

/// Simple limit query parameter used by history endpoints.
#[derive(serde::Deserialize)]
struct LimitQuery {
    limit: Option<i64>,
}

/// Pagination query parameters for blocklist entries and similar endpoints.
#[derive(serde::Deserialize)]
struct PaginationQuery {
    page: Option<i64>,
    per_page: Option<i64>,
}

// -- Threat map (services::threat_map) ---------------------------------------

#[derive(serde::Deserialize)]
struct ThreatMapQuery {
    #[serde(default = "default_threat_hours")]
    hours: i32,
    /// Only events after this time (the page polls for new ones).
    since: Option<chrono::DateTime<chrono::Utc>>,
}

fn default_threat_hours() -> i32 {
    24
}

/// GET /security/threat-map -- blocked and banned addresses of the last
/// `hours` (1..=168) by country, the top attackers and the newest events.
async fn threat_map(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<ThreatMapQuery>,
) -> Result<Json<crate::services::threat_map::ThreatMap>, AppError> {
    let server_ip = state.config.dns.as_ref().map(crate::services::public_ip::record_ipv4);
    Ok(Json(
        crate::services::threat_map::build(&state.db, query.hours, query.since, server_ip.as_deref()).await?,
    ))
}

#[derive(serde::Deserialize)]
struct ThreatMapLocation {
    /// `null` goes back to the GeoIP country of the server's address.
    country: Option<ThreatMapCountry>,
}

#[derive(serde::Deserialize)]
struct ThreatMapCountry {
    code: String,
    name: String,
}

/// PUT /security/threat-map/location -- where this server is on the map.
async fn threat_map_location(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ThreatMapLocation>,
) -> Result<axum::http::StatusCode, AppError> {
    let location = req.country.map(|c| crate::services::geoip::Country { code: c.code, name: c.name });
    crate::services::threat_map::set_server_location(&state.db, location).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
struct GeoipRequest {
    ips: Vec<String>,
}

#[derive(serde::Serialize)]
struct GeoipResponse {
    /// Every requested address; `null` for private or unknown ones.
    countries: std::collections::HashMap<String, Option<crate::services::geoip::Country>>,
    available: bool,
    attribution: &'static str,
    attribution_url: &'static str,
}

/// POST /security/geoip -- the country of up to 500 addresses, looked up in
/// this server's own DB-IP database (no address leaves the server). The
/// flags next to addresses on the security pages use it.
async fn geoip_lookup(
    _admin: RequireAdmin,
    Json(req): Json<GeoipRequest>,
) -> Result<Json<GeoipResponse>, AppError> {
    use crate::services::geoip;
    if req.ips.len() > 500 {
        return Err(AppError::Validation("at most 500 addresses per request".to_owned()));
    }
    let countries = req
        .ips
        .into_iter()
        .filter(|ip| ip.len() <= 45)
        .map(|ip| {
            let country = geoip::country(&ip);
            (ip, country)
        })
        .collect();
    Ok(Json(GeoipResponse {
        countries,
        available: geoip::available(),
        attribution: geoip::ATTRIBUTION,
        attribution_url: geoip::ATTRIBUTION_URL,
    }))
}

// -- Security summary (services::security_digest) ----------------------------

/// GET /security/notifications/summary -- how often the security summary is sent.
async fn get_security_summary(_admin: RequireAdmin, State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "frequency": crate::services::security_digest::frequency(&state.db).await }))
}

#[derive(Debug, serde::Deserialize)]
struct SummaryFrequency {
    frequency: String,
}

/// PUT /security/notifications/summary -- `{frequency: daily|weekly|off}`.
async fn set_security_summary(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SummaryFrequency>,
) -> Result<Json<serde_json::Value>, AppError> {
    crate::services::security_digest::set_frequency(&state.db, &req.frequency).await?;
    audit::log_action(&state.db, Some(admin.0.id), "security_summary_frequency", Some("security"), None,
        Some(serde_json::json!({ "frequency": req.frequency })), None, None).await;
    Ok(Json(serde_json::json!({ "frequency": req.frequency })))
}

/// POST /security/notifications/summary/send -- send the last 7 days' summary now.
async fn send_security_summary(_admin: RequireAdmin, State(state): State<Arc<AppState>>) -> Result<Json<serde_json::Value>, AppError> {
    let sent = crate::services::security_digest::send_now(&state.db, &state.http_client, 7, state.config.backups.as_ref().and_then(|b| b.encryption_key.as_ref()).and_then(|k| crate::services::crypto::parse_encryption_key(k).ok()).as_ref()).await?;
    if sent == 0 {
        return Err(AppError::Validation("No active notification channel took the summary: add or check a channel above".to_owned()));
    }
    Ok(Json(serde_json::json!({ "sent_to_channels": sent })))
}

