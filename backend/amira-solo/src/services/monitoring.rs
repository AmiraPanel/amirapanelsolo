//! Server monitoring: snapshots, metrics history, services, processes, and alerts.

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::monitoring::{
    AggregatedMetricPoint, Alert, AlertQuery, MetricPoint, MetricsHistoryQuery, ProcessInfo,
    ServerSnapshot, ServiceStatus,
};

/// Get current server snapshot from the latest metrics.
pub async fn get_server_snapshot(db: &PgPool) -> Result<ServerSnapshot, AppError> {
    // Get the latest value for each metric type.
    let metrics: Vec<MetricPoint> = sqlx::query_as(
        r#"SELECT DISTINCT ON (metric_type) metric_type, value, recorded_at
           FROM server_metrics
           ORDER BY metric_type, recorded_at DESC"#,
    )
    .fetch_all(db)
    .await?;

    let mut snapshot = ServerSnapshot {
        cpu_usage_pct: 0.0,
        ram_usage_pct: 0.0,
        disk_usage_pct: 0.0,
        net_rx_kbs: 0.0,
        net_tx_kbs: 0.0,
        disk_io_read_kbs: 0.0,
        disk_io_write_kbs: 0.0,
        load_avg: 0.0,
        uptime_seconds: 0,
    };

    for m in &metrics {
        match m.metric_type.as_str() {
            "cpu_usage_pct" => snapshot.cpu_usage_pct = m.value,
            "ram_usage_pct" => snapshot.ram_usage_pct = m.value,
            "disk_usage_pct" => snapshot.disk_usage_pct = m.value,
            "net_rx_kbs" => snapshot.net_rx_kbs = m.value,
            "net_tx_kbs" => snapshot.net_tx_kbs = m.value,
            "disk_io_read_kbs" => snapshot.disk_io_read_kbs = m.value,
            "disk_io_write_kbs" => snapshot.disk_io_write_kbs = m.value,
            "load_avg" => snapshot.load_avg = m.value,
            _ => {}
        }
    }

    // Read uptime from /proc/uptime.
    if let Ok(content) = tokio::fs::read_to_string("/proc/uptime").await {
        if let Some(s) = content.split_whitespace().next() {
            if let Ok(v) = s.parse::<f64>() {
                snapshot.uptime_seconds = v as u64;
            }
        }
    }

    Ok(snapshot)
}

/// Get historical metrics for charting.
pub async fn get_metrics_history(
    db: &PgPool,
    query: MetricsHistoryQuery,
) -> Result<serde_json::Value, AppError> {
    match query.range.as_str() {
        "1h" => {
            let points: Vec<MetricPoint> = sqlx::query_as(
                r#"SELECT metric_type, value, recorded_at
                   FROM server_metrics
                   WHERE metric_type = $1 AND recorded_at > NOW() - INTERVAL '1 hour'
                   ORDER BY recorded_at ASC"#,
            )
            .bind(&query.metric_type)
            .fetch_all(db)
            .await?;
            Ok(serde_json::to_value(points).unwrap_or_default())
        }
        "24h" => {
            // Use 1-minute aggregated table instead of raw to avoid ~17K rows.
            let points: Vec<AggregatedMetricPoint> = sqlx::query_as(
                r#"SELECT metric_type, value_avg, value_min, value_max, sample_count, bucket_start
                   FROM server_metrics_1m
                   WHERE metric_type = $1 AND bucket_start > NOW() - INTERVAL '24 hours'
                   ORDER BY bucket_start ASC"#,
            )
            .bind(&query.metric_type)
            .fetch_all(db)
            .await?;
            Ok(serde_json::to_value(points).unwrap_or_default())
        }
        "7d" => {
            let points: Vec<AggregatedMetricPoint> = sqlx::query_as(
                r#"SELECT metric_type, value_avg, value_min, value_max, sample_count, bucket_start
                   FROM server_metrics_1m
                   WHERE metric_type = $1 AND bucket_start > NOW() - INTERVAL '7 days'
                   ORDER BY bucket_start ASC"#,
            )
            .bind(&query.metric_type)
            .fetch_all(db)
            .await?;
            Ok(serde_json::to_value(points).unwrap_or_default())
        }
        "30d" => {
            let points: Vec<AggregatedMetricPoint> = sqlx::query_as(
                r#"SELECT metric_type, value_avg, value_min, value_max, sample_count, bucket_start
                   FROM server_metrics_5m
                   WHERE metric_type = $1 AND bucket_start > NOW() - INTERVAL '30 days'
                   ORDER BY bucket_start ASC"#,
            )
            .bind(&query.metric_type)
            .fetch_all(db)
            .await?;
            Ok(serde_json::to_value(points).unwrap_or_default())
        }
        _ => Err(AppError::Validation(
            "range must be one of: 1h, 24h, 7d, 30d".to_owned(),
        )),
    }
}

/// Whitelist of services that can be monitored and managed.
/// (name, display_name, optional)
/// Optional services (ClamAV daemon, Docker) are disabled by default to save RAM.
const MANAGED_SERVICES: &[(&str, &str, bool)] = &[
    ("amira-solo", "Amira Solo", false),
    ("nginx", "Nginx", false),
    // The clusters themselves: the `postgresql` unit is an umbrella that
    // always reads "active (exited)", so a dead cluster went unnoticed
    // (the customer databases were down for an hour, 2026-11-08).
    ("postgresql@16-main", "PostgreSQL (panel database)", false),
    ("postgresql@16-userdata", "PostgreSQL (customer databases)", false),
    ("mysql", "MySQL", false),
    ("redis-server", "Redis", false),
    ("postfix", "Postfix", false),
    ("dovecot", "Dovecot", false),
    ("rspamd", "Rspamd", false),
    ("clamav-daemon", "ClamAV", true),
    ("docker", "Docker", true),
];

/// A `postgresql@<version>-<cluster>` entry only counts on a server that has
/// that cluster (Solo installs without customer PostgreSQL, for instance);
/// every other entry is always listed.
fn service_present(name: &str) -> bool {
    match name.strip_prefix("postgresql@") {
        Some(inst) => match inst.split_once('-') {
            Some((ver, cluster)) => std::path::Path::new(&format!("/etc/postgresql/{ver}/{cluster}")).is_dir(),
            None => true,
        },
        None => true,
    }
}

/// [`MANAGED_SERVICES`], with the web server of this install: where
/// MiraServe serves the sites the `nginx` row becomes `miraserve`.
fn managed_services() -> Vec<(&'static str, &'static str, bool)> {
    MANAGED_SERVICES
        .iter()
        .map(|&row| if row.0 == "nginx" && crate::services::webserver::is_miraserve() { ("miraserve", "MiraServe (web server)", false) } else { row })
        .collect()
}

/// Get status of system services.
pub async fn get_service_statuses() -> Result<Vec<ServiceStatus>, AppError> {
    let mut statuses = Vec::new();
    for (name, display, optional) in managed_services() {
        if !service_present(name) {
            continue;
        }
        let output = crate::sudo::Sudo::new()
            .args(["systemctl", "is-active", name])
            .output()
            .await;

        let active = output
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
            .unwrap_or(false);
        let enabled = service_enabled(name).await;

        statuses.push(ServiceStatus {
            name: name.to_owned(),
            display_name: display.to_owned(),
            active,
            optional,
            enabled,
            status: ServiceStatus::status_label(active, enabled, optional),
        });
    }

    Ok(statuses)
}

/// Start, stop, or restart a whitelisted system service.
pub async fn manage_service(service_name: &str, action: &str) -> Result<ServiceStatus, AppError> {
    // Validate service name against whitelist.
    let (display_name, optional) = managed_services()
        .into_iter()
        .find(|&(name, _, _)| name == service_name)
        .map(|(_, display, opt)| (display, opt))
        .ok_or_else(|| AppError::BadRequest(format!("unknown service: {service_name}")))?;

    // Validate action.
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(AppError::BadRequest(format!(
            "invalid action: {action} (must be start, stop, or restart)"
        )));
    }

    // Guard: prevent stopping critical panel services — restart is allowed.
    if action == "stop" {
        let reason = match service_name {
            "postgresql@16-main" => Some("PostgreSQL hosts the panel database"),
            "postgresql@16-userdata" => Some("PostgreSQL hosts the customers' databases"),
            "amira-solo" => Some("Amira Solo is the panel itself — you would lose access"),
            "nginx" => Some("Nginx serves all hosted domains and the panel"),
            "mysql" => Some("MySQL hosts client databases"),
            "docker" => Some("Docker hosts running containers"),
            _ => None,
        };
        if let Some(reason) = reason {
            return Err(AppError::BadRequest(format!(
                "cannot stop {display_name}: {reason}. Use restart instead."
            )));
        }
    }

    // Execute systemctl action.
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", action, service_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl {action} failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "systemctl {action} {service_name} failed: {stderr}"
        )));
    }

    // Check new status.
    let status_output = crate::sudo::Sudo::new()
        .args(["systemctl", "is-active", service_name])
        .output()
        .await;

    let active = status_output
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false);

    let enabled = service_enabled(service_name).await;
    Ok(ServiceStatus {
        name: service_name.to_owned(),
        display_name: display_name.to_owned(),
        active,
        optional,
        enabled,
        status: ServiceStatus::status_label(active, enabled, optional),
    })
}

/// `systemctl is-enabled` (no privileges needed). `enabled`, `static`,
/// `alias` and `indirect` units start at boot or with another unit; a unit
/// that is `disabled`, `masked` or not installed is meant to be off.
async fn service_enabled(name: &str) -> bool {
    tokio::process::Command::new("systemctl")
        .args(["is-enabled", name])
        .output()
        .await
        .map(|o| {
            matches!(
                String::from_utf8_lossy(&o.stdout).trim(),
                "enabled" | "enabled-runtime" | "static" | "alias" | "indirect" | "generated"
            )
        })
        .unwrap_or(false)
}

/// Get top processes by CPU usage.
pub async fn get_top_processes() -> Result<Vec<ProcessInfo>, AppError> {
    let output = tokio::process::Command::new("ps")
        .args(["aux", "--sort=-%cpu"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute ps: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut processes = Vec::new();

    for line in stdout.lines().skip(1).take(10) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 11 {
            processes.push(ProcessInfo {
                user: parts[0].to_owned(),
                pid: parts[1].to_owned(),
                cpu: parts[2].to_owned(),
                mem: parts[3].to_owned(),
                command: parts[10..].join(" "),
            });
        }
    }

    Ok(processes)
}

/// List alerts with optional filters.
pub async fn list_alerts(db: &PgPool, query: AlertQuery) -> Result<Vec<Alert>, AppError> {
    let limit = query.limit.unwrap_or(50);

    let alerts = if let Some(ack) = query.acknowledged {
        sqlx::query_as::<_, Alert>(
            r#"SELECT id, alert_type, severity, message, metadata, acknowledged,
                      acknowledged_by, acknowledged_at, created_at
               FROM alerts
               WHERE acknowledged = $1
               ORDER BY created_at DESC
               LIMIT $2"#,
        )
        .bind(ack)
        .bind(limit)
        .fetch_all(db)
        .await?
    } else {
        sqlx::query_as::<_, Alert>(
            r#"SELECT id, alert_type, severity, message, metadata, acknowledged,
                      acknowledged_by, acknowledged_at, created_at
               FROM alerts
               ORDER BY created_at DESC
               LIMIT $1"#,
        )
        .bind(limit)
        .fetch_all(db)
        .await?
    };

    Ok(alerts)
}

/// Get count of unacknowledged alerts.
pub async fn get_unacknowledged_count(db: &PgPool) -> Result<i64, AppError> {
    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM alerts WHERE acknowledged = FALSE")
        .fetch_one(db)
        .await?;
    Ok(count)
}

/// Acknowledge an alert.
pub async fn acknowledge_alert(
    db: &PgPool,
    alert_id: i64,
    account_id: Uuid,
) -> Result<(), AppError> {
    let result = sqlx::query(
        r#"UPDATE alerts SET acknowledged = TRUE, acknowledged_by = $2, acknowledged_at = NOW()
           WHERE id = $1 AND acknowledged = FALSE"#,
    )
    .bind(alert_id)
    .bind(account_id)
    .execute(db)
    .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}
