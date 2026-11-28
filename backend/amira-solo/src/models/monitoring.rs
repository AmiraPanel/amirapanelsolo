use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Raw metric point from the `server_metrics` table.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct MetricPoint {
    pub metric_type: String,
    pub value: f64,
    pub recorded_at: DateTime<Utc>,
}

/// Aggregated metric from the `server_metrics_1m` / `server_metrics_5m` tables.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct AggregatedMetricPoint {
    pub metric_type: String,
    pub value_avg: f64,
    pub value_min: f64,
    pub value_max: f64,
    pub sample_count: i32,
    pub bucket_start: DateTime<Utc>,
}

/// Current server snapshot — combined current state.
#[derive(Debug, Clone, Serialize)]
pub struct ServerSnapshot {
    pub cpu_usage_pct: f64,
    pub ram_usage_pct: f64,
    pub disk_usage_pct: f64,
    pub net_rx_kbs: f64,
    pub net_tx_kbs: f64,
    pub disk_io_read_kbs: f64,
    pub disk_io_write_kbs: f64,
    pub load_avg: f64,
    pub uptime_seconds: u64,
}

/// Service status info.
#[derive(Debug, Clone, Serialize)]
pub struct ServiceStatus {
    pub name: String,
    pub display_name: String,
    pub active: bool,
    /// If true, this service is optional and being inactive is not a problem.
    /// Used for ClamAV daemon (disabled by default to save RAM) and Docker.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
    /// `systemctl is-enabled`: the service is meant to run.
    pub enabled: bool,
    /// `running`, `down` (meant to run but not running) or `off (optional)`
    /// (an optional service that is switched off, e.g. ClamAV on a small
    /// server — not a problem).
    pub status: &'static str,
}

impl ServiceStatus {
    /// Only services that should be running and are not count as down.
    #[must_use]
    pub fn status_label(active: bool, enabled: bool, optional: bool) -> &'static str {
        if active {
            "running"
        } else if optional && !enabled {
            "off (optional)"
        } else {
            "down"
        }
    }
}

/// Top process info.
#[derive(Debug, Clone, Serialize)]
pub struct ProcessInfo {
    pub user: String,
    pub pid: String,
    pub cpu: String,
    pub mem: String,
    pub command: String,
}

/// Alert record from the `alerts` table.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct Alert {
    pub id: i64,
    pub alert_type: String,
    pub severity: String,
    pub message: String,
    pub metadata: serde_json::Value,
    pub acknowledged: bool,
    pub acknowledged_by: Option<Uuid>,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Query parameters for metrics history.
#[derive(Debug, Deserialize)]
pub struct MetricsHistoryQuery {
    pub metric_type: String,
    /// One of: 1h, 24h, 7d, 30d
    pub range: String,
}

/// Query parameters for alert listing.
#[derive(Debug, Deserialize)]
pub struct AlertQuery {
    pub acknowledged: Option<bool>,
    pub limit: Option<i64>,
}

#[cfg(test)]
mod service_status_tests {
    use super::ServiceStatus;

    #[test]
    fn optional_services_that_are_off_are_not_down() {
        assert_eq!(ServiceStatus::status_label(true, true, false), "running");
        assert_eq!(ServiceStatus::status_label(false, false, true), "off (optional)");
        assert_eq!(ServiceStatus::status_label(false, true, true), "down");
        assert_eq!(ServiceStatus::status_label(false, true, false), "down");
        assert_eq!(ServiceStatus::status_label(false, false, false), "down");
    }
}
