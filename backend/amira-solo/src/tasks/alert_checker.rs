//! Alert checker -- monitors metrics and SSL expiry, creates alerts when
//! thresholds are exceeded.
//!
//! Runs every 60 seconds. Checks the latest value of key metrics against
//! configurable thresholds and inserts rows into the `alerts` table.
//! Deduplicates by skipping if an unacknowledged alert of the same type
//! already exists within the suppression window.

use std::time::Duration;

use sqlx::PgPool;

/// Main alert-check loop -- runs forever, checking every 60 seconds.
pub async fn run(db: PgPool) {
    let interval = Duration::from_secs(60);
    tracing::info!("Alert checker started");

    loop {
        tokio::time::sleep(interval).await;

        if let Err(e) = check_alerts(&db).await {
            tracing::error!(error = %e, "Alert check failed");
        }
    }
}

async fn check_alerts(db: &PgPool) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Resource usage thresholds
    check_metric_threshold(
        db,
        "disk_usage_pct",
        80.0,
        "warning",
        "Disk usage is above 80%",
    )
    .await?;

    check_metric_threshold(
        db,
        "ram_usage_pct",
        90.0,
        "warning",
        "RAM usage is above 90%",
    )
    .await?;

    check_metric_threshold(
        db,
        "cpu_usage_pct",
        95.0,
        "warning",
        "CPU usage is above 95%",
    )
    .await?;

    // SSL certificates expiring within 14 days
    check_ssl_expiry(db).await?;

    // Services the panel depends on (database clusters, web server, mail...)
    check_services(db).await?;

    Ok(())
}

/// Check a single metric against a threshold. Creates an alert if the latest
/// value exceeds the threshold, unless a duplicate unacknowledged alert
/// already exists within the last hour.
async fn check_metric_threshold(
    db: &PgPool,
    metric_type: &str,
    threshold: f64,
    severity: &str,
    message: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Get latest metric value
    let latest: Option<(f64,)> = sqlx::query_as(
        "SELECT value FROM server_metrics \
         WHERE metric_type = $1 \
         ORDER BY recorded_at DESC LIMIT 1",
    )
    .bind(metric_type)
    .fetch_optional(db)
    .await?;

    let value = match latest {
        Some((v,)) => v,
        None => return Ok(()),
    };

    if value < threshold {
        return Ok(());
    }

    // Deduplication: skip if an unacknowledged alert of the same type exists
    // within the last hour.
    let existing: Option<(i64,)> = sqlx::query_as(
        "SELECT id FROM alerts \
         WHERE alert_type = $1 \
           AND acknowledged = FALSE \
           AND created_at > NOW() - INTERVAL '1 hour' \
         LIMIT 1",
    )
    .bind(metric_type)
    .fetch_optional(db)
    .await?;

    if existing.is_some() {
        return Ok(());
    }

    sqlx::query(
        "INSERT INTO alerts (alert_type, severity, message, metadata) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(metric_type)
    .bind(severity)
    .bind(message)
    .bind(serde_json::json!({ "value": value, "threshold": threshold }))
    .execute(db)
    .await?;

    tracing::warn!(alert_type = metric_type, value, threshold, "Alert created");

    Ok(())
}

/// Check for SSL certificates expiring within 14 days and create per-domain
/// alerts. Deduplicates with a 24-hour suppression window.
async fn check_ssl_expiry(db: &PgPool) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let expiring: Vec<(String,)> = sqlx::query_as(
        "SELECT domain FROM domains \
         WHERE ssl_enabled = true \
           AND ssl_expiry IS NOT NULL \
           AND ssl_expiry <= NOW() + INTERVAL '14 days' \
           AND ssl_expiry > NOW()",
    )
    .fetch_all(db)
    .await?;

    for (domain,) in expiring {
        let alert_type = format!("ssl_expiry_{domain}");

        // Dedup: 24-hour window for SSL expiry alerts
        let existing: Option<(i64,)> = sqlx::query_as(
            "SELECT id FROM alerts \
             WHERE alert_type = $1 \
               AND acknowledged = FALSE \
               AND created_at > NOW() - INTERVAL '24 hours' \
             LIMIT 1",
        )
        .bind(&alert_type)
        .fetch_optional(db)
        .await?;

        if existing.is_some() {
            continue;
        }

        sqlx::query(
            "INSERT INTO alerts (alert_type, severity, message, metadata) \
             VALUES ($1, 'warning', $2, $3)",
        )
        .bind(&alert_type)
        .bind(format!(
            "SSL certificate for {domain} expires within 14 days"
        ))
        .bind(serde_json::json!({ "domain": domain }))
        .execute(db)
        .await?;

        tracing::warn!(domain = %domain, "SSL expiry alert created");
    }

    Ok(())
}

/// Services that are down, by name -> consecutive checks seen down. A
/// service is reported after two checks in a row (a restart during an
/// upgrade or a config reload is not an outage).
static DOWN_STREAK: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, u32>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// A non-optional managed service that is not running: a critical alert and
/// a security event (so the notification channels hear about it), at most
/// once an hour per service. The customer database cluster was down for an
/// hour on 2026-11-08 and nothing said so; the panel only showed it to
/// someone who opened the Monitoring page.
async fn check_services(db: &PgPool) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let statuses = crate::services::monitoring::get_service_statuses().await?;
    let mut down_now = Vec::new();
    {
        let mut streak = DOWN_STREAK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for s in &statuses {
            if s.active || s.optional || !s.enabled {
                streak.remove(&s.name);
                continue;
            }
            let n = streak.entry(s.name.clone()).or_insert(0);
            *n += 1;
            if *n >= 2 {
                down_now.push((s.name.clone(), s.display_name.clone()));
            }
        }
    }
    for (name, display) in down_now {
        let alert_type = format!("service_down_{name}");
        let existing: Option<(i64,)> = sqlx::query_as(
            "SELECT id FROM alerts WHERE alert_type = $1 AND acknowledged = FALSE \
             AND created_at > NOW() - INTERVAL '1 hour' LIMIT 1",
        )
        .bind(&alert_type)
        .fetch_optional(db)
        .await?;
        if existing.is_some() {
            continue;
        }
        let message = format!(
            "{display} ({name}) is not running. Sites or databases that depend on it are failing. Start it on Monitoring → Services, or run: systemctl start {name}"
        );
        let meta = serde_json::json!({ "service": name, "display_name": display });
        sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ($1, 'critical', $2, $3)")
            .bind(&alert_type)
            .bind(&message)
            .bind(&meta)
            .execute(db)
            .await?;
        crate::services::security_events::record_or_log(
            db,
            crate::services::security_events::NewEvent {
                event_type: crate::services::security_events::SERVICE_DOWN,
                severity: "critical",
                source: "monitoring",
                account_id: None,
                ip_address: None,
                details: serde_json::json!({ "service": name, "display_name": display, "message": message }),
            },
        )
        .await;
        tracing::error!(service = %name, "service down alert created");
    }
    Ok(())
}
