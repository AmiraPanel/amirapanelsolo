//! Process monitoring task.
//!
//! Periodically scans running processes for suspicious activity (crypto
//! miners, reverse shells, resource hogs).  Each newly seen process becomes a
//! security event sent to the owner's notification channels
//! (`security_alerts::process_alert`).
//!
//! Note: Solo uses Nginx instead of OLS, so this task monitors for nginx
//! process health alongside the general suspicious process detection.

use std::time::Duration;

use sqlx::PgPool;

/// Main task loop -- runs every `interval_secs` (typically 30s).
pub async fn run(db: PgPool, interval_secs: u64) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "Process monitor task started");

    loop {
        match scan_and_alert(&db).await {
            Ok(count) => {
                if count > 0 {
                    tracing::warn!(count, "Suspicious processes detected");
                }
            }
            Err(e) => tracing::error!(error = %e, "Process monitor task failed"),
        }

        // Check that nginx is running
        if let Err(e) = check_nginx_health().await {
            tracing::warn!(error = %e, "Nginx health check failed");
        }

        tokio::time::sleep(interval).await;
    }
}

async fn scan_and_alert(db: &PgPool) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    // Alert once per process: a process that keeps running is not a new
    // detection on every tick.
    let detections = crate::services::process_monitor::scan_processes(db)
        .await?
        .newly_detected;

    for proc in &detections {
        crate::services::security_alerts::raise_or_log(
            db,
            &crate::services::security_alerts::process_alert(proc),
        )
        .await;
    }

    Ok(detections.len())
}

/// Check that the nginx master process is running.
async fn check_nginx_health() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // The switch script is moving the sites from one web server to the
    // other: a stopped server is meant to be stopped.
    if crate::services::webserver::switch_in_progress() {
        tracing::debug!("web server switch in progress: the web server is not checked");
        return Ok(());
    }
    if crate::services::webserver::is_miraserve() {
        // A configuration written during the switch is made active now
        // that the switch is over.
        match crate::services::webserver::miraserve::activate_pending().await {
            Ok(true) => tracing::info!("MiraServe: the configuration written during the switch is active now"),
            Ok(false) => {}
            Err(e) => tracing::error!(error = %e, "MiraServe: the configuration written during the switch could not be activated"),
        }
        // A redirecting site's certificate expired: it serves plain HTTP
        // again (MiraServe 0.1.3), not a redirect to an expired certificate.
        crate::services::webserver::miraserve::http_flip_due();
                if !crate::services::webserver::miraserve::is_running().await {
            let unit = crate::services::webserver::current().unit();
            tracing::error!(unit, "MiraServe is not running, attempting restart");
            let restart = crate::sudo::Sudo::new().args(["systemctl", "restart", unit.as_str()]).output().await?;
            if !restart.status.success() {
                return Err(format!("Failed to restart {unit}: {}", String::from_utf8_lossy(&restart.stderr)).into());
            }
        }
        return Ok(());
    }
    let output = tokio::process::Command::new("pgrep")
        .args(["-x", "nginx"])
        .output()
        .await?;

    if !output.status.success() {
        tracing::error!("Nginx process not found, attempting restart");
        let restart = crate::sudo::Sudo::new()
            .args(["systemctl", "restart", "nginx"])
            .output()
            .await?;
        if !restart.status.success() {
            let stderr = String::from_utf8_lossy(&restart.stderr);
            return Err(format!("Failed to restart nginx: {stderr}").into());
        }
        tracing::info!("Nginx restarted successfully");
    }

    Ok(())
}
