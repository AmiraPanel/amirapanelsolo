//! Security dashboard aggregation service.
//!
//! Queries all security-related tables and live service statuses to produce
//! a single [`SecurityDashboard`] response for the admin UI.  Database queries
//! are executed in parallel via `tokio::try_join!`, and system-command-based
//! checks (firewall, fail2ban) use `tokio::join!` with graceful fallbacks.

use sqlx::PgPool;

use crate::error::AppError;
use crate::models::security::{
    Fail2banSummary, FirewallSummary, SecurityDashboard, SecurityEvent, VirusScanSummary,
};

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Fetch virus scan summary: total scans, total infections, last scan time.
async fn fetch_virus_summary(db: &PgPool) -> Result<VirusScanSummary, AppError> {
    let row = sqlx::query_as::<_, (i64, Option<i64>, Option<i64>, Option<chrono::DateTime<chrono::Utc>>)>(
        r#"
        SELECT
            COUNT(*)                    AS total_scans,
            SUM(infected_files)::BIGINT AS total_infections,
            (SUM(infected_files) FILTER (WHERE started_at >= NOW() - INTERVAL '30 days'))::BIGINT
                                        AS recent_infections,
            MAX(started_at)             AS last_scan_at
        FROM virus_scans
        "#,
    )
    .fetch_one(db)
    .await?;

    Ok(VirusScanSummary {
        total_scans: row.0,
        total_infections: row.1.unwrap_or(0),
        recent_infections: row.2.unwrap_or(0),
        last_scan_at: row.3,
    })
}

/// Count quarantined files that are still in quarantine.
async fn fetch_quarantine_count(db: &PgPool) -> Result<i64, AppError> {
    let row = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM quarantined_files WHERE status = 'quarantined'",
    )
    .fetch_one(db)
    .await?;

    Ok(row)
}

/// Fetch the 10 most recent unacknowledged security events.
async fn fetch_recent_events(db: &PgPool) -> Result<Vec<SecurityEvent>, AppError> {
    let events = sqlx::query_as::<_, SecurityEvent>(
        r#"
        SELECT id, event_type, severity, source, account_id, ip_address,
               details, acknowledged, created_at
        FROM security_events
        WHERE NOT acknowledged
        ORDER BY created_at DESC
        LIMIT 10
        "#,
    )
    .fetch_all(db)
    .await?;

    Ok(events)
}

/// Count all unacknowledged security events.
async fn fetch_unacknowledged_count(db: &PgPool) -> Result<i64, AppError> {
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM security_events WHERE NOT acknowledged",
    )
    .fetch_one(db)
    .await?;
    Ok(count)
}

/// Count blocked and allowed firewall log entries in the last 24 hours.
async fn fetch_firewall_log_counts(db: &PgPool) -> Result<(i64, i64), AppError> {
    let row = sqlx::query_as::<_, (i64, i64)>(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE action = 'BLOCK')::BIGINT AS blocked_24h,
            COUNT(*) FILTER (WHERE action = 'ALLOW')::BIGINT AS allowed_24h
        FROM firewall_logs
        WHERE logged_at >= NOW() - INTERVAL '24 hours'
        "#,
    )
    .fetch_one(db)
    .await?;

    Ok(row)
}

/// Count pending notifications.
async fn fetch_pending_notifications(db: &PgPool) -> Result<i64, AppError> {
    let count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM notification_queue WHERE status = 'pending'",
    )
    .fetch_one(db)
    .await?;

    Ok(count)
}

/// Fetch the latest Lynis hardening index.
async fn fetch_lynis_score(db: &PgPool) -> Result<Option<i32>, AppError> {
    let score = sqlx::query_scalar::<_, Option<i32>>(
        r#"
        SELECT hardening_index
        FROM lynis_audits
        WHERE status = 'completed' AND hardening_index IS NOT NULL
        ORDER BY completed_at DESC
        LIMIT 1
        "#,
    )
    .fetch_optional(db)
    .await?;

    Ok(score.flatten())
}

/// The latest RBL check: `None` when none has run yet, else whether the
/// server IP is listed on any RBL.
async fn fetch_rbl_listed(db: &PgPool) -> Result<Option<bool>, AppError> {
    let listed = sqlx::query_scalar::<_, bool>(
        r#"
        SELECT listed_count > 0
        FROM rbl_checks
        ORDER BY checked_at DESC
        LIMIT 1
        "#,
    )
    .fetch_optional(db)
    .await?;

    Ok(listed)
}

/// Build a [`FirewallSummary`] from live UFW status and DB log counts.
async fn build_firewall_summary(db: &PgPool) -> Result<FirewallSummary, AppError> {
    // Firewall status from system command -- may fail.
    let fw_result = crate::services::firewall::get_status().await;
    let (fw_active, rules_count, error) = match fw_result {
        Ok(status) => (status.active, status.rules.len() as i64, None),
        Err(e) => {
            tracing::warn!(error = %e, "failed to query firewall status; using defaults");
            (false, 0, Some(e.to_string()))
        }
    };

    let (blocked_24h, allowed_24h) = fetch_firewall_log_counts(db).await?;

    Ok(FirewallSummary {
        active: fw_active,
        rules_count,
        blocked_24h,
        allowed_24h,
        error,
    })
}

/// Build a [`Fail2banSummary`] from live fail2ban-client output.
async fn build_fail2ban_summary() -> Fail2banSummary {
    match crate::services::fail2ban::get_status().await {
        Ok(status) => {
            let active_jails = status.jails.len() as i32;
            let currently_banned: i32 = status.jails.iter().map(|j| j.currently_banned).sum();
            let total_banned_24h: i32 = status.jails.iter().map(|j| j.total_banned).sum();
            Fail2banSummary {
                active_jails,
                currently_banned,
                total_banned_24h,
                error: None,
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed to query fail2ban status; using defaults");
            Fail2banSummary {
                active_jails: 0,
                currently_banned: 0,
                total_banned_24h: 0,
                error: Some(e.to_string()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Aggregate data from all security subsystems into a single dashboard response.
///
/// Database queries run in parallel via `tokio::try_join!`.  System-command
/// checks (firewall, fail2ban) are wrapped in `tokio::join!` with graceful
/// defaults on failure.
pub async fn get_dashboard(db: &PgPool) -> Result<SecurityDashboard, AppError> {
    // Run all DB queries in parallel.
    let (
        virus_scans,
        quarantine_count,
        recent_events,
        pending_notifications,
        lynis_score,
        rbl_listed,
        unacknowledged_events,
    ) = tokio::try_join!(
        fetch_virus_summary(db),
        fetch_quarantine_count(db),
        fetch_recent_events(db),
        fetch_pending_notifications(db),
        fetch_lynis_score(db),
        fetch_rbl_listed(db),
        fetch_unacknowledged_count(db),
    )?;

    // System-command-based checks: firewall + fail2ban.
    // Use tokio::join! (not try_join!) so one failure does not block the other.
    let (firewall, fail2ban) = tokio::join!(build_firewall_summary(db), build_fail2ban_summary(),);

    // Firewall summary may return an AppError from the DB portion; default on error.
    let firewall = firewall.unwrap_or_else(|e| FirewallSummary {
        active: false,
        rules_count: 0,
        blocked_24h: 0,
        allowed_24h: 0,
        error: Some(e.to_string()),
    });

    Ok(SecurityDashboard {
        virus_scans,
        firewall,
        fail2ban,
        lynis_score,
        rbl_checked: rbl_listed.is_some(),
        rbl_listed: rbl_listed.unwrap_or(false),
        recent_events,
        unacknowledged_events,
        quarantine_count,
        pending_notifications,
    })
}
