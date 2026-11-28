//! Load balancer health checker.
//!
//! Periodically checks all enabled load balancer backends by making HTTP
//! requests to their configured health check URLs. Updates `health_status`,
//! `last_health_check`, and `last_health_error` in the database.
//!
//! Nginx handles actual failover natively -- our health checks provide
//! visibility only (panel UI shows green/red status).

use std::collections::HashMap;
use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;

/// Row type for the LB query (only fields we need).
#[derive(Debug, sqlx::FromRow)]
struct LbRow {
    id: Uuid,
    account_id: Uuid,
    health_check_url: Option<String>,
    health_check_timeout: Option<i32>,
    health_check_retries: Option<i32>,
}

/// Row type for backend query.
#[derive(Debug, sqlx::FromRow)]
struct BackendRow {
    id: Uuid,
    #[allow(dead_code)]
    lb_id: Uuid,
    address: String,
    enabled: bool,
    health_status: String,
}

/// Main task loop -- runs every `interval_secs` (typically 30s).
pub async fn run(db: PgPool, interval_secs: u64) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "LB health checker started");

    // Reuse a single HTTP client across all cycles
    // No redirects: a backend's 302 must not point the panel's own probe at
    // loopback, the private network or the cloud metadata service.
    let client = match reqwest::Client::builder()
        .pool_max_idle_per_host(4)
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "LB health checker: no HTTP client, not started");
            return;
        }
    };

    // Hosting accounts' balancers: host names connect only to public
    // addresses. The per-request timeout is set below.
    let public = match crate::services::net_guard::public_only_probe_client(Duration::from_secs(120)) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "LB health checker: no HTTP client, not started");
            return;
        }
    };

    // Track consecutive failures per backend for retry logic
    let mut failure_counts: HashMap<Uuid, i32> = HashMap::new();

    loop {
        tokio::time::sleep(interval).await;
        if let Err(e) = check_all(&db, &client, &public, &mut failure_counts).await {
            tracing::warn!(error = %e, "LB health check cycle failed");
        }
    }
}

async fn check_all(
    db: &PgPool,
    admin_client: &reqwest::Client,
    public_client: &reqwest::Client,
    failure_counts: &mut HashMap<Uuid, i32>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Query all LBs with health checks enabled
    let lbs = sqlx::query_as::<_, LbRow>(
        "SELECT id, account_id, health_check_url, health_check_timeout, health_check_retries \
         FROM load_balancers \
         WHERE health_check_enabled = true AND status = 'active' AND enabled = true",
    )
    .fetch_all(db)
    .await?;

    if lbs.is_empty() {
        return Ok(());
    }

    for lb in &lbs {
        let client = if crate::services::load_balancer::account_is_admin(db, lb.account_id).await { admin_client } else { public_client };
        let backends = match sqlx::query_as::<_, BackendRow>(
            "SELECT id, lb_id, address, enabled, health_status FROM lb_backends WHERE lb_id = $1",
        )
        .bind(lb.id)
        .fetch_all(db)
        .await
        {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(error = %e, lb_id = %lb.id, "Failed to fetch backends, skipping LB");
                continue;
            }
        };

        let health_url = lb.health_check_url.as_deref().unwrap_or("/health");
        let timeout_secs = lb.health_check_timeout.unwrap_or(5).clamp(1, 120) as u64;
        let max_retries = lb.health_check_retries.unwrap_or(3).clamp(1, 10);

        for backend in &backends {
            if !backend.enabled {
                continue;
            }

            // A hosting account's backend is probed only while the customer
            // policy allows it (same rule as the manual check), so the
            // background probe never scans loopback or private addresses.
            if !crate::services::load_balancer::may_probe_backend(db, lb.account_id, &backend.address).await {
                continue;
            }
            let url = format!("http://{}{}", crate::services::load_balancer::connect_address(&backend.address), health_url);
            let check_result = client
                .get(&url)
                .timeout(Duration::from_secs(timeout_secs))
                .send()
                .await;

            let (is_healthy, error_msg) = match check_result {
                Ok(resp) if resp.status().is_success() => (true, None),
                Ok(resp) => (false, Some(format!("HTTP {}", resp.status()))),
                Err(e) => (false, Some(e.to_string())),
            };

            if is_healthy {
                // Success: reset failure counter, mark healthy
                failure_counts.remove(&backend.id);
                if backend.health_status != "healthy" {
                    if let Err(e) = sqlx::query(
                        "UPDATE lb_backends SET health_status = 'healthy', \
                         last_health_check = NOW(), last_health_error = NULL, \
                         updated_at = NOW() WHERE id = $1",
                    )
                    .bind(backend.id)
                    .execute(db)
                    .await
                    {
                        tracing::warn!(error = %e, backend_id = %backend.id, "Failed to update backend health");
                    }
                } else {
                    // Already healthy, just update timestamp
                    let _ = sqlx::query(
                        "UPDATE lb_backends SET last_health_check = NOW(), \
                         updated_at = NOW() WHERE id = $1",
                    )
                    .bind(backend.id)
                    .execute(db)
                    .await;
                }
            } else {
                // Failure: increment counter, only mark unhealthy after threshold
                let count = failure_counts.entry(backend.id).or_insert(0);
                *count += 1;

                if *count >= max_retries {
                    // Exceeded retries -- mark unhealthy
                    if let Err(e) = sqlx::query(
                        "UPDATE lb_backends SET health_status = 'unhealthy', \
                         last_health_check = NOW(), last_health_error = $2, \
                         updated_at = NOW() WHERE id = $1",
                    )
                    .bind(backend.id)
                    .bind(&error_msg)
                    .execute(db)
                    .await
                    {
                        tracing::warn!(error = %e, backend_id = %backend.id, "Failed to update backend health");
                    }
                } else {
                    // Under threshold -- update timestamp but keep current status
                    let _ = sqlx::query(
                        "UPDATE lb_backends SET last_health_check = NOW(), \
                         last_health_error = $2, updated_at = NOW() WHERE id = $1",
                    )
                    .bind(backend.id)
                    .bind(&error_msg)
                    .execute(db)
                    .await;
                }
            }
        }
    }

    let total_lbs = lbs.len();
    tracing::debug!(total_lbs, "LB health check cycle complete");

    Ok(())
}
