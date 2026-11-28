//! Metrics aggregation and cleanup -- rolls up raw metrics into 1m/5m buckets.
//!
//! Runs every N seconds (default 300 = 5 minutes). Aggregates raw
//! `server_metrics` rows into `server_metrics_1m` and `server_metrics_5m`
//! summary tables, then deletes data older than the retention window.

use std::time::Duration;

use sqlx::PgPool;

/// Main aggregation loop -- runs forever at the given interval.
pub async fn run(db: PgPool, interval_secs: u64) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "Metrics aggregator started");

    loop {
        tokio::time::sleep(interval).await;

        if let Err(e) = aggregate_and_cleanup(&db).await {
            tracing::error!(error = %e, "Metrics aggregation failed");
        }
    }
}

async fn aggregate_and_cleanup(
    db: &PgPool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // -- Aggregate raw -> 1-minute buckets -----------------------------------
    // Only aggregate rows between 1 and 10 minutes old to avoid re-processing
    // the current minute (still receiving samples) or very old data.
    // Uses NOT EXISTS to skip buckets that have already been aggregated.
    let agg_1m = sqlx::query(
        r#"
        INSERT INTO server_metrics_1m
            (metric_type, value_avg, value_min, value_max, sample_count, bucket_start)
        SELECT
            metric_type,
            AVG(value),
            MIN(value),
            MAX(value),
            COUNT(*)::INTEGER,
            date_trunc('minute', recorded_at) AS bucket
        FROM server_metrics
        WHERE recorded_at > NOW() - INTERVAL '10 minutes'
          AND recorded_at <= NOW() - INTERVAL '1 minute'
        GROUP BY metric_type, bucket
        ON CONFLICT (metric_type, bucket_start) DO NOTHING
        "#,
    )
    .execute(db)
    .await?;
    tracing::debug!(rows = agg_1m.rows_affected(), "Aggregated raw -> 1m");

    // -- Aggregate 1m -> 5-minute buckets ------------------------------------
    // Weighted average: SUM(avg * count) / SUM(count) preserves accuracy
    // when source buckets have varying sample counts.
    let agg_5m = sqlx::query(
        r#"
        INSERT INTO server_metrics_5m
            (metric_type, value_avg, value_min, value_max, sample_count, bucket_start)
        SELECT
            metric_type,
            SUM(value_avg * sample_count) / NULLIF(SUM(sample_count), 0),
            MIN(value_min),
            MAX(value_max),
            SUM(sample_count)::INTEGER,
            date_trunc('hour', bucket_start)
                + INTERVAL '5 minutes'
                * FLOOR(EXTRACT(MINUTE FROM bucket_start) / 5) AS bucket5
        FROM server_metrics_1m
        WHERE bucket_start > NOW() - INTERVAL '15 minutes'
          AND bucket_start <= NOW() - INTERVAL '5 minutes'
        GROUP BY metric_type, bucket5
        ON CONFLICT (metric_type, bucket_start) DO NOTHING
        "#,
    )
    .execute(db)
    .await?;
    tracing::debug!(rows = agg_5m.rows_affected(), "Aggregated 1m -> 5m");

    // -- Cleanup old data ----------------------------------------------------
    // Raw: 24 hours, 1m buckets: 7 days, 5m buckets: 30 days
    let raw_deleted =
        sqlx::query("DELETE FROM server_metrics WHERE recorded_at < NOW() - INTERVAL '24 hours'")
            .execute(db)
            .await?;
    let m1_deleted =
        sqlx::query("DELETE FROM server_metrics_1m WHERE bucket_start < NOW() - INTERVAL '7 days'")
            .execute(db)
            .await?;
    let m5_deleted = sqlx::query(
        "DELETE FROM server_metrics_5m WHERE bucket_start < NOW() - INTERVAL '30 days'",
    )
    .execute(db)
    .await?;

    if raw_deleted.rows_affected() > 0
        || m1_deleted.rows_affected() > 0
        || m5_deleted.rows_affected() > 0
    {
        tracing::info!(
            raw = raw_deleted.rows_affected(),
            m1 = m1_deleted.rows_affected(),
            m5 = m5_deleted.rows_affected(),
            "Cleaned up old metrics"
        );
    }

    Ok(())
}
