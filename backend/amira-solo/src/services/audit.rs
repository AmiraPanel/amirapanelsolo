//! Audit log service — records and queries security-relevant events.

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::security::{AuditLogEntry, AuditLogQuery, AuditLogResponse};

/// Maximum allowed items per page.
const MAX_PER_PAGE: i64 = 200;

/// Record an action in the audit log.
///
/// This is a fire-and-forget operation: failures are logged via `tracing::error`
/// but never propagated to the caller. Audit logging must not cause request
/// failures.
#[allow(clippy::too_many_arguments)]
pub async fn log_action(
    db: &PgPool,
    account_id: Option<Uuid>,
    action: &str,
    resource_type: Option<&str>,
    resource_id: Option<Uuid>,
    details: Option<serde_json::Value>,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) {
    // No known address (`"unknown"`, a value that is not one) is stored as
    // none: the inet column never refuses the whole entry.
    let ip_address = ip_address.filter(|ip| ip.trim().parse::<std::net::IpAddr>().is_ok());
    let result = sqlx::query(
        r#"
        INSERT INTO audit_log (account_id, action, resource_type, resource_id,
                               details, ip_address, user_agent)
        VALUES ($1, $2, $3, $4, $5, $6::inet, $7)
        "#,
    )
    .bind(account_id)
    .bind(action)
    .bind(resource_type)
    .bind(resource_id)
    .bind(&details)
    .bind(ip_address)
    .bind(user_agent)
    .execute(db)
    .await;

    if let Err(e) = result {
        tracing::error!(
            error = %e,
            action = action,
            "failed to write audit log entry"
        );
    }
}

/// List audit log entries with optional filters and pagination.
///
/// Supported filters: `action`, `resource_type`, `account_id`.
/// `per_page` is clamped to [`MAX_PER_PAGE`] (200).
pub async fn list_entries(db: &PgPool, query: AuditLogQuery) -> Result<AuditLogResponse, AppError> {
    let page = query.page.max(1);
    let per_page = query.per_page.clamp(1, MAX_PER_PAGE);
    let offset = (page - 1) * per_page;

    // Build dynamic WHERE conditions. We always include a `TRUE` base so
    // additional clauses can be appended with AND unconditionally.
    //
    // Parameter slots:
    //   $1 = action       (Option<String>)
    //   $2 = resource_type (Option<String>)
    //   $3 = account_id   (Option<Uuid>)
    //   $4 = per_page     (i64)
    //   $5 = offset       (i64)

    let total: (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*)
        FROM audit_log
        WHERE ($1::TEXT IS NULL OR action = $1)
          AND ($2::TEXT IS NULL OR resource_type = $2)
          AND ($3::UUID IS NULL OR account_id = $3)
        "#,
    )
    .bind(&query.action)
    .bind(&query.resource_type)
    .bind(query.account_id)
    .fetch_one(db)
    .await?;

    let entries = sqlx::query_as::<_, AuditLogEntry>(
        r#"
        SELECT
            id,
            account_id,
            action,
            resource_type,
            resource_id,
            details,
            host(ip_address) as ip_address,
            user_agent,
            created_at
        FROM audit_log
        WHERE ($1::TEXT IS NULL OR action = $1)
          AND ($2::TEXT IS NULL OR resource_type = $2)
          AND ($3::UUID IS NULL OR account_id = $3)
        ORDER BY created_at DESC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(&query.action)
    .bind(&query.resource_type)
    .bind(query.account_id)
    .bind(per_page)
    .bind(offset)
    .fetch_all(db)
    .await?;

    Ok(AuditLogResponse {
        entries,
        total: total.0,
        page,
        per_page,
    })
}

/// Delete audit log entries older than `days` days.
/// When `days` is 0, deletes **all** entries.
/// Returns the number of deleted rows.
pub async fn purge_entries(db: &PgPool, days: i64) -> Result<u64, AppError> {
    if days < 0 {
        return Err(AppError::BadRequest("days must be non-negative".into()));
    }
    let result = if days == 0 {
        sqlx::query("DELETE FROM audit_log").execute(db).await?
    } else {
        sqlx::query(
            "DELETE FROM audit_log WHERE created_at < NOW() - make_interval(days => $1::integer)",
        )
        .bind(days)
        .execute(db)
        .await?
    };
    Ok(result.rows_affected())
}
