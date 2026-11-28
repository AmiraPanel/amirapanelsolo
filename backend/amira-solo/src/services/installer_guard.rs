//! Shared application-installer conflict checks.

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;

/// Reject a root deployment when a different supported application already
/// owns the domain root. Keeping this query shared prevents one installer from
/// forgetting a newly supported framework.
pub async fn ensure_no_root_conflict(
    db: &PgPool,
    domain_id: Uuid,
    requested: &str,
) -> Result<(), AppError> {
    let conflict: Option<String> = sqlx::query_scalar(
        r#"
        SELECT framework
        FROM (
            SELECT 'wordpress'::text AS framework
            FROM wordpress_installs
            WHERE domain_id = $1 AND path = '/' AND status = 'active'
            UNION ALL
            SELECT 'laravel'::text
            FROM laravel_installs
            WHERE domain_id = $1 AND path = '/' AND status = 'active'
            UNION ALL
            SELECT 'drupal'::text
            FROM drupal_installs
            WHERE domain_id = $1 AND path = '/' AND status = 'active'
            UNION ALL
            SELECT 'prestashop'::text
            FROM prestashop_installs
            WHERE domain_id = $1 AND path = '/' AND status = 'active'
            UNION ALL
            SELECT 'bagisto'::text
            FROM bagisto_installs
            WHERE domain_id = $1 AND path = '/' AND status = 'active'
        ) AS active_installs
        WHERE framework <> $2
        LIMIT 1
        "#,
    )
    .bind(domain_id)
    .bind(requested)
    .fetch_optional(db)
    .await?;

    if let Some(framework) = conflict {
        return Err(AppError::Conflict(format!(
            "A {framework} installation is active on this domain at '/'. Remove it before installing {requested}."
        )));
    }
    Ok(())
}
