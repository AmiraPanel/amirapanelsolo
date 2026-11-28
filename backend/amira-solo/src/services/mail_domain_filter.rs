//! CRUD for email domain block/allow lists, synced to Rspamd multimap files.

use std::sync::LazyLock;

use crate::error::AppError;
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

/// Pre-compiled domain validation regex.
static DOMAIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(DOMAIN_REGEX).expect("valid domain regex"));

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct DomainFilter {
    pub id: Uuid,
    pub domain: String,
    pub filter_type: String,
    pub notes: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateDomainFilter {
    pub domain: String,
    pub filter_type: String,
    pub notes: Option<String>,
}

const DOMAIN_REGEX: &str = r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$";
pub async fn list_filters(db: &PgPool) -> Result<Vec<DomainFilter>, AppError> {
    let filters = sqlx::query_as::<_, DomainFilter>(
        "SELECT id, domain, filter_type, notes, created_at FROM email_domain_filters ORDER BY created_at DESC",
    )
    .fetch_all(db)
    .await
    .map_err(AppError::Database)?;
    Ok(filters)
}

pub async fn create_filter(
    db: &PgPool,
    input: &CreateDomainFilter,
) -> Result<DomainFilter, AppError> {
    // Validate domain
    if !DOMAIN_RE.is_match(&input.domain) {
        return Err(AppError::Validation(format!(
            "Invalid domain: {}",
            input.domain
        )));
    }
    if input.filter_type != "block" && input.filter_type != "allow" {
        return Err(AppError::Validation(
            "filter_type must be 'block' or 'allow'".into(),
        ));
    }

    let filter = sqlx::query_as::<_, DomainFilter>(
        "INSERT INTO email_domain_filters (domain, filter_type, notes)
         VALUES ($1, $2, $3)
         RETURNING id, domain, filter_type, notes, created_at",
    )
    .bind(&input.domain)
    .bind(&input.filter_type)
    .bind(&input.notes)
    .fetch_one(db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) if dbe.constraint().is_some() => {
            AppError::Conflict(format!(
                "Domain '{}' already has a '{}' filter",
                input.domain, input.filter_type
            ))
        }
        other => AppError::Database(other),
    })?;

    rebuild_maps(db).await?;
    Ok(filter)
}

pub async fn delete_filter(db: &PgPool, id: Uuid) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM email_domain_filters WHERE id = $1")
        .bind(id)
        .execute(db)
        .await
        .map_err(AppError::Database)?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    rebuild_maps(db).await?;
    Ok(())
}

/// Rebuild Rspamd domain map files from DB, then delegate multimap.conf
/// writing and Rspamd reload to the shared helper.
async fn rebuild_maps(db: &PgPool) -> Result<(), AppError> {
    super::mail_filter_shared::rebuild_multimap_and_reload(db).await
}
