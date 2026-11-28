//! Custom error page management service.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::error_page::{CreateErrorPageRequest, CustomErrorPage, UpdateErrorPageRequest};
use crate::services::{nginx_includes, web_rules};

const VALID_CODES: &[i32] = &[400, 401, 403, 404, 500, 502, 503];

/// List error pages for a domain.
pub async fn list_error_pages(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<CustomErrorPage>, AppError> {
    let pages = sqlx::query_as::<_, CustomErrorPage>(
        "SELECT * FROM custom_error_pages WHERE domain_id = $1 AND account_id = $2 ORDER BY error_code",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(pages)
}

/// Get an error page by ID.
pub async fn get_error_page(
    db: &PgPool,
    id: Uuid,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<CustomErrorPage, AppError> {
    sqlx::query_as::<_, CustomErrorPage>(
        "SELECT * FROM custom_error_pages WHERE id = $1 AND domain_id = $2 AND account_id = $3",
    )
    .bind(id)
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Create an error page.
pub async fn create_error_page(
    db: &PgPool,
    account_id: Uuid,
    domain_id: Uuid,
    req: &CreateErrorPageRequest,
) -> Result<CustomErrorPage, AppError> {
    if !VALID_CODES.contains(&req.error_code) {
        return Err(AppError::Validation(format!(
            "Invalid error code. Must be one of: {:?}",
            VALID_CODES
        )));
    }
    let page_path = web_rules::normalize_error_page_path(&req.page_path)?;

    let page = sqlx::query_as::<_, CustomErrorPage>(
        r#"INSERT INTO custom_error_pages (account_id, domain_id, error_code, page_path)
           SELECT $1, $2, $3, $4
           FROM domains WHERE id = $2 AND account_id = $1
           RETURNING *"#,
    )
    .bind(account_id)
    .bind(domain_id)
    .bind(req.error_code)
    .bind(page_path)
    .fetch_optional(db)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(dbe) if dbe.constraint() == Some("idx_error_pages_unique") => {
            AppError::Conflict(format!(
                "A custom page for error {} already exists",
                req.error_code
            ))
        }
        _ => AppError::Database(e),
    })?
    .ok_or(AppError::NotFound)?;

    Ok(page)
}

/// Update an error page.
pub async fn update_error_page(
    db: &PgPool,
    id: Uuid,
    domain_id: Uuid,
    account_id: Uuid,
    req: &UpdateErrorPageRequest,
) -> Result<CustomErrorPage, AppError> {
    let existing = get_error_page(db, id, domain_id, account_id).await?;
    let page_path = web_rules::normalize_error_page_path(
        req.page_path.as_deref().unwrap_or(&existing.page_path),
    )?;
    let is_active = req.is_active.unwrap_or(existing.is_active);

    let page = sqlx::query_as::<_, CustomErrorPage>(
        r#"UPDATE custom_error_pages
           SET page_path = $1, is_active = $2, updated_at = NOW()
           WHERE id = $3 AND domain_id = $4 AND account_id = $5
           RETURNING *"#,
    )
    .bind(page_path)
    .bind(is_active)
    .bind(id)
    .bind(domain_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(page)
}

/// Delete an error page.
pub async fn delete_error_page(
    db: &PgPool,
    id: Uuid,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<(), AppError> {
    let result = sqlx::query(
        "DELETE FROM custom_error_pages WHERE id = $1 AND domain_id = $2 AND account_id = $3",
    )
    .bind(id)
    .bind(domain_id)
    .bind(account_id)
    .execute(db)
    .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Sync error pages to an Nginx include snippet.
pub async fn sync_error_pages(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    paths: &PathsConfig,
    domain_name: &str,
) -> Result<(), AppError> {
    let pages = sqlx::query_as::<_, CustomErrorPage>(
        "SELECT * FROM custom_error_pages WHERE domain_id = $1 AND account_id = $2 AND is_active = TRUE ORDER BY error_code",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_all(db)
    .await?;

    if pages.is_empty() {
        nginx_includes::remove_include(paths, domain_name, "error-pages").await?;
        return Ok(());
    }

    nginx_includes::write_error_pages(paths, domain_name, &nginx_error_pages(&pages)?).await?;
    Ok(())
}

/// The (code, page) list `error-pages.conf` is made from, for the active
/// rows (also the switch's check: webserver::foreign).
pub fn nginx_error_pages(pages: &[CustomErrorPage]) -> Result<Vec<(u16, String)>, AppError> {
    pages
        .iter()
        .map(|p| {
            web_rules::normalize_error_page_path(&p.page_path)
                .map(|path| (p.error_code as u16, path))
        })
        .collect()
}
