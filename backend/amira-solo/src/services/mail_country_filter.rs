//! CRUD for country-based email blocking via Rspamd multimap.

use crate::error::AppError;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct CountryFilter {
    pub id: Uuid,
    pub country_code: String,
    pub country_name: String,
    pub filter_type: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateCountryFilter {
    pub country_code: String,
    pub country_name: String,
}

#[derive(Debug, Serialize)]
pub struct CountryCode {
    pub code: String,
    pub name: String,
}

pub async fn list_filters(db: &PgPool) -> Result<Vec<CountryFilter>, AppError> {
    let filters = sqlx::query_as::<_, CountryFilter>(
        "SELECT id, country_code, country_name, filter_type, created_at FROM email_country_filters ORDER BY created_at DESC",
    )
    .fetch_all(db)
    .await
    .map_err(AppError::Database)?;
    Ok(filters)
}

pub async fn create_filter(
    db: &PgPool,
    input: &CreateCountryFilter,
) -> Result<CountryFilter, AppError> {
    // Validate country_code: exactly 2 uppercase ASCII letters
    if input.country_code.len() != 2 || !input.country_code.chars().all(|c| c.is_ascii_uppercase())
    {
        return Err(AppError::Validation(format!(
            "Invalid country code '{}': must be exactly 2 uppercase ASCII letters (A-Z)",
            input.country_code
        )));
    }

    let filter = sqlx::query_as::<_, CountryFilter>(
        "INSERT INTO email_country_filters (country_code, country_name, filter_type)
         VALUES ($1, $2, 'block')
         RETURNING id, country_code, country_name, filter_type, created_at",
    )
    .bind(&input.country_code)
    .bind(&input.country_name)
    .fetch_one(db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) if dbe.constraint().is_some() => {
            AppError::Conflict(format!(
                "Country '{}' already has a block filter",
                input.country_code
            ))
        }
        other => AppError::Database(other),
    })?;

    rebuild_maps(db).await?;
    Ok(filter)
}

pub async fn delete_filter(db: &PgPool, id: Uuid) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM email_country_filters WHERE id = $1")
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

/// Rebuild the Rspamd country blocklist map from DB, then delegate
/// multimap.conf writing and Rspamd reload to the shared helper.
async fn rebuild_maps(db: &PgPool) -> Result<(), AppError> {
    super::mail_filter_shared::rebuild_multimap_and_reload(db).await
}

/// Return a static list of common ISO 3166-1 alpha-2 country codes with names.
pub fn get_country_codes() -> Vec<CountryCode> {
    let entries: &[(&str, &str)] = &[
        ("AF", "Afghanistan"),
        ("AL", "Albania"),
        ("AR", "Argentina"),
        ("BD", "Bangladesh"),
        ("BR", "Brazil"),
        ("CN", "China"),
        ("CU", "Cuba"),
        ("DE", "Germany"),
        ("EG", "Egypt"),
        ("FR", "France"),
        ("GB", "United Kingdom"),
        ("HK", "Hong Kong"),
        ("ID", "Indonesia"),
        ("IN", "India"),
        ("IQ", "Iraq"),
        ("IR", "Iran"),
        ("JP", "Japan"),
        ("KR", "South Korea"),
        ("KP", "North Korea"),
        ("NG", "Nigeria"),
        ("PH", "Philippines"),
        ("PK", "Pakistan"),
        ("RO", "Romania"),
        ("RU", "Russia"),
        ("SA", "Saudi Arabia"),
        ("SY", "Syria"),
        ("TH", "Thailand"),
        ("TR", "Turkey"),
        ("UA", "Ukraine"),
        ("US", "United States"),
        ("VN", "Vietnam"),
        ("ZA", "South Africa"),
    ];

    entries
        .iter()
        .map(|(code, name)| CountryCode {
            code: (*code).to_owned(),
            name: (*name).to_owned(),
        })
        .collect()
}
