//! Drupal installation models.

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

/// A Drupal installation tracked in the panel DB.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DrupalInstall {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub path: Option<String>,
    pub version: Option<String>,
    pub status: Option<String>,
    pub db_name: Option<String>,
    pub db_user: Option<String>,
    pub installed_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
