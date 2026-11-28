//! WordPress installation models.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A WordPress installation tracked in the panel DB.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct WordPressInstall {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub path: Option<String>,
    pub version: Option<String>,
    pub admin_user: Option<String>,
    pub admin_email: Option<String>,
    pub table_prefix: Option<String>,
    pub auto_update: Option<bool>,
    pub nginx_cache_enabled: Option<bool>,
    pub status: Option<String>,
    pub db_name: Option<String>,
    pub db_user: Option<String>,
    pub installed_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The install this one was cloned from (WP Toolkit).
    pub source_install_id: Option<Uuid>,
    /// Cloned with search engines discouraged (staging copy).
    pub is_staging: bool,
    /// Last background job (clone, copy_data, backup, restore, update).
    pub job_kind: Option<String>,
    pub job_status: Option<String>,
    pub job_message: Option<String>,
    pub job_started_at: Option<DateTime<Utc>>,
    pub job_finished_at: Option<DateTime<Utc>>,
}

/// Request body for installing WordPress.
#[derive(Debug, Deserialize)]
pub struct InstallWordPressRequest {
    /// Site title.
    pub title: String,
    /// WP admin username.
    pub admin_user: String,
    /// WP admin password.
    pub admin_password: String,
    /// WP admin email.
    pub admin_email: String,
    /// Install sub-path (default: "/").
    #[serde(default = "default_path")]
    pub path: String,
    /// Table prefix (default: "wp_").
    #[serde(default = "default_table_prefix")]
    pub table_prefix: String,
}

fn default_path() -> String {
    "/".to_owned()
}

fn default_table_prefix() -> String {
    "wp_".to_owned()
}
