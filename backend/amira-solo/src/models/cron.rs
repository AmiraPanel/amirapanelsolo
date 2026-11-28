use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A scheduled cron job managed by the panel.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct CronJob {
    pub id: Uuid,
    pub account_id: Uuid,
    pub schedule: String,
    pub command: String,
    pub is_enabled: bool,
    pub last_run: Option<DateTime<Utc>>,
    pub next_run: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
    /// Origin of this cron job: 'wordpress', 'laravel', 'drupal', 'prestashop',
    /// 'bagisto', 'manual', or NULL for legacy/MCP-created jobs.
    pub source: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request body for creating a cron job.
#[derive(Debug, Deserialize)]
pub struct CreateCronJobRequest {
    pub schedule: String,
    pub command: String,
    /// Optional source tag for auto-created cron jobs.
    #[serde(default)]
    pub source: Option<String>,
}

/// Request body for updating a cron job.
#[derive(Debug, Deserialize)]
pub struct UpdateCronJobRequest {
    pub schedule: Option<String>,
    pub command: Option<String>,
    pub is_enabled: Option<bool>,
}
