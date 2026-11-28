//! Laravel installation models.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A Laravel installation tracked in the panel DB.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct LaravelInstall {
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

/// Request body for installing Laravel.
#[derive(Debug, Deserialize)]
pub struct InstallLaravelRequest {
    /// Install path (default: "/").
    #[serde(default = "default_path")]
    pub path: String,
}

fn default_path() -> String {
    "/".to_owned()
}

/// Request body for running an artisan command.
#[derive(Debug, Deserialize)]
pub struct ArtisanCommandRequest {
    pub command: String,
}

/// Response for artisan command output.
#[derive(Debug, Serialize)]
pub struct ArtisanCommandResponse {
    pub output: String,
}
