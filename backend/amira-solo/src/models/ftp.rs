use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// An FTP virtual user account.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct FtpAccount {
    pub id: Uuid,
    pub account_id: Uuid,
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: Option<String>,
    pub home_directory: String,
    pub quota_mb: i32,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request body for creating an FTP account.
#[derive(Debug, Deserialize)]
pub struct CreateFtpAccountRequest {
    pub username: String,
    pub password: String,
    /// Optional subdirectory relative to user home. Defaults to user home root.
    #[serde(default)]
    pub directory: Option<String>,
    #[serde(default)]
    pub quota_mb: Option<i32>,
}

/// Request body for updating an FTP account.
#[derive(Debug, Deserialize)]
pub struct UpdateFtpAccountRequest {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub directory: Option<String>,
    #[serde(default)]
    pub quota_mb: Option<i32>,
    #[serde(default)]
    pub is_active: Option<bool>,
}
