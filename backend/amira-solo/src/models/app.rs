//! Node.js, Python, and Binary application deployment models.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// An application deployment tracked in the panel DB.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct App {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub name: String,
    pub app_type: String,
    pub runtime_version: Option<String>,
    pub entry_point: Option<String>,
    pub port: Option<i32>,
    pub env_vars: Option<serde_json::Value>,
    pub status: Option<String>,
    pub startup_mode: Option<String>,
    pub git_repo_url: Option<String>,
    pub git_branch: Option<String>,
    pub deploy_on_push: Option<bool>,
    #[serde(skip_serializing)]
    pub webhook_secret: Option<String>,
    pub build_command: Option<String>,
    pub deploy_command: Option<String>,
    pub args: Option<String>,
    pub health_check_path: Option<String>,
    /// `pm2` or `systemd` (see services::apps::Runner); NULL = detect.
    pub runner: Option<String>,
    /// The PM2 process name or the systemd unit name.
    pub process_name: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// Request body for creating a new app.
#[derive(Debug, Deserialize)]
pub struct CreateAppRequest {
    pub name: String,
    pub app_type: String,
    #[serde(default)]
    pub runtime_version: Option<String>,
    #[serde(default)]
    pub entry_point: Option<String>,
    #[serde(default)]
    pub env_vars: Option<serde_json::Value>,
    #[serde(default)]
    pub startup_mode: Option<String>,
    #[serde(default)]
    pub args: Option<String>,
}

/// Request body for updating an existing app.
#[derive(Debug, Deserialize)]
pub struct UpdateAppRequest {
    #[serde(default)]
    pub entry_point: Option<String>,
    #[serde(default)]
    pub env_vars: Option<serde_json::Value>,
    #[serde(default)]
    pub startup_mode: Option<String>,
    #[serde(default)]
    pub runtime_version: Option<String>,
    #[serde(default)]
    pub git_repo_url: Option<String>,
    #[serde(default)]
    pub git_branch: Option<String>,
    #[serde(default)]
    pub deploy_on_push: Option<bool>,
    #[serde(default)]
    pub build_command: Option<String>,
    #[serde(default)]
    pub deploy_command: Option<String>,
    #[serde(default)]
    pub args: Option<String>,
    #[serde(default)]
    pub health_check_path: Option<String>,
}
