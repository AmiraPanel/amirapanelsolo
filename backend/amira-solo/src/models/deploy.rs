//! Git deploy event models.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A deploy event record from the `deploy_events` table.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DeployEvent {
    pub id: Uuid,
    pub app_id: Uuid,
    pub trigger: String,
    pub commit_hash: Option<String>,
    pub commit_message: Option<String>,
    pub status: String,
    pub log: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Request to set up git deploy on an app.
#[derive(Debug, Deserialize)]
pub struct SetupGitDeployRequest {
    pub git_repo_url: String,
    #[serde(default = "default_branch")]
    pub git_branch: String,
    #[serde(default)]
    pub deploy_on_push: bool,
    pub build_command: Option<String>,
    pub deploy_command: Option<String>,
}

fn default_branch() -> String {
    "main".to_owned()
}

/// Request to manually trigger a deploy.
#[derive(Debug, Deserialize)]
pub struct ManualDeployRequest {
    pub commit_hash: Option<String>,
}

/// Information about the webhook URL for the user to configure.
#[derive(Debug, Serialize)]
pub struct WebhookInfo {
    /// Signature-authenticated endpoint (no secret in the path). This is what
    /// the user pastes into the provider's "Payload URL".
    pub webhook_url: String,
    /// Secret-in-path endpoint, kept working for webhooks configured before
    /// signature verification existed and for providers that cannot sign.
    pub legacy_webhook_url: String,
    /// Where the secret goes on the provider side, and what the panel checks.
    pub webhook_instructions: String,
    pub webhook_secret: String,
    pub git_repo_url: String,
    pub git_branch: String,
    pub deploy_on_push: bool,
    pub build_command: Option<String>,
    pub deploy_command: Option<String>,
}
