//! Docker container models and request/response types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A Docker container managed by the panel.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DockerContainer {
    pub id: Uuid,
    pub account_id: Uuid,
    pub name: String,
    pub image: String,
    pub tag: String,
    pub container_id: Option<String>,
    pub status: Option<String>,
    pub port: Option<i32>,
    pub container_port: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub cpu_limit_pct: Option<i32>,
    pub env_vars: Option<serde_json::Value>,
    pub volumes: Option<serde_json::Value>,
    pub network_name: Option<String>,
    pub restart_policy: Option<String>,
    /// Opt-in: run the container without the tenant `--user` pin.
    ///
    /// Only ever true for image-based containers with no bind mounts (see
    /// `services::docker::enforce_run_as_root_no_binds`).
    pub run_as_root: bool,
    // Dockerfile build fields
    pub source_type: Option<String>,
    pub credential_id: Option<Uuid>,
    pub git_repo_url: Option<String>,
    pub git_branch: Option<String>,
    pub dockerfile_path: Option<String>,
    pub build_context: Option<String>,
    pub deploy_on_push: Option<bool>,
    #[serde(skip_serializing)]
    pub webhook_secret: Option<String>,
    pub last_build_log: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// Request body for creating a Docker container (image-based).
#[derive(Debug, Deserialize)]
pub struct CreateDockerContainerRequest {
    pub name: String,
    pub image: String,
    #[serde(default = "default_tag")]
    pub tag: String,
    pub container_port: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub cpu_limit_pct: Option<i32>,
    #[serde(default)]
    pub env_vars: Option<serde_json::Value>,
    #[serde(default)]
    pub volumes: Option<serde_json::Value>,
    #[serde(default = "default_restart")]
    pub restart_policy: String,
    /// Run the container as root (no `--user` pin) with a minimal capability
    /// set. Required by official images such as nginx/mysql/postgres/redis that
    /// need root during startup. Mutually exclusive with bind mounts.
    #[serde(default)]
    pub run_as_root: bool,
}

fn default_tag() -> String {
    "latest".to_owned()
}

fn default_restart() -> String {
    "unless-stopped".to_owned()
}

fn default_branch() -> String {
    "main".to_owned()
}

fn default_dockerfile_path() -> String {
    "Dockerfile".to_owned()
}

fn default_build_context() -> String {
    ".".to_owned()
}

/// Request body for creating a Dockerfile-based Docker container.
#[derive(Debug, Deserialize)]
pub struct CreateDockerfileContainerRequest {
    pub name: String,
    pub git_repo_url: String,
    #[serde(default = "default_branch")]
    pub git_branch: String,
    #[serde(default = "default_dockerfile_path")]
    pub dockerfile_path: String,
    #[serde(default = "default_build_context")]
    pub build_context: String,
    pub credential_id: Option<Uuid>,
    #[serde(default)]
    pub deploy_on_push: bool,
    pub container_port: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub cpu_limit_pct: Option<i32>,
    #[serde(default)]
    pub env_vars: Option<serde_json::Value>,
    #[serde(default)]
    pub volumes: Option<serde_json::Value>,
    #[serde(default = "default_restart")]
    pub restart_policy: String,
}

/// Request body for updating a Docker container.
#[derive(Debug, Deserialize)]
pub struct UpdateDockerContainerRequest {
    pub container_port: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub cpu_limit_pct: Option<i32>,
    pub env_vars: Option<serde_json::Value>,
    pub restart_policy: Option<String>,
}

/// Live stats from a running Docker container.
#[derive(Debug, Serialize)]
pub struct DockerContainerStats {
    pub cpu_pct: f64,
    pub memory_usage_mb: f64,
    pub memory_limit_mb: f64,
    pub network_rx_bytes: i64,
    pub network_tx_bytes: i64,
}

/// A Docker **named volume** owned by an account.
///
/// Named volumes are namespaced `amira_<system user>_<name>`
/// (`services::docker::namespace_volume`) and outlive the container that
/// created them, so the UI needs a way to see and reclaim orphans.
#[derive(Debug, Clone, Serialize)]
pub struct DockerVolume {
    /// Full, namespaced Docker volume name.
    pub name: String,
    /// The tenant-facing name (namespace prefix stripped).
    pub short_name: String,
    /// Whether any non-deleted container still mounts it.
    pub in_use: bool,
    /// Names of the panel containers that mount it.
    pub used_by: Vec<String>,
}

/// A Docker deploy event record.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DockerDeployEvent {
    pub id: Uuid,
    pub container_id: Uuid,
    pub trigger: String,
    pub commit_hash: Option<String>,
    pub commit_message: Option<String>,
    pub status: String,
    pub log: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Webhook info for a Dockerfile container.
#[derive(Debug, Serialize)]
pub struct DockerWebhookInfo {
    /// Secret-less URL; the provider must sign deliveries with `webhook_secret`.
    pub webhook_url: String,
    /// Old form with the secret embedded in the path (unsigned providers only).
    pub legacy_webhook_url: String,
    pub webhook_instructions: String,
    pub webhook_secret: String,
    pub git_repo_url: String,
    pub git_branch: String,
    pub deploy_on_push: bool,
}

/// Request to toggle deploy-on-push for a Dockerfile container.
#[derive(Debug, Deserialize)]
pub struct SetupDockerGitDeployRequest {
    pub deploy_on_push: bool,
}
