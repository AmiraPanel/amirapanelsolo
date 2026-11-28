use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A stored API key (hash only — the raw key is never persisted).
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct ApiKey {
    pub id: Uuid,
    pub account_id: Uuid,
    pub name: String,
    #[serde(skip_serializing)]
    pub key_hash: String,
    pub key_prefix: String,
    pub permissions: serde_json::Value,
    pub last_used_at: Option<DateTime<Utc>>,
    pub last_used_ip: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub is_revoked: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Returned once on creation — includes the raw key.
#[derive(Debug, Serialize)]
pub struct ApiKeyCreated {
    #[serde(flatten)]
    pub key: ApiKey,
    pub raw_key: String,
}

/// Request body for creating an API key.
#[derive(Debug, Deserialize)]
pub struct CreateApiKeyRequest {
    pub name: String,
    /// Scopes the key grants (`["read"]`, `["deploy"]`, `["manage"]`,
    /// `["admin"]` or `["*"]`). Required: a request that leaves it out is
    /// refused rather than silently given full access.
    #[serde(default)]
    pub permissions: Option<serde_json::Value>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Request body for updating an API key.
#[derive(Debug, Deserialize)]
pub struct UpdateApiKeyRequest {
    pub name: Option<String>,
    pub permissions: Option<serde_json::Value>,
    pub expires_at: Option<DateTime<Utc>>,
}
