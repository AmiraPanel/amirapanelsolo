use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// An SSH public key.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SshKey {
    pub id: Uuid,
    pub account_id: Uuid,
    pub name: String,
    pub public_key: String,
    pub fingerprint: String,
    pub key_type: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateSshKeyRequest {
    pub name: String,
    pub public_key: String,
}
