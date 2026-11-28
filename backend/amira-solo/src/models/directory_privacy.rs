use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A password-protected directory.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct DirectoryPrivacy {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub directory_path: String,
    pub realm_name: String,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A user allowed to access a protected directory.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct DirectoryPrivacyUser {
    pub id: Uuid,
    pub directory_privacy_id: Uuid,
    pub username: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateDirectoryPrivacyRequest {
    pub directory_path: String,
    #[serde(default = "default_realm")]
    pub realm_name: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateDirectoryPrivacyRequest {
    #[serde(default)]
    pub realm_name: Option<String>,
    #[serde(default)]
    pub is_active: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct AddDirectoryUserRequest {
    pub username: String,
    pub password: String,
}

fn default_realm() -> String {
    "Restricted Area".to_owned()
}
