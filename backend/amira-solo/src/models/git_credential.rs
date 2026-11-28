//! Git credential models for Docker Dockerfile builds.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A git credential stored in the database (token is encrypted).
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct GitCredential {
    pub id: Uuid,
    pub account_id: Uuid,
    pub name: String,
    pub provider: String,
    pub username: Option<String>,
    /// Encrypted PAT -- never exposed via API.
    #[serde(skip_serializing)]
    pub token_encrypted: String,
    pub is_verified: bool,
    pub last_test_at: Option<DateTime<Utc>>,
    pub last_test_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// The only Git host the token is sent to (NULL: bound on first use).
    pub host: Option<String>,
}

/// API response view -- excludes the encrypted token.
#[derive(Debug, Clone, Serialize)]
pub struct GitCredentialView {
    pub id: Uuid,
    pub account_id: Uuid,
    pub name: String,
    pub provider: String,
    pub username: Option<String>,
    pub is_verified: bool,
    pub last_test_at: Option<DateTime<Utc>>,
    pub last_test_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub host: Option<String>,
}

impl From<GitCredential> for GitCredentialView {
    fn from(c: GitCredential) -> Self {
        Self {
            id: c.id,
            account_id: c.account_id,
            name: c.name,
            provider: c.provider,
            username: c.username,
            is_verified: c.is_verified,
            last_test_at: c.last_test_at,
            last_test_error: c.last_test_error,
            created_at: c.created_at,
            updated_at: c.updated_at,
            host: c.host,
        }
    }
}

/// Request body for creating a git credential.
#[derive(Debug, Deserialize)]
pub struct CreateGitCredentialRequest {
    pub name: String,
    pub provider: String,
    pub username: Option<String>,
    pub token: String,
    /// Git host the token belongs to (e.g. git.example.com). Default: the
    /// provider's (github.com, gitlab.com), else the first repository used.
    #[serde(default)]
    pub host: Option<String>,
}

/// Request body for updating a git credential.
#[derive(Debug, Deserialize)]
pub struct UpdateGitCredentialRequest {
    pub name: Option<String>,
    pub username: Option<String>,
    pub token: Option<String>,
}
