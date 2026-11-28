use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// An email account managed by the panel.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct EmailAccount {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub email: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub quota_mb: Option<i32>,
    pub used_mb: Option<i32>,
    pub is_active: Option<bool>,
    pub catchall: Option<bool>,
    pub autoresponder_enabled: Option<bool>,
    pub autoresponder_subject: Option<String>,
    pub autoresponder_body: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// An email forwarder.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct EmailForwarder {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub source_email: String,
    pub destination_email: String,
    pub created_at: Option<DateTime<Utc>>,
}

/// A DKIM signing key for a domain.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DkimKey {
    pub id: Uuid,
    pub domain_id: Uuid,
    pub selector: String,
    pub public_key: String,
    pub dns_record: String,
    pub created_at: Option<DateTime<Utc>>,
}

/// Request body for creating an email account.
#[derive(Deserialize)]
pub struct CreateEmailAccountRequest {
    pub email: String,
    pub password: String,
    pub quota_mb: Option<i32>,
}

/// Request body for updating an email account.
#[derive(Deserialize)]
pub struct UpdateEmailAccountRequest {
    pub password: Option<String>,
    pub quota_mb: Option<i32>,
    pub is_active: Option<bool>,
    pub catchall: Option<bool>,
    pub autoresponder_enabled: Option<bool>,
    pub autoresponder_subject: Option<String>,
    pub autoresponder_body: Option<String>,
}

/// Request body for creating a forwarder.
#[derive(Debug, Deserialize)]
pub struct CreateForwarderRequest {
    pub source_email: String,
    pub destination_email: String,
}
