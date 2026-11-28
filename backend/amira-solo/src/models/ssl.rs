use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A stored SSL certificate record.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct SslCertificate {
    pub id: Uuid,
    pub domain_id: Uuid,
    pub issuer: String,
    pub subject: String,
    pub subject_alt_names: Option<Vec<String>>,
    #[serde(skip_serializing)]
    pub cert_path: String,
    #[serde(skip_serializing)]
    pub key_path: String,
    pub valid_from: Option<DateTime<Utc>>,
    pub valid_until: DateTime<Utc>,
    pub auto_renew: Option<bool>,
    pub created_at: Option<DateTime<Utc>>,
}

/// SSL status response for a domain.
#[derive(Debug, Serialize)]
pub struct SslStatus {
    pub ssl_enabled: bool,
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub valid_from: Option<DateTime<Utc>>,
    pub valid_until: Option<DateTime<Utc>>,
    pub auto_renew: bool,
    pub days_until_expiry: Option<i64>,
}

/// Request body for requesting a Let's Encrypt certificate.
#[derive(Debug, Deserialize)]
pub struct RequestCertRequest {
    pub auto_renew: Option<bool>,
}

/// Request body for uploading a custom certificate.
#[derive(Debug, Deserialize)]
pub struct UploadCertRequest {
    pub certificate: String,
    pub private_key: String,
    pub ca_bundle: Option<String>,
}

/// SSL dashboard entry (admin view).
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct SslDashboardEntry {
    pub domain_id: Uuid,
    pub domain: String,
    pub issuer: Option<String>,
    pub valid_until: Option<DateTime<Utc>>,
    pub auto_renew: Option<bool>,
    pub days_until_expiry: Option<i32>,
}
