use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A DNS record managed by the panel.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DnsRecord {
    pub id: Uuid,
    pub domain_id: Option<Uuid>,
    pub record_type: String,
    pub name: String,
    pub content: String,
    pub ttl: Option<i32>,
    pub priority: Option<i32>,
    pub cf_record_id: Option<String>,
    pub cf_proxied: bool,
    pub server_zone: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// Request body for creating a DNS record.
#[derive(Debug, Deserialize)]
pub struct CreateDnsRecordRequest {
    pub record_type: String,
    pub name: String,
    pub content: String,
    pub ttl: Option<i32>,
    pub priority: Option<i32>,
    pub cf_proxied: Option<bool>,
}

/// Request body for updating a DNS record.
#[derive(Debug, Deserialize)]
pub struct UpdateDnsRecordRequest {
    pub content: Option<String>,
    pub ttl: Option<i32>,
    pub priority: Option<i32>,
    pub cf_proxied: Option<bool>,
}
