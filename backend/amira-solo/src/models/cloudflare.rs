use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

/// Cloudflare configuration for a domain.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DomainCfConfig {
    pub id: Uuid,
    pub domain_id: Uuid,
    pub account_id: Uuid,
    pub cf_api_token_encrypted: String,
    pub cf_zone_id: String,
    pub cf_zone_name: String,
    pub enabled: bool,
    pub proxy_default: bool,
    pub token_source: String,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_sync_error: Option<String>,
    pub sync_status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// API response for Cloudflare config (token hidden).
#[derive(Debug, Serialize)]
pub struct DomainCfConfigResponse {
    pub id: Uuid,
    pub domain_id: Uuid,
    pub cf_zone_id: String,
    pub cf_zone_name: String,
    pub cf_token_set: bool,
    pub enabled: bool,
    pub proxy_default: bool,
    pub token_source: String,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_sync_error: Option<String>,
    pub sync_status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<DomainCfConfig> for DomainCfConfigResponse {
    fn from(c: DomainCfConfig) -> Self {
        Self {
            id: c.id,
            domain_id: c.domain_id,
            cf_zone_id: c.cf_zone_id,
            cf_zone_name: c.cf_zone_name,
            cf_token_set: !c.cf_api_token_encrypted.is_empty(),
            enabled: c.enabled,
            proxy_default: c.proxy_default,
            token_source: c.token_source,
            last_sync_at: c.last_sync_at,
            last_sync_error: c.last_sync_error,
            sync_status: c.sync_status,
            created_at: c.created_at,
            updated_at: c.updated_at,
        }
    }
}

// ── Global Cloudflare config (admin-level, Solo) ─────────────────────────

/// Global Cloudflare configuration (DB row).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GlobalCfConfig {
    pub id: Uuid,
    pub singleton: bool,
    pub cf_api_token_encrypted: String,
    pub cf_account_id: Option<String>,
    pub enabled: bool,
    pub proxy_default: bool,
    pub auto_setup_on_create: bool,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub verification_status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// API response for global Cloudflare config (token hidden).
#[derive(Debug, Serialize)]
pub struct GlobalCfConfigResponse {
    pub id: Uuid,
    pub cf_token_set: bool,
    pub cf_account_id: Option<String>,
    pub enabled: bool,
    pub proxy_default: bool,
    pub auto_setup_on_create: bool,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub verification_status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<GlobalCfConfig> for GlobalCfConfigResponse {
    fn from(c: GlobalCfConfig) -> Self {
        Self {
            id: c.id,
            cf_token_set: !c.cf_api_token_encrypted.is_empty(),
            cf_account_id: c.cf_account_id,
            enabled: c.enabled,
            proxy_default: c.proxy_default,
            auto_setup_on_create: c.auto_setup_on_create,
            last_verified_at: c.last_verified_at,
            verification_status: c.verification_status,
            created_at: c.created_at,
            updated_at: c.updated_at,
        }
    }
}

/// Request to set the global Cloudflare API token.
#[derive(Deserialize)]
pub struct SetGlobalCfTokenRequest {
    pub cf_api_token: String,
    pub proxy_default: Option<bool>,
    pub auto_setup_on_create: Option<bool>,
}

impl fmt::Debug for SetGlobalCfTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetGlobalCfTokenRequest")
            .field("cf_api_token", &"[REDACTED]")
            .field("proxy_default", &self.proxy_default)
            .field("auto_setup_on_create", &self.auto_setup_on_create)
            .finish()
    }
}

/// Request to update global Cloudflare settings (no token change).
#[derive(Debug, Deserialize)]
pub struct UpdateGlobalCfRequest {
    pub enabled: Option<bool>,
    pub proxy_default: Option<bool>,
    pub auto_setup_on_create: Option<bool>,
}

/// Request to set up Cloudflare for a domain.
#[derive(Deserialize)]
pub struct SetupCloudflareRequest {
    pub cf_api_token: String,
}

impl fmt::Debug for SetupCloudflareRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupCloudflareRequest")
            .field("cf_api_token", &"[REDACTED]")
            .finish()
    }
}

/// Request to update Cloudflare settings.
#[derive(Debug, Deserialize)]
pub struct UpdateCloudflareRequest {
    pub enabled: Option<bool>,
    pub proxy_default: Option<bool>,
}

/// DDNS configuration (single row).
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DdnsConfig {
    pub id: Uuid,
    pub enabled: bool,
    pub check_interval: i32,
    pub last_known_ipv4: Option<String>,
    pub last_check_at: Option<DateTime<Utc>>,
    pub last_change_at: Option<DateTime<Utc>>,
    pub provider: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request to update DDNS configuration.
#[derive(Debug, Deserialize)]
pub struct UpdateDdnsRequest {
    pub enabled: Option<bool>,
    pub check_interval: Option<i32>,
    pub provider: Option<String>,
}

// ── Cloudflare API response types ────────────────────────────────────────

/// Generic Cloudflare API response wrapper.
#[derive(Debug, Deserialize)]
pub struct CfApiResponse<T> {
    pub success: bool,
    pub errors: Vec<CfApiError>,
    pub result: Option<T>,
}

/// Cloudflare API error.
#[derive(Debug, Clone, Deserialize)]
pub struct CfApiError {
    pub code: i64,
    pub message: String,
}

/// Cloudflare zone.
#[derive(Debug, Deserialize)]
pub struct CfZone {
    pub id: String,
    pub name: String,
    pub status: String,
}

/// Cloudflare DNS record.
#[derive(Debug, Clone, Deserialize)]
pub struct CfDnsRecord {
    pub id: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub content: String,
    pub ttl: u32,
    pub proxied: bool,
    pub priority: Option<u16>,
}

/// Payload for creating a Cloudflare DNS record.
#[derive(Debug, Serialize)]
pub struct CfCreateRecord {
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub content: String,
    pub ttl: u32,
    pub proxied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
}

/// Payload for changing a Cloudflare DNS record with `PATCH`: every field
/// left `None` keeps Cloudflare's current value. `proxied: None` is how a
/// content-only edit keeps the proxy status the owner set in Cloudflare.
#[derive(Debug, Default, Serialize)]
pub struct CfPatchRecord {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub record_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxied: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
}

/// Cloudflare token verification result.
#[derive(Debug, Deserialize)]
pub struct CfTokenVerifyResult {
    pub id: String,
    pub status: String,
}

/// Cloudflare zone list result (paginated).
#[derive(Debug, Deserialize)]
pub struct CfResultInfo {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub total_count: Option<u32>,
}

/// Payload to create a Cloudflare zone.
#[derive(Debug, Serialize)]
pub struct CfCreateZoneRequest {
    pub name: String,
    pub account: CfAccountRef,
}

/// Cloudflare account reference for zone creation.
#[derive(Debug, Serialize)]
pub struct CfAccountRef {
    pub id: String,
}

/// Cloudflare account from GET /accounts.
#[derive(Debug, Deserialize)]
pub struct CfAccount {
    pub id: String,
    pub name: String,
}

/// Resolved Cloudflare credentials for a domain.
#[derive(Debug)]
pub struct ResolvedCfCredentials {
    pub token: String,
    pub zone_id: String,
    pub zone_name: String,
    pub proxy_default: bool,
}
