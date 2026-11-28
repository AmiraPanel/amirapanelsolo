//! Cache management model types.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Per-domain cache settings stored in the database.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DomainCacheSettings {
    pub id: Uuid,
    pub domain_id: Uuid,
    pub account_id: Uuid,
    pub cache_enabled: bool,
    pub private_cache_enabled: bool,
    pub expire_in_seconds: i32,
    pub private_expire_seconds: i32,
    pub max_cache_obj_size: i32,
    pub no_cache_urls: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request body for updating domain cache settings.
#[derive(Debug, Deserialize)]
pub struct UpdateCacheSettingsRequest {
    pub cache_enabled: Option<bool>,
    pub private_cache_enabled: Option<bool>,
    pub expire_in_seconds: Option<i32>,
    pub private_expire_seconds: Option<i32>,
    pub max_cache_obj_size: Option<i32>,
    pub no_cache_urls: Option<Vec<String>>,
}

/// Server-wide cache statistics (admin endpoint).
#[derive(Debug, Serialize)]
pub struct ServerCacheStats {
    pub total_size_bytes: u64,
    pub total_files: u64,
    pub public_cache_enabled: bool,
    pub private_cache_enabled: bool,
}

/// Per-domain cache usage info.
#[derive(Debug, Serialize)]
pub struct DomainCacheUsage {
    pub domain_id: Uuid,
    pub domain: String,
    pub size_bytes: u64,
}

/// Per-account cache usage with domain breakdown.
#[derive(Debug, Serialize)]
pub struct AccountCacheUsage {
    pub account_id: Uuid,
    pub username: String,
    pub total_size_bytes: u64,
    pub domains: Vec<DomainCacheUsage>,
}

/// Request body for toggling global cache.
#[derive(Debug, Deserialize)]
pub struct GlobalCacheToggleRequest {
    pub enable_public: Option<bool>,
    pub enable_private: Option<bool>,
}

/// Response for domain cache info (settings + stats).
#[derive(Debug, Serialize)]
pub struct DomainCacheInfo {
    pub settings: DomainCacheSettings,
    pub size_bytes: u64,
}
