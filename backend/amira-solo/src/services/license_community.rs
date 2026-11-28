//! Edition status for the Community build.
//!
//! The Community edition (GNU AGPLv3) has no license client: nothing phones
//! home and no license key is accepted. Solo Full is a separate build that
//! carries the license client and the paid modules. This module keeps the
//! same names the rest of the code uses (`LicenseLimits`, `LicenseStatus`,
//! `free_limits`, `get_license_status`) so the shared code needs no edition
//! checks of its own.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::error::AppError;

/// Where to get Solo Full.
pub const UPGRADE_URL: &str = "https://amirapanel.com/pricing";

/// Same shape as Solo Full's license limits, so the panel UI reads one format.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LicenseLimits {
    #[serde(default)]
    pub max_accounts: i32,
    #[serde(default)]
    pub max_domains: i32,
    #[serde(default)]
    pub allow_email_marketing: bool,
    #[serde(default)]
    pub allow_docker: bool,
    #[serde(default)]
    pub allow_git_deploy: bool,
    #[serde(default)]
    pub allow_whitelabel: bool,
    #[serde(default)]
    pub allow_clustering: bool,
    #[serde(default)]
    pub support_level: String,
    #[serde(default)]
    pub backup_retention_days: i32,
    #[serde(default)]
    pub product_type: String,
    #[serde(default)]
    pub allow_advanced_deploy: bool,
    #[serde(default)]
    pub allow_remote_backups: bool,
    #[serde(default)]
    pub allow_advanced_security: bool,
    #[serde(default)]
    pub max_mcp_tools: i32,
}

/// The edition status `GET /admin/license` returns.
#[derive(Debug, Clone, Serialize)]
pub struct LicenseStatus {
    pub license_key: String,
    pub status: String,
    pub product: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub updates_until: Option<DateTime<Utc>>,
    pub last_validated: Option<DateTime<Utc>>,
    pub limits: LicenseLimits,
    pub is_licensed: bool,
    /// Always `"community"` in this build.
    pub edition: String,
    pub upgrade_url: String,
}

/// What the Community build includes. There are no domain or account limits;
/// the Full-only features are simply not compiled in. `max_mcp_tools` 0 means
/// no cap: every tool in the build is available.
#[must_use]
pub fn free_limits() -> LicenseLimits {
    LicenseLimits {
        max_accounts: 0,
        max_domains: 0,
        allow_email_marketing: false,
        allow_docker: true,
        allow_git_deploy: true,
        allow_whitelabel: false,
        allow_clustering: false,
        support_level: "community".to_owned(),
        backup_retention_days: 0,
        product_type: "solo-community".to_owned(),
        allow_advanced_deploy: false,
        allow_remote_backups: false,
        allow_advanced_security: false,
        max_mcp_tools: 0,
    }
}

/// The Community edition status. Never fails and never contacts anything.
pub async fn get_license_status(_db: &PgPool) -> Result<LicenseStatus, AppError> {
    Ok(LicenseStatus {
        license_key: String::new(),
        status: "community".to_owned(),
        product: "Amira Solo Community".to_owned(),
        expires_at: None,
        updates_until: None,
        last_validated: None,
        limits: free_limits(),
        is_licensed: false,
        edition: "community".to_owned(),
        upgrade_url: UPGRADE_URL.to_owned(),
    })
}
