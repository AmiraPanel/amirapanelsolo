use std::sync::Arc;

use sqlx::PgPool;
use tokio::sync::{RwLock, Semaphore};

use crate::config::Config;
use crate::mcp::session::McpSessionStore;
use crate::middleware::rate_limit::RateLimiter;
use crate::services::license::LicenseLimits;
use crate::services::settings::CachedHostname;

/// Shared application state, wrapped in `Arc` before being passed to the router.
///
/// Solo differences from Pro:
/// - No `templates: Arc<Handlebars>` — Nginx configs use `format!()` strings
/// - No `admin_ip_whitelist` — Solo user IS the admin
#[derive(Clone)]
pub struct AppState {
    /// PostgreSQL connection pool.
    pub db: PgPool,
    /// Panel configuration.
    pub config: Config,
    /// HTTP client for PowerDNS API calls.
    pub http_client: reqwest::Client,
    /// Limits concurrent ClamAV scans to prevent resource exhaustion.
    pub scan_semaphore: Arc<Semaphore>,
    /// Limits concurrent GoAccess report generation.
    pub goaccess_semaphore: Arc<Semaphore>,
    /// Limits concurrent Docker Dockerfile builds.
    pub docker_build_semaphore: Arc<Semaphore>,
    /// IP-based rate limiter shared across all requests.
    pub rate_limiter: RateLimiter,
    /// Cached panel hostname (refreshed from DB every 60s).
    pub cached_hostname: Arc<RwLock<CachedHostname>>,
    /// MCP session store for Streamable HTTP transport.
    pub mcp_sessions: Arc<McpSessionStore>,
    /// Cached license limits (refreshed on startup and every 24h).
    pub cached_license_limits: Arc<RwLock<LicenseLimits>>,
    /// Built-in webmail runtime; `None` when `[webmail]` is not configured.
    pub webmail: Option<Arc<crate::services::webmail::Webmail>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("db", &"PgPool { .. }")
            .field("config", &self.config)
            .field("http_client", &"reqwest::Client { .. }")
            .field("scan_semaphore", &self.scan_semaphore)
            .field("goaccess_semaphore", &self.goaccess_semaphore)
            .field("docker_build_semaphore", &self.docker_build_semaphore)
            .field("rate_limiter", &"RateLimiter { .. }")
            .field("cached_hostname", &"RwLock<CachedHostname> { .. }")
            .field("mcp_sessions", &"McpSessionStore { .. }")
            .field("cached_license_limits", &"RwLock<LicenseLimits> { .. }")
            .field("webmail", &self.webmail)
            .finish()
    }
}
