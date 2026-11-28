//! First-run setup wizard endpoints for Amira Solo.
//!
//! Provides a guided workflow that walks the admin through initial panel
//! configuration: hostname, DNS provider, nameservers/Cloudflare, SSL/ACME
//! email, SMTP relay, and the first hosting plan.
//!
//! ## Public endpoints (no auth)
//!
//! - `GET /api/v1/setup/status` -- returns `{ completed: bool }`.
//!
//! ## Admin-only endpoints
//!
//! - `GET /api/v1/setup/defaults` -- hostname and admin email to prefill.
//! - `POST /api/v1/setup/steps/hostname`
//! - `POST /api/v1/setup/steps/dns-provider`
//! - `POST /api/v1/setup/steps/nameservers`
//! - `POST /api/v1/setup/steps/cloudflare`
//! - `POST /api/v1/setup/steps/ssl`
//! - `POST /api/v1/setup/steps/smtp`
//! - `POST /api/v1/setup/steps/plan`
//! - `POST /api/v1/setup/steps/mcp`
//! - `POST /api/v1/setup/steps/sync-dns`
//! - `POST /api/v1/setup/steps/provision-ssl`
//! - `POST /api/v1/setup/complete`

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use std::fmt;
use std::path::{Component, Path};
use std::sync::Arc;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::services::acme_dns_check;
use crate::models::api_key::CreateApiKeyRequest;
use crate::models::cloudflare::SetGlobalCfTokenRequest;
use crate::models::plan::CreatePlanRequest;
use crate::services::{api_keys, cloudflare_setup, crypto, dns, letsencrypt, plans};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Route builders
// ---------------------------------------------------------------------------

/// Public setup routes (no auth required).
pub fn public_routes() -> Router<Arc<AppState>> {
    Router::new().route("/status", get(get_status))
}

/// Admin-protected setup routes.
pub fn protected_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/defaults", get(get_defaults))
        .route("/steps/hostname", post(step_hostname))
        .route("/steps/dns-provider", post(step_dns_provider))
        .route("/steps/nameservers", post(step_nameservers))
        .route("/steps/cloudflare", post(step_cloudflare))
        .route("/steps/ssl", post(step_ssl))
        .route("/steps/smtp", post(step_smtp))
        .route("/steps/plan", post(step_plan))
        .route("/steps/mcp", post(step_mcp))
        .route("/steps/sync-dns", post(step_sync_dns))
        .route("/steps/provision-ssl", post(step_provision_ssl))
        .route("/complete", post(complete))
}

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct HostnameRequest {
    hostname: String,
    #[serde(default)]
    admin_email: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DnsProviderRequest {
    dns_provider: String,
}

#[derive(Deserialize)]
struct CloudflareTokenRequest {
    cf_api_token: String,
    #[serde(default)]
    proxy_default: Option<bool>,
    #[serde(default)]
    auto_setup_on_create: Option<bool>,
}

impl fmt::Debug for CloudflareTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareTokenRequest")
            .field("cf_api_token", &"[REDACTED]")
            .field("proxy_default", &self.proxy_default)
            .field("auto_setup_on_create", &self.auto_setup_on_create)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct NameserversRequest {
    ns1: String,
    ns2: String,
}

#[derive(Debug, Deserialize)]
struct SslRequest {
    email: String,
}

#[derive(Deserialize)]
struct SmtpRequest {
    #[serde(default)]
    smtp_host: String,
    #[serde(default)]
    smtp_port: Option<i32>,
    #[serde(default)]
    smtp_user: String,
    #[serde(default)]
    smtp_pass: String,
}

impl fmt::Debug for SmtpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpRequest")
            .field("smtp_host", &self.smtp_host)
            .field("smtp_port", &self.smtp_port)
            .field("smtp_user", &self.smtp_user)
            .field("smtp_pass", &"[REDACTED]")
            .finish()
    }
}

/// Request body for the plan creation step.
#[derive(Debug, Deserialize)]
struct SetupPlanRequest {
    name: String,
    #[serde(default = "default_disk")]
    disk_mb: i32,
    #[serde(default = "default_bandwidth")]
    bandwidth_mb: i32,
    #[serde(default = "default_domains")]
    domains: i32,
    #[serde(default = "default_email_accounts")]
    email_accounts: i32,
    #[serde(default = "default_databases")]
    databases: i32,
}

fn default_disk() -> i32 {
    10240
}
fn default_bandwidth() -> i32 {
    102_400
}
fn default_domains() -> i32 {
    5
}
fn default_email_accounts() -> i32 {
    50
}
fn default_databases() -> i32 {
    5
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /api/v1/setup/status` -- check whether the first-run wizard has been
/// completed.
async fn get_status(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let completed = is_setup_completed(&state).await?;
    Ok(Json(serde_json::json!({ "completed": completed })))
}

/// A hostname worth suggesting: a DNS name, not an IP or the installer's
/// `<host>.example.com` placeholder.
fn suggestable_hostname(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host != "example.com"
        && !host.ends_with(".example.com")
}

/// `GET /api/v1/setup/defaults` -- what the wizard can prefill: the hostname
/// and admin email already known from an earlier run, the installer or the
/// admin account. Placeholders (IP addresses, example.com) are left out.
async fn get_defaults(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let settings: Vec<(String, String)> = sqlx::query_as(
        "SELECT key, value FROM panel_settings WHERE key IN ('hostname', 'acme_email')",
    )
    .fetch_all(&state.db)
    .await?;
    let setting = |k: &str| settings.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());

    let hostname = [
        setting("hostname"),
        state.config.dns.as_ref().and_then(|d| d.server_hostname.clone()),
    ]
    .into_iter()
    .flatten()
    .find(|h| suggestable_hostname(h))
    .unwrap_or_default();

    let admin_email = [
        setting("acme_email"),
        state.config.ssl.as_ref().and_then(|s| s.acme_contact_email.clone()),
        Some(admin.email.clone()),
    ]
    .into_iter()
    .flatten()
    .find(|e| letsencrypt::acme_contact_usable(e))
    .unwrap_or_default();

    Ok(Json(serde_json::json!({ "hostname": hostname, "admin_email": admin_email })))
}

/// `POST /api/v1/setup/steps/hostname` -- save the panel hostname.
async fn step_hostname(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<HostnameRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    ensure_setup_not_completed(&state).await?;

    let hostname = req.hostname.trim().to_lowercase();
    if hostname.is_empty() || hostname.len() > 253 {
        return Err(AppError::Validation(
            "hostname must be 1-253 characters".to_owned(),
        ));
    }

    // Basic hostname format validation.
    if !hostname
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::Validation(
            "hostname contains invalid characters".to_owned(),
        ));
    }

    // Validate individual labels.
    validate_hostname_labels(&hostname, "hostname")?;

    let old_hostname: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'hostname'")
        .fetch_optional(&state.db)
        .await?;
    upsert_setting(&state, "hostname", &hostname, "general").await?;
    // The web server answers on the new name at once, and a webmail address
    // derived from the old (installer-guessed) name follows it.
    crate::services::webserver::forget_derived_webmail(old_hostname.as_deref().unwrap_or(""), &hostname).await;
    name_panel_now(&state, &hostname).await;

    // Save admin email for SSL/ACME registration only.
    // Do NOT change the admin login email mid-session — that would invalidate
    // the current auth token and lock the user out of the setup wizard.
    if let Some(ref email) = req.admin_email {
        let email = email.trim().to_lowercase();
        if !email.is_empty() && email.contains('@') && email.contains('.') {
            upsert_setting(&state, "acme_email", &email, "ssl").await?;
        }
    }

    // Seed the infrastructure DNS zone. The zone is the hostname's PARENT
    // (panel.example.com -> example.com), not the hostname itself — see
    // dns::infrastructure_zone_for. The nameservers are normally chosen in a
    // later step, which (re)seeds the zone with them; on a re-run they are
    // already known here.
    if let Some(dns_config) = state.config.dns.as_ref() {
        let ns = saved_nameservers(&state).await;
        let ns = if ns.is_empty() { dns_config.nameservers.clone() } else { ns };
        let zone = dns::infrastructure_zone_for(&hostname, &ns);
        if let Err(e) = dns::create_infrastructure_zone_with_ns(
            &state.db,
            dns_config,
            &state.http_client,
            &zone,
            &ns,
        )
        .await
        {
            tracing::error!(error = %e, zone = %zone, "Failed to create infrastructure DNS zone");
        }
    }

    update_setup_step(&state, 1).await?;

    Ok(Json(serde_json::json!({ "success": true, "step": 1 })))
}

/// Nameservers already saved by the wizard (`nameserver_1`, `nameserver_2`).
async fn saved_nameservers(state: &Arc<AppState>) -> Vec<String> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT value FROM panel_settings WHERE key IN ('nameserver_1','nameserver_2') AND value <> '' ORDER BY key",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    rows.into_iter().map(|(v,)| v).collect()
}

/// `POST /api/v1/setup/steps/dns-provider` -- choose DNS management mode.
async fn step_dns_provider(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<DnsProviderRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    ensure_setup_not_completed(&state).await?;

    let provider = req.dns_provider.trim().to_lowercase();
    if provider != "self_managed" && provider != "cloudflare" {
        return Err(AppError::Validation(
            "dns_provider must be 'self_managed' or 'cloudflare'".to_owned(),
        ));
    }

    upsert_setting(&state, "dns_provider", &provider, "dns").await?;
    update_setup_step(&state, 2).await?;

    Ok(Json(serde_json::json!({ "success": true, "step": 2 })))
}

/// `POST /api/v1/setup/steps/nameservers` -- save NS1 and NS2.
async fn step_nameservers(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<NameserversRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    ensure_setup_not_completed(&state).await?;

    let ns1 = req.ns1.trim().to_lowercase();
    let ns2 = req.ns2.trim().to_lowercase();

    if ns1.is_empty() || ns2.is_empty() {
        return Err(AppError::Validation(
            "both ns1 and ns2 are required".to_owned(),
        ));
    }

    if ns1.len() > 253 || ns2.len() > 253 {
        return Err(AppError::Validation(
            "nameserver hostnames must be at most 253 characters".to_owned(),
        ));
    }

    // Validate nameserver format.
    validate_ns_format(&ns1, "ns1")?;
    validate_ns_format(&ns2, "ns2")?;

    let mut tx = state.db.begin().await?;

    upsert_setting_tx(&mut tx, "nameserver_1", &ns1, "general").await?;
    upsert_setting_tx(&mut tx, "nameserver_2", &ns2, "general").await?;

    tx.commit().await?;

    // Now that the nameservers are known, make sure the delegated zone exists
    // in PowerDNS with SOA/NS and in-zone glue for them (ns1/ns2 under the
    // same domain as the panel are the common self-hosted setup).
    if let Some(dns_config) = state.config.dns.as_ref() {
        let hostname = sqlx::query_scalar::<_, String>(
            "SELECT value FROM panel_settings WHERE key = 'hostname'",
        )
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
        if !hostname.is_empty() {
            let ns = vec![ns1.clone(), ns2.clone()];
            let zone = dns::infrastructure_zone_for(&hostname, &ns);
            if let Err(e) = dns::create_infrastructure_zone_with_ns(
                &state.db,
                dns_config,
                &state.http_client,
                &zone,
                &ns,
            )
            .await
            {
                tracing::error!(error = %e, zone = %zone, "Failed to seed infrastructure DNS zone with nameservers");
            }
        }
    }

    update_setup_step(&state, 3).await?;

    Ok(Json(serde_json::json!({ "success": true, "step": 3 })))
}

/// `POST /api/v1/setup/steps/cloudflare` -- set the global CF API token during
/// setup. Reuses the existing `cloudflare_setup::set_global_cf_token` service.
async fn step_cloudflare(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CloudflareTokenRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    ensure_setup_not_completed(&state).await?;

    let key = get_encryption_key(&state)?;

    let cf_req = SetGlobalCfTokenRequest {
        cf_api_token: req.cf_api_token,
        proxy_default: req.proxy_default,
        auto_setup_on_create: req.auto_setup_on_create,
    };

    cloudflare_setup::set_global_cf_token(&state.db, cf_req, &state.http_client, &key).await?;

    // Also persist the dns_provider choice.
    upsert_setting(&state, "dns_provider", "cloudflare", "dns").await?;
    update_setup_step(&state, 3).await?;

    Ok(Json(serde_json::json!({ "success": true, "step": 3 })))
}

/// `POST /api/v1/setup/steps/ssl` -- save the ACME email for Let's Encrypt.
async fn step_ssl(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SslRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    ensure_setup_not_completed(&state).await?;

    let email = req.email.trim().to_lowercase();
    if email.is_empty() || !email.contains('@') {
        return Err(AppError::Validation(
            "a valid email address is required".to_owned(),
        ));
    }

    upsert_setting(&state, "acme_email", &email, "ssl").await?;
    update_setup_step(&state, 4).await?;

    Ok(Json(serde_json::json!({ "success": true, "step": 4 })))
}

/// `POST /api/v1/setup/steps/smtp` -- save SMTP relay configuration.
async fn step_smtp(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SmtpRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    ensure_setup_not_completed(&state).await?;

    let host = req.smtp_host.trim().to_owned();
    let user = req.smtp_user.trim().to_owned();
    let pass = req.smtp_pass.trim().to_owned();
    let port = req.smtp_port.unwrap_or(587);

    // If everything is blank, skip saving -- local delivery only.
    let all_empty = host.is_empty() && user.is_empty() && pass.is_empty();

    if !all_empty {
        if host.is_empty() {
            return Err(AppError::Validation(
                "smtp_host is required when configuring SMTP relay".to_owned(),
            ));
        }
        if port < 1 || port > 65535 {
            return Err(AppError::Validation(
                "smtp_port must be between 1 and 65535".to_owned(),
            ));
        }

        // Encrypt the SMTP password before storing.
        let encrypted_pass = if !pass.is_empty() {
            let key = get_encryption_key(&state)?;
            crypto::encrypt_password(&pass, &key)?
        } else {
            String::new()
        };

        let mut tx = state.db.begin().await?;

        upsert_setting_tx(&mut tx, "smtp_host", &host, "email").await?;
        upsert_setting_tx(&mut tx, "smtp_port", &port.to_string(), "email").await?;
        upsert_setting_tx(&mut tx, "smtp_user", &user, "email").await?;
        upsert_setting_tx(&mut tx, "smtp_pass", &encrypted_pass, "email").await?;

        tx.commit().await?;
    }

    update_setup_step(&state, 5).await?;

    Ok(Json(serde_json::json!({ "success": true, "step": 5 })))
}

/// `POST /api/v1/setup/steps/plan` -- create the first hosting plan.
async fn step_plan(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SetupPlanRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    ensure_setup_not_completed(&state).await?;

    // Validate plan numerics.
    if req.disk_mb < 1 {
        return Err(AppError::Validation(
            "disk_mb must be at least 1".to_owned(),
        ));
    }
    if req.bandwidth_mb < 1 {
        return Err(AppError::Validation(
            "bandwidth_mb must be at least 1".to_owned(),
        ));
    }
    if req.domains < 1 {
        return Err(AppError::Validation(
            "domains must be at least 1".to_owned(),
        ));
    }
    if req.email_accounts < 0 {
        return Err(AppError::Validation(
            "email_accounts must be non-negative".to_owned(),
        ));
    }
    if req.databases < 0 {
        return Err(AppError::Validation(
            "databases must be non-negative".to_owned(),
        ));
    }

    let plan_req = CreatePlanRequest {
        name: req.name,
        disk_mb: req.disk_mb,
        bandwidth_mb: req.bandwidth_mb,
        max_domains: req.domains,
        max_email_accounts: req.email_accounts,
        max_databases: req.databases,
        // Use sensible defaults for fields not exposed in the wizard.
        max_mysql_connections: 15,
        cpu_limit_pct: 25,
        memory_limit_mb: 512,
        max_ftp_accounts: 5,
        allow_codeserver: false,
        allow_terminal: true,
        allow_nodejs: false,
        allow_python: false,
        is_active: true,
        plan_type: "hosting".to_owned(),
        max_accounts: None,
        max_total_disk_mb: None,
        max_total_bandwidth_mb: None,
        can_create_plans: false,
        max_custom_plans: None,
        owner_id: None,
        allow_docker: false,
        max_docker_containers: 0,
        docker_memory_limit_mb: 512,
        docker_cpu_limit_pct: 50,
        allow_email_marketing: false,
        max_marketing_lists: 3,
        max_marketing_subscribers: 1000,
        max_campaigns_per_month: 10,
        allow_binary_apps: true,
    };

    match plans::create_plan(&state.db, plan_req).await {
        Ok(plan) => {
            update_setup_step(&state, 6).await?;
            Ok(Json(serde_json::json!({
                "success": true,
                "step": 6,
                "plan_id": plan.id,
            })))
        }
        Err(ref e) if is_unique_violation(e) => {
            // Plan name already exists -- treat as idempotent success.
            update_setup_step(&state, 6).await?;
            Ok(Json(serde_json::json!({
                "success": true,
                "step": 6,
                "message": "Plan already exists",
            })))
        }
        Err(e) => Err(e),
    }
}

/// `POST /api/v1/setup/steps/mcp` -- generate an MCP API key and return
/// connection configuration.
async fn step_mcp(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    ensure_setup_not_completed(&state).await?;

    // Guard against duplicate key creation if step is replayed.
    let current_step: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'setup_step'")
            .fetch_optional(&state.db)
            .await?;
    if current_step.map_or(false, |(v,)| v.parse::<u8>().unwrap_or(0) >= 7) {
        return Err(AppError::Validation(
            "MCP step has already been completed".to_owned(),
        ));
    }

    let req = CreateApiKeyRequest {
        name: "MCP Setup Key".to_owned(),
        permissions: Some(serde_json::json!(["*"])),
        expires_at: None,
    };

    let created = api_keys::create_api_key(&state.db, admin.0.id, req).await?;

    // Read hostname from panel_settings.
    let hostname: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'hostname'")
            .fetch_optional(&state.db)
            .await?;
    let host = hostname
        .map(|(v,)| v)
        .unwrap_or_else(|| "your-server.com".to_owned());

    // Read panel port from settings (fallback port, default 3080).
    // Solo uses port 443 (Nginx) as the primary access port, so the
    // main MCP URL has no port suffix. The fallback URL includes the
    // panel port for direct access.
    let panel_port: u16 =
        sqlx::query_as::<_, (String,)>("SELECT value FROM panel_settings WHERE key = 'panel_port'")
            .fetch_optional(&state.db)
            .await?
            .and_then(|(v,)| v.parse().ok())
            .unwrap_or(3080);

    let (mcp_url, fallback_url) = build_mcp_urls(&host, panel_port);

    update_setup_step(&state, 7).await?;

    Ok(Json(serde_json::json!({
        "success": true,
        "step": 7,
        "api_key": created.raw_key,
        "mcp_url": mcp_url,
        "connector_url": mcp_url,
        "fallback_url": fallback_url,
        "hostname": host,
    })))
}

/// Build MCP endpoint URLs for Solo.
/// Solo uses Nginx on port 443 as the primary access port, so the main URL
/// has no port suffix. The fallback URL includes the panel port for direct access.
fn build_mcp_urls(hostname: &str, panel_port: u16) -> (String, String) {
    // Primary URL — port 443 (standard HTTPS, clean domain)
    let mcp_url = format!("https://{}/api/v1/mcp", hostname);
    // Fallback URL — panel port for direct access
    let fallback_url = format!("https://{}:{}/api/v1/mcp", hostname, panel_port);
    (mcp_url, fallback_url)
}

/// `POST /api/v1/setup/steps/sync-dns` -- sync infrastructure DNS records to
/// Cloudflare. No-op if the DNS provider is not Cloudflare.
async fn step_sync_dns(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    ensure_setup_not_completed(&state).await?;

    // Read dns_provider from panel_settings.
    let dns_provider: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'dns_provider'")
            .fetch_optional(&state.db)
            .await?;

    let provider = dns_provider.map(|(v,)| v).unwrap_or_default();

    if provider != "cloudflare" {
        tracing::info!(provider = %provider, "DNS provider is not Cloudflare, skipping sync");
        return Ok(Json(serde_json::json!({
            "success": true,
            "synced": 0,
            "errors": [],
            "message": "DNS sync skipped (not using Cloudflare)"
        })));
    }

    // Read hostname.
    let hostname: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'hostname'")
            .fetch_optional(&state.db)
            .await?;

    let hostname = hostname
        .map(|(v,)| v.trim().to_ascii_lowercase())
        .ok_or_else(|| AppError::Validation("hostname not configured yet".to_owned()))?;
    validate_panel_certificate_hostname(&hostname)?;

    let key = get_encryption_key(&state)?;

    let outcome = cloudflare_setup::sync_infrastructure_to_cloudflare(
        &state.db,
        &hostname,
        &state.http_client,
        &key,
    )
    .await?;

    Ok(Json(serde_json::json!({
        "success": true,
        "synced": outcome.synced,
        "errors": outcome.errors,
        "notes": outcome.notes,
    })))
}

/// `POST /api/v1/setup/steps/provision-ssl` -- provision an SSL certificate for
/// the panel hostname via Let's Encrypt.
async fn step_provision_ssl(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    ensure_setup_not_completed(&state).await?;

    // Read hostname from panel_settings.
    let hostname: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'hostname'")
            .fetch_optional(&state.db)
            .await?;

    let hostname = hostname
        .map(|(v,)| v)
        .ok_or_else(|| AppError::Validation("hostname not configured yet".to_owned()))?;
    // Before it goes into the temporary server block.
    validate_panel_certificate_hostname(&hostname)?;

    // Derive ACME email: try acme_email setting, then admin user's email, then admin@hostname.
    let acme_email: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'acme_email'")
            .fetch_optional(&state.db)
            .await?;

    let email = match acme_email.map(|(v,)| v).filter(|v| !v.is_empty()) {
        Some(e) => e,
        None => {
            // Fall back to admin user's email.
            let admin_email: Option<(String,)> = sqlx::query_as(
                "SELECT email FROM accounts WHERE role = 'admin' ORDER BY id LIMIT 1",
            )
            .fetch_optional(&state.db)
            .await?;
            admin_email
                .map(|(v,)| v)
                .unwrap_or_else(|| format!("admin@{hostname}"))
        }
    };

    let ssl_config = state
        .config
        .ssl
        .as_ref()
        .ok_or_else(|| AppError::Internal("SSL configuration not found".to_owned()))?;
    validate_nginx_path(&ssl_config.acme_challenge_dir, "ACME challenge directory")?;

    // Build an SslConfig with the email from panel_settings.
    let ssl_config_with_email = crate::config::SslConfig {
        acme_contact_email: Some(email.clone()),
        ..ssl_config.clone()
    };

    // Derive the apex domain for webmail subdomain cert.
    // e.g. hostname="panel.example.com" → apex="example.com" → webmail="webmail.example.com"
    // (MiraServe variant: the name webmail is served on there.)
    let (apex, _) = crate::services::dns::extract_apex_domain(&hostname);
    let webmail_domain = webmail_domain_for(&hostname).await;

    // Only order what can validate: the panel hostname must point here, and
    // webmail joins the certificate only once its own record does.
    let addrs = acme_dns_check::ServerAddrs::discover(state.config.dns.as_ref()).await;
    let host_check = acme_dns_check::check(&hostname, &addrs).await;
    if !host_check.can_validate() {
        tracing::info!(%hostname, ?host_check, "Panel hostname does not point here yet; no certificate requested");
        name_vhosts_without_certificate(&hostname, &ssl_config.acme_challenge_dir).await;
        return Ok(Json(serde_json::json!({
            "success": true,
            "ssl_issued": false,
            "message": format!(
                "No SSL certificate yet: {} You can do this later in Administration → Settings.",
                acme_dns_check::explain(&hostname, &host_check, &addrs)
            )
        })));
    }
    let webmail_ready = acme_dns_check::check(&webmail_domain, &addrs).await.can_validate();

    // Create a temporary port-80 server block for the panel hostname and webmail
    // so Let's Encrypt can reach the ACME challenge files via HTTP-01 validation.
    // Challenge tokens are written to acme_challenge_dir by letsencrypt.rs and
    // served via Nginx alias.
    let acme_vhost_path = "/etc/nginx/sites-available/amira-acme-setup.conf";
    let acme_link_path = "/etc/nginx/sites-enabled/amira-acme-setup.conf";

    let acme_challenge_dir = &ssl_config.acme_challenge_dir;
    let acme_vhost = format!(
        r#"# Temporary ACME challenge server block for setup
server {{
    listen 80;
    listen [::]:80;
    server_name {hostname} {webmail_domain};

    location /.well-known/acme-challenge/ {{
        alias {acme_challenge_dir}/;
    }}

    location / {{
        return 444;
    }}
}}
"#
    );

    if let Err(e) = install_temporary_acme_vhost(acme_vhost_path, acme_link_path, &acme_vhost).await
    {
        tracing::error!(error = %e, "Failed to install temporary ACME vhost");
        return Ok(Json(serde_json::json!({
            "success": true,
            "ssl_issued": false,
            "message": format!("SSL provisioning failed: could not create ACME server block: {e}")
        })));
    }

    // Issue certificate for the panel hostname, with webmail as a SAN when
    // its record is ready.
    let mut cert_domains = if webmail_ready {
        format!("{hostname},{webmail_domain}")
    } else {
        hostname.clone()
    };
    // MiraServe serves webmail on mail.<panel hostname> too: that name
    // joins the certificate once it points here.
    let mail_name = format!("mail.{hostname}");
    if crate::services::webserver::is_miraserve()
        && mail_name != webmail_domain
        && acme_dns_check::check(&mail_name, &addrs).await.can_validate()
    {
        cert_domains.push(',');
        cert_domains.push_str(&mail_name);
    }
    let cert_result =
        crate::services::letsencrypt::request_certificate(&cert_domains, &ssl_config_with_email)
            .await;

    // Clean up temporary ACME vhost regardless of outcome.
    remove_temporary_acme_vhost(acme_vhost_path, acme_link_path).await?;

    match cert_result {
        Ok(result) => {
            tracing::info!(
                hostname = %hostname,
                cert_path = %result.cert_path,
                "SSL certificate issued for panel hostname"
            );

            // Update the panel vhost to include the hostname in server_name
            // and switch from self-signed to the LE certificate.
            update_panel_vhost_for_hostname(
                &hostname,
                &result.cert_path,
                &result.key_path,
                &ssl_config.acme_challenge_dir,
            )
            .await?;

            // Reload Nginx so it picks up the new certificate + server_name.
            crate::services::nginx::reload_nginx().await?;

            // Best-effort: issue a certificate for mail.<apex> and deploy it
            // to Dovecot/Postfix so IMAP/SMTP clients don't see an untrusted
            // self-signed certificate. Deliberately NOT part of the panel
            // cert's SAN list and never fails the wizard — mail DNS may not
            // exist yet, in which case the SSL renewer retries later.
            let mail_domain = format!("mail.{apex}");
            let mail_result = if acme_dns_check::check(&mail_domain, &addrs).await.can_validate() {
                crate::services::letsencrypt::request_certificate(&mail_domain, &ssl_config_with_email)
                    .await
            } else {
                Err(crate::error::AppError::Validation(format!("{mail_domain} does not point at this server yet")))
            };
            match mail_result {
                Ok(mail_cert) => {
                    if let Err(e) = crate::services::mail_tls::deploy_mail_tls(
                        &mail_cert.cert_path,
                        &mail_cert.key_path,
                    )
                    .await
                    {
                        tracing::warn!(error = %e, "mail TLS deploy failed; Dovecot/Postfix keep their current certificate");
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, %mail_domain, "mail certificate not issued (DNS may not exist yet); the mail stack uses the panel host name certificate until it is provisioned");
                    // Fall back to the panel host name certificate just issued.
                    if let Err(e) = crate::services::mail_tls::ensure_mail_tls(
                        &ssl_config_with_email.cert_base_dir,
                        &hostname,
                        false,
                    )
                    .await
                    {
                        tracing::warn!(error = %e, "mail TLS fallback deploy failed; Dovecot/Postfix keep their current certificate");
                    }
                }
            }

            Ok(Json(serde_json::json!({
                "success": true,
                "ssl_issued": true,
                "message": format!(
                    "SSL certificate issued for {hostname}, valid until {}",
                    result.valid_until.format("%Y-%m-%d")
                )
            })))
        }
        Err(e) => {
            tracing::error!(error = %e, hostname = %hostname, "Failed to provision SSL for hostname");
            crate::services::nginx::reload_nginx().await?;
            name_vhosts_without_certificate(&hostname, &ssl_config.acme_challenge_dir).await;

            // Return success with ssl_issued=false so setup can continue.
            Ok(Json(serde_json::json!({
                "success": true,
                "ssl_issued": false,
                "message": format!("SSL provisioning failed: {e}. You can retry later from the admin panel.")
            })))
        }
    }
}

/// Without a Let's Encrypt certificate (the hostname does not point here
/// yet, or issuance failed — always the case behind NAT), still put the
/// panel hostname and `webmail.<apex>` in the panel and webmail server
/// blocks, with the certificate the panel has now (the installer's
/// self-signed one). Before, the webmail block kept the installer's name,
/// so webmail.<apex> — e.g. served through Cloudflare Tunnel — answered
/// with the panel's login page. A later certificate replaces this.
/// [`heal_webmail_vhost_name`] runs it at boot for servers set up before.
pub(crate) async fn name_vhosts_without_certificate(hostname: &str, acme_challenge_dir: &str) {
    let current = crate::services::nginx::sudo_read_config("/etc/nginx/sites-available/amira-solo-panel.conf")
        .await
        .unwrap_or_default();
    let path_of = |directive: &str| {
        current.lines().find_map(|l| {
            let rest = l.trim().strip_prefix(directive)?;
            rest.strip_prefix(|c: char| c.is_whitespace())?
                .trim()
                .strip_suffix(';')
                .map(|p| p.trim().to_owned())
        })
    };
    let cert = path_of("ssl_certificate").unwrap_or_else(|| "/opt/amira-solo/ssl/panel.crt".to_owned());
    let key = path_of("ssl_certificate_key").unwrap_or_else(|| "/opt/amira-solo/ssl/panel.key".to_owned());
    match update_panel_vhost_for_hostname(hostname, &cert, &key, acme_challenge_dir).await {
        Ok(()) => {
            if let Err(e) = crate::services::nginx::reload_nginx().await {
                tracing::warn!(error = %e, "nginx reload after naming the panel/webmail hosts failed");
            }
        }
        Err(e) => tracing::warn!(error = %e, %hostname, "panel/webmail server blocks not renamed"),
    }
}

/// `NAME=value` in the panel's own credentials file (0600, the panel
/// user's): the line replaced (or added), the file replaced by rename; a
/// link or anything but a regular file there is left alone.
async fn set_credential_line(path: &str, name: &str, value: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    if value.contains(['\n', '\r']) {
        return Err(std::io::Error::other("a value with a line break"));
    }
    let (path, name, value) = (path.to_owned(), name.to_owned(), value.to_owned());
    tokio::task::spawn_blocking(move || {
        let mut text = String::new();
        {
            use std::io::Read as _;
            let mut f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path)?;
            if !f.metadata()?.is_file() {
                return Err(std::io::Error::other("not a regular file"));
            }
            f.by_ref().take(1 << 20).read_to_string(&mut text)?;
        }
        let prefix = format!("{name}=");
        let mut found = false;
        let mut out: Vec<String> = text
            .lines()
            .map(|l| {
                if l.starts_with(&prefix) {
                    found = true;
                    format!("{prefix}{value}")
                } else {
                    l.to_owned()
                }
            })
            .collect();
        if !found {
            out.push(format!("{prefix}{value}"));
        }
        let tmp = format!("{path}.amira-new");
        let _ = std::fs::remove_file(&tmp);
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
            f.write_all((out.join("\n") + "\n").as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &path)
    })
    .await
    .map_err(std::io::Error::other)?
}

/// The panel (and webmail) answer on `hostname` now: the certificate the
/// panel has for that name when there is one, else the one it serves with
/// (MiraServe keeps a real certificate of the same name).
pub(crate) async fn name_panel_now(state: &Arc<AppState>, hostname: &str) {
    if validate_panel_certificate_hostname(hostname).is_err() {
        return;
    }
    let acme_dir = state.config.ssl.as_ref().map_or("/opt/amira-solo/acme-challenges", |s| s.acme_challenge_dir.as_str());
    let base = state.config.ssl.as_ref().map_or("/opt/amira-solo/ssl/certs", |s| s.cert_base_dir.as_str());
    let (cert, key) = (format!("{base}/{hostname}/fullchain.pem"), format!("{base}/{hostname}/privkey.pem"));
    if tokio::fs::metadata(&cert).await.is_ok() && tokio::fs::metadata(&key).await.is_ok() {
        match update_panel_vhost_for_hostname(hostname, &cert, &key, acme_dir).await {
            Ok(()) => {
                if let Err(e) = crate::services::nginx::reload_nginx().await {
                    tracing::warn!(error = %e, "web server reload after naming the panel failed");
                }
            }
            Err(e) => tracing::warn!(error = %e, %hostname, "the panel was not named on the web server"),
        }
    } else {
        name_vhosts_without_certificate(hostname, acme_dir).await;
    }
}

/// Boot: a finished setup whose webmail server block does not carry
/// `webmail.<apex>` (set up behind NAT before 1.7.2) gets its names.
pub async fn heal_webmail_vhost_name(db: sqlx::PgPool, acme_challenge_dir: String) {
    let hostname: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'hostname' AND value <> ''")
            .fetch_optional(&db)
            .await
            .ok()
            .flatten();
    let Some((hostname,)) = hostname else { return };
    if validate_panel_certificate_hostname(&hostname).is_err() {
        return;
    }
    let (apex, _) = crate::services::dns::extract_apex_domain(&hostname);
    // MiraServe variant: there is no webmail vhost file to look at. The
    // panel's record gets the hostname and `webmail.<domain>` (a certificate
    // the panel already has is kept).
    if crate::services::webserver::is_miraserve() {
        name_vhosts_without_certificate(&hostname, &acme_challenge_dir).await;
        return;
    }
    let webmail = crate::services::nginx::sudo_read_config("/etc/nginx/sites-available/webmail.conf")
        .await
        .unwrap_or_default();
    if webmail.is_empty() || webmail.contains(&format!("server_name webmail.{apex};")) {
        return;
    }
    tracing::info!(%hostname, "webmail server block still has the installer's name; renaming");
    name_vhosts_without_certificate(&hostname, &acme_challenge_dir).await;
}

/// Update the panel Nginx vhost to add the hostname to `server_name` and
/// replace the self-signed certificate with the Let's Encrypt certificate.
/// Also creates the port-443 vhost for MCP access and the HTTP redirect vhost.
pub(crate) fn validate_panel_certificate_hostname(hostname: &str) -> Result<(), AppError> {
    if hostname.len() > 253
        || hostname.starts_with('.')
        || hostname.ends_with('.')
        || !hostname.contains('.')
        || hostname.chars().any(char::is_control)
    {
        return Err(AppError::Validation(
            "panel hostname is not a valid DNS name".to_owned(),
        ));
    }
    if !hostname.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return Err(AppError::Validation(
            "panel hostname is not a valid DNS name".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_nginx_path(value: &str, label: &str) -> Result<(), AppError> {
    let path = Path::new(value);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
    {
        return Err(AppError::Validation(format!(
            "{label} is not safe for Nginx configuration"
        )));
    }
    Ok(())
}

fn render_panel_tls_vhost(
    content: &str,
    hostname: &str,
    cert_path: &str,
    key_path: &str,
) -> Result<String, AppError> {
    const TLS_HEADER_MARKER: &str = "# AMIRA MANAGED TLS SECURITY HEADERS";
    let already_has_headers = content.contains(TLS_HEADER_MARKER);
    let mut found_server_name = false;
    let mut found_certificate = false;
    let mut found_key = false;
    let mut inserted_headers = already_has_headers;
    let mut rendered = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        let indent = &line[..line.len() - line.trim_start().len()];
        if let Some(names) = trimmed.strip_prefix("server_name ") {
            let names = names.strip_suffix(';').ok_or_else(|| {
                AppError::Conflict("panel Nginx server_name directive is malformed".to_owned())
            })?;
            found_server_name = true;
            // The new name first; the addresses, `_` and localhost stay; an
            // older hostname goes.
            let mut kept: Vec<&str> = vec![hostname];
            for name in names.split_whitespace() {
                let is_address = name.parse::<std::net::IpAddr>().is_ok() || (name.starts_with('[') && name.ends_with(']'));
                if name != hostname && (is_address || name == "_" || name == "localhost") {
                    kept.push(name);
                }
            }
            rendered.push(format!("{indent}server_name {};", kept.join(" ")));
        } else if trimmed.starts_with("ssl_certificate ") {
            found_certificate = true;
            rendered.push(format!("{indent}ssl_certificate     {cert_path};"));
        } else if trimmed.starts_with("ssl_certificate_key ") {
            found_key = true;
            rendered.push(format!("{indent}ssl_certificate_key {key_path};"));
        } else {
            rendered.push(line.to_owned());
        }

        if !inserted_headers && trimmed.starts_with("ssl_session_timeout ") {
            rendered.push(format!("{indent}{TLS_HEADER_MARKER}"));
            rendered.push(format!(
                "{indent}add_header Strict-Transport-Security \"max-age=31536000\" always;"
            ));
            rendered.push(format!(
                "{indent}add_header X-Content-Type-Options \"nosniff\" always;"
            ));
            rendered.push(format!(
                "{indent}add_header X-Frame-Options \"DENY\" always;"
            ));
            rendered.push(format!(
                "{indent}add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;"
            ));
            inserted_headers = true;
        }
    }

    if !found_server_name || !found_certificate || !found_key || !inserted_headers {
        return Err(AppError::Conflict(
            "panel Nginx vhost is missing required TLS directives".to_owned(),
        ));
    }
    Ok(format!("{}\n", rendered.join("\n")))
}

pub(crate) async fn install_temporary_acme_vhost(
    available_path: &str,
    enabled_path: &str,
    content: &str,
) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        // Nginx gets a temporary port-80 vhost. MiraServe answers the
        // challenge on any configured name (port 80 redirects to HTTPS, where
        // every site has the ACME route), so the names only need a site.
        let hosts: Vec<String> = content
            .lines()
            .filter_map(|l| l.trim().strip_prefix("server_name "))
            .flat_map(|names| names.trim_end_matches(';').split_whitespace().map(str::to_owned).collect::<Vec<_>>())
            .collect();
        crate::services::webserver::miraserve::set_acme_hosts(&hosts).await?;
        if let Err(error) = crate::services::nginx::reload_nginx().await {
            let _ = crate::services::webserver::miraserve::set_acme_hosts(&[]).await;
            return Err(error);
        }
        return Ok(());
    }
    validate_nginx_path(available_path, "temporary ACME vhost path")?;
    validate_nginx_path(enabled_path, "temporary ACME vhost link")?;
    crate::services::nginx::sudo_write_config(available_path, content).await?;

    let output = crate::sudo::Sudo::new()
        .args(["ln", "-sfn", "--", available_path, enabled_path])
        .output()
        .await
        .map_err(|error| AppError::SystemCommand(format!("enable ACME vhost: {error}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "enable ACME vhost failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    if let Err(error) = crate::services::nginx::reload_nginx().await {
        let cleanup = remove_temporary_acme_vhost(available_path, enabled_path).await;
        let _ = crate::services::nginx::reload_nginx().await;
        if let Err(cleanup_error) = cleanup {
            return Err(AppError::Internal(format!(
                "{error}; ACME vhost cleanup also failed: {cleanup_error}"
            )));
        }
        return Err(error);
    }
    Ok(())
}

pub(crate) async fn remove_temporary_acme_vhost(
    available_path: &str,
    enabled_path: &str,
) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        // Applied by the reload that follows in every caller.
        return crate::services::webserver::miraserve::set_acme_hosts(&[]).await;
    }
    validate_nginx_path(available_path, "temporary ACME vhost path")?;
    validate_nginx_path(enabled_path, "temporary ACME vhost link")?;
    let output = crate::sudo::Sudo::new()
        .args(["rm", "-f", "--", enabled_path, available_path])
        .output()
        .await
        .map_err(|error| AppError::SystemCommand(format!("remove ACME vhost: {error}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "remove ACME vhost failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// The name webmail answers on, which joins the panel's certificate as soon
/// as its DNS record points here.
///
/// Nginx: `webmail.<apex>`, as always. MiraServe variant: the name its
/// webmail block is written with ([`crate::services::webserver::webmail_host_for`]:
/// the `webmail_url` setting, else `webmail.<panel hostname>`), which is
/// another name than `webmail.<apex>` whenever the panel sits on a
/// sub-domain: the certificate must name the host webmail answers on.
pub(crate) async fn webmail_domain_for(hostname: &str) -> String {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::webmail_host_for(hostname).await;
    }
    let (apex, _) = crate::services::dns::extract_apex_domain(hostname);
    format!("webmail.{apex}")
}

pub async fn update_panel_vhost_for_hostname(
    hostname: &str,
    cert_path: &str,
    key_path: &str,
    acme_challenge_dir: &str,
) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        validate_panel_certificate_hostname(hostname)?;
        // `webmail.<panel hostname>`, or the name the owner set (webmail_url).
        // Not `webmail.<apex>` as on Nginx: for a panel on a sub-domain
        // (ms.example.com) the apex's webmail name belongs to another server.
        let webmail_domain = crate::services::webserver::webmail_host_for(hostname).await;
        return crate::services::webserver::miraserve::set_panel(hostname, cert_path, key_path, Some(&webmail_domain)).await;
    }
    validate_panel_certificate_hostname(hostname)?;
    validate_nginx_path(cert_path, "certificate path")?;
    validate_nginx_path(key_path, "private-key path")?;
    validate_nginx_path(acme_challenge_dir, "ACME challenge directory")?;

    let vhost_path = "/etc/nginx/sites-available/amira-solo-panel.conf";
    let content = crate::services::nginx::sudo_read_config(vhost_path).await?;
    let updated = render_panel_tls_vhost(&content, hostname, cert_path, key_path)?;
    crate::services::nginx::sudo_write_config(vhost_path, &updated).await?;

    // Also update panel HTTP redirect vhost to include hostname in server_name
    let http_vhost_path = "/etc/nginx/sites-available/amira-solo-panel-http.conf";
    let (apex, _) = crate::services::dns::extract_apex_domain(hostname);
    let http_vhost = format!(
        r#"# HTTP redirect + ACME renewal for panel hostname
server {{
    listen 80;
    listen [::]:80;
    server_name {hostname};

    location /.well-known/acme-challenge/ {{
        alias {acme_challenge_dir}/;
    }}

    location / {{
        return 301 https://{hostname}$request_uri;
    }}
}}
"#
    );
    crate::services::nginx::sudo_write_config(http_vhost_path, &http_vhost).await?;

    // The webmail server block (Amira Webmail, the panel binary behind
    // nginx) with the same certificate.
    let webmail_domain = format!("webmail.{apex}");
    let script_src = crate::services::webmail::vhost::installed_script_src().await;
    let webmail_vhost = crate::services::webmail::vhost::render(
        &webmail_domain,
        cert_path,
        key_path,
        acme_challenge_dir,
        &script_src,
    );
    crate::services::nginx::sudo_write_config(crate::services::webmail::vhost::VHOST_PATH, &webmail_vhost)
        .await?;

    // No separate 443 vhost needed — the main panel vhost (amira-solo-panel.conf)
    // already listens on both 443 and the fallback port, with OAuth routes included.
    // The update_panel_vhost_for_hostname() call above handles adding the hostname
    // and LE cert to the main vhost.

    // Clean up legacy separate 443 vhost if it exists from a previous version.
    let output = crate::sudo::Sudo::new()
        .args([
            "rm",
            "-f",
            "--",
            "/etc/nginx/sites-enabled/amira-solo-panel-443.conf",
            "/etc/nginx/sites-available/amira-solo-panel-443.conf",
        ])
        .output()
        .await
        .map_err(|error| AppError::SystemCommand(format!("remove legacy panel vhost: {error}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "remove legacy panel vhost failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    Ok(())
}

/// `POST /api/v1/setup/complete` -- mark the setup wizard as finished.
async fn complete(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Idempotent: the wizard retries this call when the first attempt is lost
    // (the SSL step reloads Nginx right before it, which can drop the next
    // request on the browser's existing connection). A repeat reports the
    // same result instead of "already completed".
    if !is_setup_completed(&state).await? {
        upsert_setting(&state, "setup_completed", "true", "setup").await?;
        update_setup_step(&state, 8).await?;

        // Now that setup is complete, set the admin login email and derive
        // URLs. Safe here because the user signs in again after setup. The
        // login becomes the address the operator entered in the wizard;
        // admin@<hostname> only when none usable was given.
        let settings: Vec<(String, String)> = sqlx::query_as(
            "SELECT key, value FROM panel_settings WHERE key IN ('hostname', 'acme_email')",
        )
        .fetch_all(&state.db)
        .await?;
        let setting = |k: &str| settings.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        if let Some(host) = setting("hostname") {
            let new_email = setting("acme_email")
                .filter(|e| letsencrypt::acme_contact_usable(e))
                .unwrap_or_else(|| format!("admin@{host}"));
            if new_email.contains('.') {
                let _ = sqlx::query(
                    "UPDATE accounts SET email = $1 WHERE role = 'admin' AND username = 'admin'",
                )
                .bind(&new_email)
                .execute(&state.db)
                .await;
                // The installer's record of the login follows.
                if let Err(e) = set_credential_line("/opt/amira-solo/config/.credentials", "PANEL_ADMIN_EMAIL", &new_email).await {
                    tracing::warn!(error = %e, "PANEL_ADMIN_EMAIL in .credentials not updated");
                }
            }

            // The web server answers on the final name (when the SSL step
            // did not run or did not name it).
            name_panel_now(&state, &host).await;
            // Auto-set webmail URL from hostname apex domain
            let (apex, _) = crate::services::dns::extract_apex_domain(&host);
            if crate::services::webserver::is_miraserve() {
                // The variant serves webmail on `webmail.<panel hostname>`
                // (or the name the owner set) and its certificate names
                // exactly that: keep it. Writing `webmail.<apex>` here made
                // the setting point at a name with no certificate.
                let _ = crate::services::webserver::webmail_host_for(&host).await;
            } else if !apex.is_empty() {
                let webmail_url = format!("https://webmail.{apex}");
                upsert_setting(&state, "webmail_url", &webmail_url, "general").await?;
            }
        }
    }

    let hostname: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'hostname'")
            .fetch_optional(&state.db)
            .await?;
    let login_email: Option<(String,)> = sqlx::query_as(
        "SELECT email FROM accounts WHERE role = 'admin' AND username = 'admin' LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await?;

    let host = hostname
        .map(|(v,)| v)
        .unwrap_or_else(|| "localhost".to_owned());

    // Solo primary access is port 443 (clean URL); panel_port is fallback only.
    let panel_url = format!("https://{}", host);

    Ok(Json(serde_json::json!({
        "completed": true,
        "hostname": host,
        "panel_url": panel_url,
        "login_email": login_email.map(|(e,)| e),
    })))
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Helper to get the encryption key from config.
fn get_encryption_key(state: &AppState) -> Result<[u8; 32], AppError> {
    let backup_config = state
        .config
        .backups
        .as_ref()
        .ok_or_else(|| AppError::Internal("backups section not configured".to_owned()))?;
    let enc_key = backup_config
        .encryption_key
        .as_ref()
        .ok_or_else(|| AppError::Internal("backups.encryption_key not configured".to_owned()))?;
    crypto::parse_encryption_key(enc_key)
}

/// Read the `setup_completed` flag from `panel_settings`.
async fn is_setup_completed(state: &Arc<AppState>) -> Result<bool, AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'setup_completed'")
            .fetch_optional(&state.db)
            .await?;

    Ok(row.map_or(false, |(v,)| v == "true"))
}

/// Guard that rejects requests once setup has been completed.
async fn ensure_setup_not_completed(state: &Arc<AppState>) -> Result<(), AppError> {
    if is_setup_completed(state).await? {
        return Err(AppError::Validation(
            "setup has already been completed".to_owned(),
        ));
    }
    Ok(())
}

/// Validate hostname/nameserver labels: no empty labels, no leading/trailing hyphens.
fn validate_hostname_labels(name: &str, field: &str) -> Result<(), AppError> {
    for label in name.split('.') {
        if label.is_empty() {
            return Err(AppError::Validation(format!(
                "{field} contains empty label"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(AppError::Validation(format!(
                "{field} labels must not start or end with a hyphen"
            )));
        }
    }
    Ok(())
}

/// Validate a nameserver hostname: valid characters + label rules.
fn validate_ns_format(ns: &str, field: &str) -> Result<(), AppError> {
    if !ns
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::Validation(format!(
            "{field} contains invalid characters"
        )));
    }
    validate_hostname_labels(ns, field)
}

/// Check whether an `AppError` wraps a Postgres unique-violation (23505).
fn is_unique_violation(err: &AppError) -> bool {
    matches!(
        err,
        AppError::Database(sqlx::Error::Database(db_err))
            if db_err.code().map_or(false, |c| c == "23505")
    )
}

/// Upsert a single setting using the pool directly.
async fn upsert_setting(
    state: &Arc<AppState>,
    key: &str,
    value: &str,
    category: &str,
) -> Result<(), AppError> {
    sqlx::query(
        r#"
        INSERT INTO panel_settings (key, value, category, updated_at)
        VALUES ($1, $2, $3, NOW())
        ON CONFLICT (key) DO UPDATE
            SET value = EXCLUDED.value,
                category = EXCLUDED.category,
                updated_at = NOW()
        "#,
    )
    .bind(key)
    .bind(value)
    .bind(category)
    .execute(&state.db)
    .await?;

    Ok(())
}

/// Upsert a single setting inside a transaction.
async fn upsert_setting_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: &str,
    value: &str,
    category: &str,
) -> Result<(), AppError> {
    sqlx::query(
        r#"
        INSERT INTO panel_settings (key, value, category, updated_at)
        VALUES ($1, $2, $3, NOW())
        ON CONFLICT (key) DO UPDATE
            SET value = EXCLUDED.value,
                category = EXCLUDED.category,
                updated_at = NOW()
        "#,
    )
    .bind(key)
    .bind(value)
    .bind(category)
    .execute(&mut **tx)
    .await?;

    Ok(())
}

/// Update the `setup_step` tracker to the given step number.
async fn update_setup_step(state: &Arc<AppState>, step: u8) -> Result<(), AppError> {
    upsert_setting(state, "setup_step", &step.to_string(), "setup").await
}

#[cfg(test)]
mod tests {
    #[test]
    fn placeholder_hostnames_are_not_suggested() {
        use super::suggestable_hostname;
        assert!(suggestable_hostname("solo.example.net"));
        assert!(!suggestable_hostname("192.168.1.55"));
        assert!(!suggestable_hostname("amira-solo-test.example.com"));
        assert!(!suggestable_hostname("amira-solo-test"));
    }

    use super::*;

    #[test]
    fn panel_tls_vhost_rendering_is_exact_and_idempotent() {
        let original = r#"server {
    server_name panel.example.com.evil.test 192.0.2.1 _;
    ssl_certificate /old/cert.pem;
    ssl_certificate_key /old/key.pem;
    ssl_session_timeout 10m;
}
"#;
        let rendered = render_panel_tls_vhost(
            original,
            "panel.example.com",
            "/opt/amira-solo/ssl/certs/panel.example.com/fullchain.pem",
            "/opt/amira-solo/ssl/certs/panel.example.com/privkey.pem",
        )
        .unwrap();
        // An older name goes; addresses and `_` stay.
        assert!(rendered.contains("server_name panel.example.com 192.0.2.1 _;"), "{rendered}");
        assert!(rendered.contains("Strict-Transport-Security"));
        assert_eq!(
            rendered
                .matches("AMIRA MANAGED TLS SECURITY HEADERS")
                .count(),
            1
        );

        let rerendered = render_panel_tls_vhost(
            &rendered,
            "panel.example.com",
            "/opt/amira-solo/ssl/certs/panel.example.com/fullchain.pem",
            "/opt/amira-solo/ssl/certs/panel.example.com/privkey.pem",
        )
        .unwrap();
        assert_eq!(rerendered, rendered);
    }

    #[test]
    fn panel_tls_inputs_reject_config_injection() {
        assert!(validate_panel_certificate_hostname("panel.example.com").is_ok());
        assert!(validate_panel_certificate_hostname("panel.example.com\nreturn 200").is_err());
        assert!(
            validate_nginx_path("/opt/amira-solo/ssl/certs/example/fullchain.pem", "path").is_ok()
        );
        assert!(validate_nginx_path("/opt/amira-solo/../etc/key", "path").is_err());
        assert!(validate_nginx_path("/opt/amira-solo/key;return", "path").is_err());
    }
}
