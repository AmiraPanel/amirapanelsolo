//! Cloudflare DNS sync + DDNS routes.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::cloudflare::{
    DdnsConfig, DomainCfConfigResponse, GlobalCfConfigResponse, SetGlobalCfTokenRequest,
    SetupCloudflareRequest, UpdateCloudflareRequest, UpdateDdnsRequest, UpdateGlobalCfRequest,
};
use crate::models::AuthUser;
use crate::services::{cloudflare_protection, cloudflare_setup, crypto, domains, real_ip};
use crate::state::AppState;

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

// ── Domain Cloudflare routes ─────────────────────────────────────────────

/// GET /api/v1/domains/{id}/cloudflare — get CF config for domain
pub async fn get_config(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Option<DomainCfConfigResponse>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let config = cloudflare_setup::get_cloudflare_config(&state.db, id, domain.account_id).await?;
    Ok(Json(config))
}

/// POST /api/v1/domains/{id}/cloudflare — setup CF integration
pub async fn setup(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<SetupCloudflareRequest>,
) -> Result<Json<DomainCfConfigResponse>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let key = get_encryption_key(&state)?;
    let config = cloudflare_setup::setup_cloudflare(
        &state.db,
        id,
        domain.account_id,
        req,
        &state.http_client,
        &key,
        user.role == "admin",
    )
    .await?;

    Ok(Json(config))
}

/// PUT /api/v1/domains/{id}/cloudflare — update CF settings
pub async fn update(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateCloudflareRequest>,
) -> Result<Json<DomainCfConfigResponse>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let config = cloudflare_setup::update_cloudflare(&state.db, id, domain.account_id, req).await?;
    Ok(Json(config))
}

/// DELETE /api/v1/domains/{id}/cloudflare — remove CF integration
pub async fn remove(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    cloudflare_setup::remove_cloudflare(&state.db, id, domain.account_id).await?;
    // Lockdown only makes sense while the panel watches the records.
    cloudflare_protection::forget(&state.config.paths, &domain.domain).await;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

// ── Cloudflare protection (proxy + origin lockdown) ──────────────────────

/// `{ "enabled": bool }`
#[derive(Debug, serde::Deserialize)]
pub struct EnabledRequest {
    pub enabled: bool,
}

async fn protection_domain(user: &AuthUser, state: &AppState, id: Uuid) -> Result<crate::models::Domain, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    Ok(domain)
}

/// GET /api/v1/domains/{id}/cloudflare/protection — proxy and lockdown
/// status from the live Cloudflare records.
pub async fn get_protection(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<cloudflare_protection::ProtectionStatus>, AppError> {
    let domain = protection_domain(&user, &state, id).await?;
    let key = get_encryption_key(&state)?;
    Ok(Json(cloudflare_protection::status(&state.db, &state.http_client, &key, &domain).await))
}

/// PUT /api/v1/domains/{id}/cloudflare/protection/proxy — send the site's
/// visitors through Cloudflare (or not). Off also removes the lockdown.
pub async fn put_proxy(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<EnabledRequest>,
) -> Result<Json<cloudflare_protection::ProxyOutcome>, AppError> {
    let domain = protection_domain(&user, &state, id).await?;
    let key = get_encryption_key(&state)?;
    let ip = real_ip::client_ip_behind_proxy(&headers);
    let actor = cloudflare_protection::Actor {
        account_id: Some(user.id),
        as_admin: user.role == "admin",
        via: "ui",
        ip: ip.as_deref(),
    };
    Ok(Json(
        cloudflare_protection::set_proxy(
            &state.db,
            &state.http_client,
            &key,
            &state.config.paths,
            &domain,
            req.enabled,
            actor,
        )
        .await?,
    ))
}

/// PUT /api/v1/domains/{id}/cloudflare/protection/lockdown — only accept
/// visitors that come through Cloudflare.
pub async fn put_lockdown(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<EnabledRequest>,
) -> Result<Json<cloudflare_protection::ProtectionStatus>, AppError> {
    let domain = protection_domain(&user, &state, id).await?;
    let key = get_encryption_key(&state)?;
    let ip = real_ip::client_ip_behind_proxy(&headers);
    let actor = cloudflare_protection::Actor {
        account_id: Some(user.id),
        as_admin: user.role == "admin",
        via: "ui",
        ip: ip.as_deref(),
    };
    Ok(Json(
        cloudflare_protection::set_lockdown(
            &state.db,
            &state.http_client,
            &key,
            &state.config.paths,
            &domain,
            req.enabled,
            actor,
        )
        .await?,
    ))
}

/// POST /api/v1/domains/{id}/cloudflare/sync — trigger full sync
pub async fn sync(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DomainCfConfigResponse>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let key = get_encryption_key(&state)?;
    let config =
        cloudflare_setup::trigger_sync(&state.db, id, domain.account_id, &state.http_client, &key, user.role == "admin")
            .await?;

    Ok(Json(config))
}

// ── Global Cloudflare admin routes ────────────────────────────────────────

/// GET /api/v1/admin/cloudflare — get global CF config
pub async fn get_global_cf(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Option<GlobalCfConfigResponse>>, AppError> {
    let config = cloudflare_setup::get_global_cf_config(&state.db).await?;
    Ok(Json(config))
}

/// POST /api/v1/admin/cloudflare — set global CF token
pub async fn set_global_cf(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<SetGlobalCfTokenRequest>,
) -> Result<Json<GlobalCfConfigResponse>, AppError> {
    let key = get_encryption_key(&state)?;
    let config =
        cloudflare_setup::set_global_cf_token(&state.db, req, &state.http_client, &key).await?;
    Ok(Json(config))
}

/// PUT /api/v1/admin/cloudflare — update global CF settings (no token change)
pub async fn update_global_cf(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<UpdateGlobalCfRequest>,
) -> Result<Json<GlobalCfConfigResponse>, AppError> {
    let config = cloudflare_setup::update_global_cf_config(&state.db, req).await?;
    Ok(Json(config))
}

/// DELETE /api/v1/admin/cloudflare — remove global CF token
pub async fn remove_global_cf(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    cloudflare_setup::remove_global_cf_token(&state.db).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// POST /api/v1/admin/cloudflare/verify — re-verify global CF token
pub async fn verify_global_cf(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<GlobalCfConfigResponse>, AppError> {
    let key = get_encryption_key(&state)?;
    let config =
        cloudflare_setup::verify_global_cf_token(&state.db, &state.http_client, &key).await?;
    Ok(Json(config))
}

// ── DDNS admin routes ────────────────────────────────────────────────────

/// GET /api/v1/admin/ddns — get DDNS config (admin only)
pub async fn get_ddns(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<DdnsConfig>, AppError> {
    let config = cloudflare_setup::get_ddns_config(&state.db).await?;
    Ok(Json(config))
}

/// PUT /api/v1/admin/ddns — update DDNS config (admin only)
pub async fn update_ddns(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<UpdateDdnsRequest>,
) -> Result<Json<DdnsConfig>, AppError> {
    let config = cloudflare_setup::update_ddns_config(&state.db, req).await?;
    Ok(Json(config))
}

// ── Cloudflare page: zones, linking, token check (admin) ──────────────

use crate::services::cloudflare_token::{self, CfFeature};
use crate::services::cloudflare_zones::{self, LinkRequest};

#[derive(Debug, serde::Deserialize)]
pub struct ZonesQuery {
    #[serde(default)]
    pub refresh: bool,
}

/// GET /api/v1/admin/cloudflare/zones?refresh=true — every zone of the
/// global token with the panel's domains under it.
pub async fn list_zones(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    axum::extract::Query(q): axum::extract::Query<ZonesQuery>,
) -> Result<Json<cloudflare_zones::ZonesResponse>, AppError> {
    let key = get_encryption_key(&state)?;
    Ok(Json(cloudflare_zones::list_zones(&state.db, &state.http_client, &key, q.refresh).await?))
}

#[derive(Debug, Default, serde::Deserialize)]
pub struct TokenCheckRequest {
    /// Check a token before saving it (never stored).
    pub token: Option<String>,
    #[serde(default)]
    pub features: Vec<String>,
}

/// POST /api/v1/admin/cloudflare/token-check — validity, permissions per
/// feature, IP-allowlist (9109) diagnosis, egress IPs, create-token link.
pub async fn token_check(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<TokenCheckRequest>,
) -> Result<Json<cloudflare_token::TokenReport>, AppError> {
    let features: Vec<CfFeature> = req.features.iter().filter_map(|f| CfFeature::parse(f)).collect();
    let token = match req.token.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => t.to_owned(),
        None => {
            let key = get_encryption_key(&state)?;
            cloudflare_zones::global_token(&state.db, &key)
                .await?
                .ok_or_else(|| AppError::Validation("No Cloudflare token is set (Settings → DNS)".to_owned()))?
                .token
        }
    };
    Ok(Json(cloudflare_token::check(&state.http_client, &token, &features).await?))
}

/// POST /api/v1/admin/cloudflare/zones/{zone_id}/preview — what syncing the
/// domains into the zone would create / adopt / update / leave unchanged.
pub async fn zone_preview(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(zone_id): Path<String>,
    Json(req): Json<LinkRequest>,
) -> Result<Json<Vec<cloudflare_zones::DomainPlan>>, AppError> {
    let key = get_encryption_key(&state)?;
    Ok(Json(cloudflare_zones::preview(&state.db, &state.http_client, &key, &zone_id, &req).await?))
}

/// POST /api/v1/admin/cloudflare/zones/{zone_id}/apply — link the domains
/// (if not yet) and apply their plans.
pub async fn zone_apply(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(zone_id): Path<String>,
    Json(req): Json<LinkRequest>,
) -> Result<Json<Vec<cloudflare_zones::ApplyOutcome>>, AppError> {
    let key = get_encryption_key(&state)?;
    Ok(Json(
        cloudflare_zones::apply(&state.db, &state.http_client, &key, Some(admin.id), &zone_id, &req).await?,
    ))
}

/// POST /api/v1/admin/cloudflare/domains/{id}/unlink — stop syncing
/// (records stay at Cloudflare).
pub async fn domain_unlink(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    cloudflare_zones::unlink(&state.db, Some(admin.id), id).await?;
    // Lockdown only makes sense while the panel watches the records.
    if let Ok(domain) = domains::get_domain(&state.db, id).await {
        cloudflare_protection::forget(&state.config.paths, &domain.domain).await;
    }
    Ok(Json(serde_json::json!({ "unlinked": true })))
}

/// GET /api/v1/admin/cloudflare/zone-names — active zones for the picker.
pub async fn zone_names(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<cloudflare_zones::ZoneName>>, AppError> {
    let key = get_encryption_key(&state)?;
    Ok(Json(cloudflare_zones::zone_names(&state.db, &state.http_client, &key).await?))
}

#[derive(Debug, serde::Deserialize)]
pub struct SuggestionQuery {
    pub domain: String,
}

/// GET /api/v1/admin/cloudflare/zone-suggestion?domain=… — which zone a new
/// domain's DNS would go to.
pub async fn zone_suggestion(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    axum::extract::Query(q): axum::extract::Query<SuggestionQuery>,
) -> Result<Json<cloudflare_zones::ZoneSuggestion>, AppError> {
    let key = get_encryption_key(&state)?;
    Ok(Json(cloudflare_zones::suggest_zone(&state.db, &state.http_client, &key, &q.domain).await?))
}

/// GET /api/v1/domains/{id}/cloudflare/cleanup — what deleting the domain
/// could remove from Cloudflare.
pub async fn cleanup_preview(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<cloudflare_zones::CleanupPreview>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let key = get_encryption_key(&state)?;
    Ok(Json(cloudflare_zones::cleanup_preview(&state.db, &state.http_client, &key, &domain, user.role == "admin").await?))
}
