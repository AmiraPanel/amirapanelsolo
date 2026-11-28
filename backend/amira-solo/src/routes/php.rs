//! PHP settings, extension, and version management route handlers.

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::php::{
    DomainPhpSettings, PhpExtensionsResponse, PhpVersionRequest, PhpVersionsResponse,
    UpdatePhpSettingsRequest,
};
use crate::models::AuthUser;
use crate::services::{domains, php};
use crate::state::AppState;

/// GET /api/v1/domains/{id}/php/settings
pub async fn get_settings(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DomainPhpSettings>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let settings = php::get_php_settings(&state.db, id, domain.account_id).await?;
    Ok(Json(settings))
}

/// PUT /api/v1/domains/{id}/php/settings
pub async fn update_settings(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdatePhpSettingsRequest>,
) -> Result<Json<DomainPhpSettings>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let settings =
        php::update_php_settings(&state.db, id, domain.account_id, req, &state.config.paths)
            .await?;

    Ok(Json(settings))
}

/// POST /api/v1/domains/{id}/php/settings/reset
pub async fn reset_settings(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<DomainPhpSettings>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let settings =
        php::reset_php_settings(&state.db, id, domain.account_id, &state.config.paths).await?;

    Ok(Json(settings))
}

/// GET /api/v1/domains/{id}/php/extensions
pub async fn list_extensions(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<PhpExtensionsResponse>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let php_version = domain.php_version.as_deref().unwrap_or("8.3");
    let response = php::list_extensions(php_version).await?;

    Ok(Json(response))
}

// ---------------------------------------------------------------------------
// Admin PHP version management routes
// ---------------------------------------------------------------------------

/// Build admin PHP version management routes: /api/v1/admin/php/...
pub fn admin_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/versions", get(list_versions))
        .route("/versions/install", post(install_version))
        .route("/versions/uninstall", post(uninstall_version))
        .route("/versions/default", post(set_default_version))
        .route("/hardening", get(hardening_overview))
        .route("/hardening/accounts/{id}", axum::routing::put(hardening_set))
        .route("/hardening/new-accounts", axum::routing::put(hardening_new_accounts))
}

/// PUT /api/v1/admin/php/hardening/new-accounts -- `{on}`: whether an account
/// created later starts hardened.
async fn hardening_new_accounts(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<HardeningRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    crate::services::php_hardening::set_harden_new_accounts(&state.db, req.on, Some(admin.id)).await?;
    Ok(Json(serde_json::json!({ "harden_new_accounts": req.on })))
}

/// GET /api/v1/admin/php/hardening -- every account's PHP Hardening state.
async fn hardening_overview(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<crate::services::php_hardening::Overview>, AppError> {
    Ok(Json(crate::services::php_hardening::overview(&state.db).await?))
}

#[derive(serde::Deserialize)]
struct HardeningRequest {
    on: bool,
}

/// PUT /api/v1/admin/php/hardening/accounts/{id} -- `{on}`, applied at once.
async fn hardening_set(
    RequireAdmin(admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<HardeningRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    Ok(Json(crate::services::php_hardening::set(&state.db, id, req.on, Some(admin.id)).await?))
}

/// GET /api/v1/admin/php/versions -- list all known PHP versions with status.
async fn list_versions(_admin: RequireAdmin) -> Result<Json<PhpVersionsResponse>, AppError> {
    let response = php::list_php_versions().await?;
    Ok(Json(response))
}

/// POST /api/v1/admin/php/versions/install -- install a PHP version.
async fn install_version(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<PhpVersionRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    php::install_php_version(&req.version, &state.db).await?;
    Ok(Json(serde_json::json!({
        "success": true,
        "message": format!("PHP {} installed successfully", req.version)
    })))
}

/// POST /api/v1/admin/php/versions/uninstall -- uninstall a PHP version.
async fn uninstall_version(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<PhpVersionRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    php::uninstall_php_version(&req.version, &state.db).await?;
    Ok(Json(serde_json::json!({
        "success": true,
        "message": format!("PHP {} uninstalled successfully", req.version)
    })))
}

/// POST /api/v1/admin/php/versions/default -- set default PHP CLI version.
async fn set_default_version(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<PhpVersionRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    php::set_default_php_version(&req.version).await?;
    php::update_default_version_setting(&state.db, &req.version).await;
    Ok(Json(serde_json::json!({
        "success": true,
        "message": format!("Default PHP version set to {}", req.version)
    })))
}
