//! WordPress list, WP Toolkit and WordPress Security routes
//! (`/api/v1/wordpress/...`; ported from Amira Pro routes::wp_toolkit).
//!
//! Every edition: the "All sites" list, finding existing sites, the per-site
//! overview, one-click login, plugins and themes, hide from search engines
//! and the per-site security check with its basic fixes ([`routes`]).
//! Solo Full (license feature `wordpress_toolkit`, [`full_routes`]): clone,
//! copy data, per-site backups, the server-wide WordPress Security overview
//! (scan all, bulk fixes, daily scan with alerts), the vulnerability feed,
//! the break-in checks with their fixes, virtual patches and the file-change
//! watch.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::wp_toolkit::{self as toolkit, ActionResult, Extension, Overview};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/wordpress", get(list_all))
        .route("/wordpress/detect", post(detect_all))
        .route("/domains/{id}/wordpress/detect", post(detect_domain))
        .route("/wordpress/{wp_id}/overview", get(overview))
        .route("/wordpress/{wp_id}/login", post(login))
        .route("/wordpress/{wp_id}/plugins", get(plugins))
        .route("/wordpress/{wp_id}/plugins/action", post(plugin_action))
        .route("/wordpress/{wp_id}/plugins/update-all", post(plugins_update_all))
        .route("/wordpress/{wp_id}/themes", get(themes))
        .route("/wordpress/{wp_id}/themes/action", post(theme_action))
        .route("/wordpress/{wp_id}/security", get(security))
        .route("/wordpress/{wp_id}/security/fix", post(security_fix))
        .route("/wordpress/{wp_id}/search-engines", post(search_engines))
        .route("/wordpress/{wp_id}/job", get(job))
}


async fn site(state: &AppState, user: &AuthUser, wp_id: Uuid) -> Result<toolkit::Site, AppError> {
    toolkit::load(&state.db, &state.config, user, wp_id).await
}

async fn audit(state: &AppState, user: &AuthUser, action: &str, wp_id: Uuid, details: serde_json::Value) {
    crate::services::audit::log_action(&state.db, Some(user.id), action, Some("wordpress"), Some(wp_id), Some(details), None, None).await;
}

/// GET /wordpress — every WordPress site with its domain and last security
/// check (database only: fast with many sites).
async fn list_all(user: AuthUser, State(state): State<Arc<AppState>>) -> Result<Json<serde_json::Value>, AppError> {
    let sites = toolkit::list_all(&state.db, &user).await?;
    Ok(Json(serde_json::json!({ "sites": sites, "full": toolkit::full_allowed(&state).await })))
}

/// POST /wordpress/detect — find WordPress sites on every domain that the
/// panel does not know yet (imported, copied by hand).
async fn detect_all(user: AuthUser, State(state): State<Arc<AppState>>) -> Result<Json<serde_json::Value>, AppError> {
    let account = (user.role != "admin").then_some(user.id);
    let found = crate::services::wordpress::detect_all(&state.db, account).await?;
    crate::services::audit::log_action(&state.db, Some(user.id), "wordpress_detect", Some("wordpress"), None, Some(serde_json::json!({ "found": found.len() })), None, None).await;
    Ok(Json(serde_json::json!({ "found": found })))
}

/// POST /domains/{id}/wordpress/detect — the same for one domain.
async fn detect_domain(user: AuthUser, State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> Result<Json<serde_json::Value>, AppError> {
    let domain = crate::services::domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let found = crate::services::wordpress::detect_installs(&state.db, id, domain.account_id).await?;
    Ok(Json(serde_json::json!({ "found": found })))
}

/// GET /wordpress/{wp_id}/overview
async fn overview(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>) -> Result<Json<Overview>, AppError> {
    let mut site = site(&state, &user, wp_id).await?;
    // WordPress updates itself: the page shows (and stores) what is on disk.
    toolkit::refresh_version(&state.db, &mut site).await;
    Ok(Json(toolkit::overview(&site, toolkit::full_allowed(&state).await).await))
}

/// POST /wordpress/{wp_id}/login — single-use admin login link.
async fn login(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>) -> Result<Json<serde_json::Value>, AppError> {
    let site = site(&state, &user, wp_id).await?;
    let url = toolkit::login_link(&site).await?;
    audit(&state, &user, "wordpress_login", wp_id, serde_json::json!({ "domain": site.domain.domain })).await;
    Ok(Json(serde_json::json!({ "url": url })))
}

/// GET /wordpress/{wp_id}/plugins
async fn plugins(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>) -> Result<Json<Vec<Extension>>, AppError> {
    let site = site(&state, &user, wp_id).await?;
    Ok(Json(toolkit::list_extensions(&site, "plugin").await?))
}

/// GET /wordpress/{wp_id}/themes
async fn themes(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>) -> Result<Json<Vec<Extension>>, AppError> {
    let site = site(&state, &user, wp_id).await?;
    Ok(Json(toolkit::list_extensions(&site, "theme").await?))
}

#[derive(Deserialize)]
struct ActionRequest {
    action: String,
    names: Vec<String>,
}

async fn action(state: &AppState, user: &AuthUser, wp_id: Uuid, kind: &str, req: ActionRequest) -> Result<Json<serde_json::Value>, AppError> {
    let site = site(state, user, wp_id).await?;
    let results: Vec<ActionResult> = toolkit::extension_action(&site, kind, &req.action, &req.names).await?;
    audit(state, user, &format!("wordpress_{kind}_{}", req.action), wp_id, serde_json::json!({ "names": req.names })).await;
    Ok(Json(serde_json::json!({ "results": results })))
}

/// POST /wordpress/{wp_id}/plugins/action
async fn plugin_action(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>, Json(req): Json<ActionRequest>) -> Result<Json<serde_json::Value>, AppError> {
    action(&state, &user, wp_id, "plugin", req).await
}

/// POST /wordpress/{wp_id}/themes/action
async fn theme_action(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>, Json(req): Json<ActionRequest>) -> Result<Json<serde_json::Value>, AppError> {
    action(&state, &user, wp_id, "theme", req).await
}

/// POST /wordpress/{wp_id}/plugins/update-all
async fn plugins_update_all(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>) -> Result<Json<serde_json::Value>, AppError> {
    let site = site(&state, &user, wp_id).await?;
    let results = toolkit::update_all(&site, "plugin").await?;
    audit(&state, &user, "wordpress_plugin_update_all", wp_id, serde_json::json!({ "count": results.len() })).await;
    Ok(Json(serde_json::json!({ "results": results })))
}

/// GET /wordpress/{wp_id}/security — the site's checks (Solo Full adds known
/// vulnerabilities and the break-in checks); the result is stored for the
/// WordPress list.
async fn security(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>) -> Result<Json<serde_json::Value>, AppError> {
    let mut site = site(&state, &user, wp_id).await?;
    toolkit::refresh_version(&state.db, &mut site).await;
    let full = toolkit::full_allowed(&state).await;
    let scan = toolkit::scan_site(&state.db, &site, full).await;
    Ok(Json(serde_json::json!({ "checks": scan.checks, "full": full })))
}

#[derive(Deserialize)]
struct FixRequest {
    ids: Vec<String>,
}

/// POST /wordpress/{wp_id}/security/fix
async fn security_fix(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>, Json(req): Json<FixRequest>) -> Result<Json<serde_json::Value>, AppError> {
    let site = site(&state, &user, wp_id).await?;
    if req.ids.is_empty() || req.ids.len() > 20 {
        return Err(AppError::Validation("choose 1 to 20 checks to fix".to_owned()));
    }
    let full = toolkit::full_allowed(&state).await;
    if !full {
        if let Some(id) = req.ids.iter().find(|id| toolkit::COMPROMISE_FIXES.contains(&id.as_str())) {
            return Err(AppError::Validation(format!("'{id}' is fixed by WordPress Security in Solo Full")));
        }
    }
    let failed = toolkit::apply_fixes(&state.db, &site, &req.ids, full).await;
    // The list the Security tab shows (a core update may have changed the
    // version: scan_site stores what is on disk).
    let scan = toolkit::scan_site(&state.db, &site, full).await;
    audit(&state, &user, "wordpress_security_fix", wp_id, serde_json::json!({ "ids": req.ids, "failed": failed })).await;
    let failed: Vec<serde_json::Value> = failed.into_iter().map(|(id, error)| serde_json::json!({ "id": id, "error": error })).collect();
    Ok(Json(serde_json::json!({ "checks": scan.checks, "failed": failed })))
}

#[derive(Deserialize)]
struct SearchEnginesRequest {
    blocked: bool,
}

/// POST /wordpress/{wp_id}/search-engines
async fn search_engines(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>, Json(req): Json<SearchEnginesRequest>) -> Result<Json<serde_json::Value>, AppError> {
    let site = site(&state, &user, wp_id).await?;
    let blocked = toolkit::set_search_engines(&site, req.blocked).await?;
    audit(&state, &user, "wordpress_search_engines", wp_id, serde_json::json!({ "blocked": blocked })).await;
    Ok(Json(serde_json::json!({ "blocked": blocked })))
}

/// GET /wordpress/{wp_id}/job — the site's current or last background job.
/// A clone that is still being built has no usable site yet, so only the
/// install row is checked.
async fn job(user: AuthUser, State(state): State<Arc<AppState>>, Path(wp_id): Path<Uuid>) -> Result<Json<Option<toolkit::Job>>, AppError> {
    let owner: Option<Uuid> = sqlx::query_scalar("SELECT account_id FROM wordpress_installs WHERE id = $1 AND status IS DISTINCT FROM 'deleted'")
        .bind(wp_id)
        .fetch_optional(&state.db)
        .await?;
    match owner {
        Some(a) if user.role == "admin" || a == user.id => Ok(Json(toolkit::current_job(&state.db, wp_id).await?)),
        _ => Err(AppError::NotFound),
    }
}

