//! Disk usage analysis route handlers.
//!
//! Admin routes: server-wide overview, directory browsing, cleanup actions.
//! User routes: account-level usage breakdown and directory browsing.

use axum::extract::{Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use std::sync::Arc;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::disk_usage::{
    AccountDiskUsage, CleanupRequest, CleanupResult, DirectoryEntry, DiskOverview,
};
use crate::models::AuthUser;
use crate::services::disk_usage;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Admin routes
// ---------------------------------------------------------------------------

/// Build admin disk-usage routes: /api/v1/admin/disk-usage/...
pub fn admin_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(admin_overview))
        .route("/browse", get(admin_browse))
        .route("/cleanup", post(admin_cleanup))
}

/// GET /api/v1/admin/disk-usage — server-wide disk overview.
async fn admin_overview(_admin: RequireAdmin) -> Result<Json<DiskOverview>, AppError> {
    let overview = disk_usage::get_disk_overview().await?;
    Ok(Json(overview))
}

#[derive(Debug, Deserialize)]
struct BrowseQuery {
    path: String,
}

/// GET /api/v1/admin/disk-usage/browse?path=... — browse a directory.
async fn admin_browse(
    _admin: RequireAdmin,
    Query(query): Query<BrowseQuery>,
) -> Result<Json<Vec<DirectoryEntry>>, AppError> {
    let entries = disk_usage::browse_directory(&query.path).await?;
    Ok(Json(entries))
}

/// POST /api/v1/admin/disk-usage/cleanup — run a cleanup action.
async fn admin_cleanup(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CleanupRequest>,
) -> Result<Json<CleanupResult>, AppError> {
    let result = disk_usage::cleanup_category(&req.category, &state.db).await?;
    Ok(Json(result))
}

// ---------------------------------------------------------------------------
// User routes
// ---------------------------------------------------------------------------

/// Build user disk-usage routes: /api/v1/disk-usage/...
pub fn user_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(user_account_usage))
        .route("/browse", get(user_browse))
}

/// GET /api/v1/disk-usage — account-level disk usage.
async fn user_account_usage(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<AccountDiskUsage>, AppError> {
    let usage = disk_usage::get_account_disk_usage(&state.db, user.id).await?;
    Ok(Json(usage))
}

/// GET /api/v1/disk-usage/browse?path=... — browse within own home directory.
async fn user_browse(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Query(query): Query<BrowseQuery>,
) -> Result<Json<Vec<DirectoryEntry>>, AppError> {
    let entries = disk_usage::browse_account_directory(&state.db, user.id, &query.path).await?;
    Ok(Json(entries))
}
