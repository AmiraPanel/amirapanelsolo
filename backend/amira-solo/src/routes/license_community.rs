//! Edition route for the Community build (admin only).
//!
//! `GET /admin/license` returns the edition status, so the panel can show what
//! Solo Full adds. License keys belong to the Solo Full build; this build
//! refuses them with a message saying so.

use std::sync::Arc;

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::services::license;
use crate::state::AppState;

/// Edition routes (admin only).
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/",
            get(get_status).put(needs_full).delete(needs_full),
        )
        .route("/validate", axum::routing::post(needs_full))
        .route("/move", axum::routing::post(needs_full))
}

/// GET /admin/license -- the Community edition status.
async fn get_status(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<license::LicenseStatus>, AppError> {
    Ok(Json(license::get_license_status(&state.db).await?))
}

/// PUT, DELETE /admin/license and POST /admin/license/{validate,move}.
async fn needs_full(_admin: RequireAdmin) -> Result<Json<license::LicenseStatus>, AppError> {
    Err(AppError::Validation(format!(
        "This is Amira Solo Community, which does not use license keys. \
         To use a Solo Full license, install Solo Full: {}",
        license::UPGRADE_URL
    )))
}
