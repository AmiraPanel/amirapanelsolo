use std::sync::Arc;

use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::services::update_checker;
use crate::state::AppState;

/// Build the update management route tree.
///
/// All routes require admin privileges (checked by `RequireAdmin` extractor).
/// The auth middleware is applied at the parent `admin_routes` level.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_updates))
        .route("/check", post(check_now))
        .route("/current", get(current_version))
}

/// Row returned from the `panel_updates` table.
#[derive(Debug, serde::Serialize, sqlx::FromRow)]
struct UpdateRow {
    id: Uuid,
    version: String,
    release_notes: Option<String>,
    download_url: Option<String>,
    checksum_sha256: Option<String>,
    released_at: Option<DateTime<Utc>>,
    detected_at: DateTime<Utc>,
    status: String,
    error_message: Option<String>,
    created_at: DateTime<Utc>,
}

/// GET /admin/updates -- list detected updates (most recent first, limit 20).
async fn list_updates(
    RequireAdmin(_admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    let updates = sqlx::query_as::<_, UpdateRow>(
        "SELECT id, version, release_notes, download_url, checksum_sha256, \
                released_at, detected_at, status, error_message, created_at \
         FROM panel_updates \
         ORDER BY detected_at DESC \
         LIMIT 20",
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(serde_json::json!({ "updates": updates })))
}

/// POST /admin/updates/check -- trigger an immediate update check.
///
/// Calls the same logic as the daemon update checker task. Returns the check
/// result so the admin gets immediate feedback.
async fn check_now(
    RequireAdmin(_admin): RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    match update_checker::check_for_updates(&state.db, &state.http_client).await {
        Ok(Some(info)) => Ok(Json(serde_json::json!({
            "update_available": true,
            "version": info.version,
            "download_url": info.download_url,
            "checksum_sha256": info.checksum_sha256,
            "release_notes": info.release_notes,
            "released_at": info.released_at,
        }))),
        Ok(None) => Ok(Json(serde_json::json!({
            "update_available": false,
            "message": "You are running the latest version",
        }))),
        Err(e) => {
            tracing::warn!(error = %e, "Manual update check failed");
            Err(AppError::Internal(format!("update check failed: {e}")))
        }
    }
}

/// GET /admin/updates/current -- return current version info.
async fn current_version(RequireAdmin(_admin): RequireAdmin) -> impl IntoResponse {
    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "build_date": option_env!("BUILD_DATE").unwrap_or("unknown"),
        "rust_version": option_env!("RUST_VERSION").unwrap_or("unknown"),
    }))
}
