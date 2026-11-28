//! `POST /api/v1/domains/{id}/deploy/upload` — deploy a whole project from one
//! uploaded archive (see `services::deploy_upload`), and
//! `GET /api/v1/domains/{id}/deploys` — the site's deploy history.
//! The Deploy page, in every edition; same API as Amira Pro.
//!
//! Multipart fields: `archive` (ZIP or tar.gz, required), `type`
//! (auto | static | static-build | nodejs | python | php; default auto),
//! `clean` (true to remove the site's current files first; default false),
//! `entry_point` (optional start command: Node — a file or `npm start`;
//! Python — `module:object`, optionally after `uvicorn`/`gunicorn`; detected
//! when omitted). Works with a panel session or an API key,
//! so an AI assistant can hand the user one curl command. The field names
//! of the earlier tar.gz upload (`file`, `app_type`) are still accepted.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_extra::extract::Multipart;
use serde_json::json;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::deploy_upload;
use crate::services::domains;
use crate::state::AppState;

/// Same as Amira Pro. nginx lets 260 MB through on this path
/// (installer/solo/lib/db_client.sh).
const MAX_UPLOAD: usize = 256 * 1024 * 1024;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/domains/{id}/deploy/upload",
            post(upload).layer(DefaultBodyLimit::max(MAX_UPLOAD)),
        )
        .route("/domains/{id}/deploys", get(list_deploys))
}

async fn upload(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    mut multipart: Multipart,
) -> Result<Response, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let mut archive: Option<Vec<u8>> = None;
    let mut forced: Option<String> = None;
    let mut clean = false;
    let mut entry_point: Option<String> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("invalid upload: {e}")))?
    {
        let name = field.name().unwrap_or("").to_owned();
        match name.as_str() {
            "archive" | "file" => {
                archive = Some(
                    field
                        .bytes()
                        .await
                        .map_err(|e| AppError::BadRequest(format!("upload failed: {e}")))?
                        .to_vec(),
                )
            }
            "type" | "app_type" => forced = field.text().await.ok().map(|s| s.trim().to_owned()),
            "clean" => clean = field.text().await.map(|s| s.trim() == "true" || s.trim() == "1").unwrap_or(false),
            "entry_point" => entry_point = field.text().await.ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
            _ => {}
        }
    }
    let archive = archive.ok_or_else(|| AppError::BadRequest("missing 'archive' file field".into()))?;

    let prepared = {
        let forced = forced.clone();
        tokio::task::spawn_blocking(move || deploy_upload::prepare(&archive, forced.as_deref()))
            .await
            .map_err(|e| AppError::Internal(format!("upload inspection failed: {e}")))??
    };

    let history = deploy_upload::record_deploy(&state.db, domain.id, domain.account_id, "upload", "upload", None).await;
    let outcome = deploy_upload::run_deploy(&state, &user, &domain.domain, prepared, clean, entry_point).await;
    deploy_upload::finish_deploy(&state.db, history, &outcome).await;
    let outcome = outcome?;

    Ok(Json(json!({
        "status": "deployed",
        "detected": outcome.kind.as_str(),
        "spa": outcome.spa,
        "notes": outcome.notes,
        "deploy": outcome.details,
    }))
    .into_response())
}

async fn list_deploys(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<deploy_upload::SiteDeploy>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    Ok(Json(deploy_upload::list_deploys(&state.db, domain.id).await?))
}
