//! `/api/v1/agent-upload/{id}` — the transfer side of an AI agent's upload
//! session (services::agent_upload). No panel login: the session's token in
//! the `X-Upload-Token` header authorises it, and an unknown session or a
//! wrong token both answer 404.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use uuid::Uuid;

use crate::error::AppError;
use crate::services::{agent_upload, real_ip};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route(
        "/agent-upload/{id}",
        get(status)
            .put(piece)
            .delete(cancel)
            .layer(DefaultBodyLimit::max(agent_upload::MAX_CHUNK_BYTES + 64 * 1024)),
    )
}

fn token(headers: &HeaderMap) -> String {
    headers
        .get("x-upload-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// `?offset` → plain number for shell loops; otherwise JSON.
#[derive(serde::Deserialize, Default)]
struct Fmt {
    offset: Option<String>,
}

fn reply(fmt: &Fmt, s: agent_upload::UploadStatus) -> Response {
    if fmt.offset.is_some() {
        (StatusCode::OK, s.received_bytes.to_string()).into_response()
    } else {
        Json(s).into_response()
    }
}

async fn status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Query(fmt): Query<Fmt>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let s = agent_upload::status_by_token(&state.db, id, &token(&headers)).await?;
    Ok(reply(&fmt, s))
}

async fn piece(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Query(fmt): Query<Fmt>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    let offset: u64 = headers
        .get("upload-offset")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| AppError::BadRequest("Upload-Offset header (bytes already sent) is required".to_owned()))?;
    let ip = real_ip::client_ip_behind_proxy(&headers);
    let s = agent_upload::put_piece(&state, id, &token(&headers), offset, ip, &body).await?;
    Ok(reply(&fmt, s))
}

async fn cancel(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<agent_upload::UploadStatus>, AppError> {
    let t = token(&headers);
    Ok(Json(agent_upload::cancel(&state.db, id, Some(&t), None).await?))
}
