//! Built-in database client API (services::db_client). Every route resolves
//! the database through `db_client::resolve` (ownership check) first.
//!
//! - GET  /db-client/databases
//! - GET  /db-client/databases/{id}/tables
//! - GET  /db-client/databases/{id}/tables/{table}/structure?schema=
//! - GET  /db-client/databases/{id}/tables/{table}/rows?page&page_size&sort&desc&filter_*
//! - POST /db-client/databases/{id}/tables/{table}/rows/{insert|update|delete}
//! - POST /db-client/databases/{id}/query            {sql, read_only}
//! - GET  /db-client/databases/{id}/export           (.sql download)
//! - POST /db-client/databases/{id}/import           (multipart `file`: .sql or .sql.gz)
//!
//! The panel vhost proxies `/api/v1/db-client/` with a long read timeout (see
//! `installer/solo/lib/nginx.sh::write_db_client_snippet`): an import may run
//! for many minutes before it answers.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_extra::extract::Multipart;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::{audit, db_client};
use crate::state::AppState;

/// Body limit of the import route: the file plus multipart framing.
const MAX_IMPORT_BODY: usize = db_client::MAX_IMPORT_BYTES + 1024 * 1024;

/// Routes, relative to `/api/v1`.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/db-client/databases", get(list_databases))
        .route("/db-client/databases/{id}/tables", get(tables))
        .route(
            "/db-client/databases/{id}/tables/{table}/structure",
            get(structure),
        )
        .route("/db-client/databases/{id}/tables/{table}/rows", get(rows))
        .route(
            "/db-client/databases/{id}/tables/{table}/rows/{action}",
            post(change_row),
        )
        .route("/db-client/databases/{id}/query", post(query))
        .route("/db-client/databases/{id}/export", get(export))
        .route(
            "/db-client/databases/{id}/import",
            post(import).layer(DefaultBodyLimit::max(MAX_IMPORT_BODY)),
        )
}

/// Client address for the audit log ([`crate::services::real_ip`]: nginx's
/// `X-Real-IP`, else the last `X-Forwarded-For` hop; `CF-Connecting-IP` only
/// from Cloudflare). The first `X-Forwarded-For` entry is the client's own.
fn client_ip(headers: &HeaderMap) -> Option<String> {
    crate::services::real_ip::client_ip_behind_proxy(headers)
}

async fn log_write(
    state: &AppState,
    user: &AuthUser,
    headers: &HeaderMap,
    action: &str,
    db_id: Uuid,
    details: serde_json::Value,
) {
    audit::log_action(
        &state.db,
        Some(user.id),
        action,
        Some("database"),
        Some(db_id),
        Some(details),
        client_ip(headers).as_deref(),
        headers.get("user-agent").and_then(|v| v.to_str().ok()),
    )
    .await;
}

async fn list_databases(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, AppError> {
    Ok(Json(db_client::list_databases(&state.db, &user).await?))
}

async fn tables(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let d = db_client::resolve(&state.db, &user, id).await?;
    Ok(Json(db_client::tables(&state, &d).await?))
}

#[derive(Deserialize)]
struct SchemaQuery {
    schema: Option<String>,
}

async fn structure(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, table)): Path<(Uuid, String)>,
    Query(q): Query<SchemaQuery>,
) -> Result<impl IntoResponse, AppError> {
    let d = db_client::resolve(&state.db, &user, id).await?;
    let t = db_client::table_ref(&state, &d, q.schema.as_deref(), &table).await?;
    Ok(Json(db_client::structure(&state, &d, &t).await?))
}

async fn rows(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, table)): Path<(Uuid, String)>,
    Query(q): Query<db_client::RowsQuery>,
) -> Result<impl IntoResponse, AppError> {
    let d = db_client::resolve(&state.db, &user, id).await?;
    let t = db_client::table_ref(&state, &d, q.schema.as_deref(), &table).await?;
    Ok(Json(db_client::rows(&state, &d, &t, &q).await?))
}

async fn change_row(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((id, table, action)): Path<(Uuid, String, String)>,
    Json(ch): Json<db_client::RowChange>,
) -> Result<impl IntoResponse, AppError> {
    let d = db_client::resolve(&state.db, &user, id).await?;
    let t = db_client::table_ref(&state, &d, ch.schema.as_deref(), &table).await?;
    let affected = db_client::change_row(&state, &d, &t, &action, &ch).await?;
    log_write(
        &state,
        &user,
        &headers,
        "db_client_row_change",
        d.id,
        serde_json::json!({ "database": d.name, "table": t.name, "action": action }),
    )
    .await;
    Ok(Json(serde_json::json!({ "affected": affected })))
}

async fn query(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(req): Json<db_client::QueryRequest>,
) -> Result<impl IntoResponse, AppError> {
    let d = db_client::resolve(&state.db, &user, id).await?;
    let results = db_client::query(&state, &d, &req).await?;
    if !req.read_only {
        log_write(
            &state,
            &user,
            &headers,
            "db_client_query",
            d.id,
            serde_json::json!({
                "database": d.name,
                "statements": db_client::statement_kinds(&req.sql),
            }),
        )
        .await;
    }
    Ok(Json(serde_json::json!({ "results": results })))
}

async fn export(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Response, AppError> {
    let d = db_client::resolve(&state.db, &user, id).await?;
    let mut child = db_client::export_command(&state, &d)
        .await?
        .spawn()
        .map_err(|e| AppError::Internal(format!("could not start the export: {e}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::Internal("no export output".into()))?;
    // Keep the process alive for the duration of the stream; log failures.
    tokio::spawn(async move {
        if let Ok(out) = child.wait_with_output().await {
            if !out.status.success() {
                tracing::warn!(
                    stderr = %String::from_utf8_lossy(&out.stderr),
                    "database export failed"
                );
            }
        }
    });
    log_write(
        &state,
        &user,
        &headers,
        "db_client_export",
        d.id,
        serde_json::json!({ "database": d.name }),
    )
    .await;
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M");
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "application/sql; charset=utf-8".to_owned(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}-{stamp}.sql\"", d.name),
            ),
        ],
        Body::from_stream(tokio_util::io::ReaderStream::new(stdout)),
    )
        .into_response())
}

async fn import(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    mut multipart: Multipart,
) -> Result<impl IntoResponse, AppError> {
    let d = db_client::resolve(&state.db, &user, id).await?;
    let mut file: Option<Vec<u8>> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("invalid upload: {e}")))?
    {
        if field.name() == Some("file") {
            file = Some(
                field
                    .bytes()
                    .await
                    .map_err(|e| AppError::BadRequest(format!("upload failed: {e}")))?
                    .to_vec(),
            );
        }
    }
    let file = file.ok_or_else(|| AppError::BadRequest("missing 'file' field".into()))?;
    let size = file.len();
    if size > db_client::MAX_IMPORT_BYTES {
        return Err(AppError::Validation(format!(
            "The file is larger than {} MB. Import big dumps from the terminal instead.",
            db_client::MAX_IMPORT_BYTES / (1024 * 1024)
        )));
    }
    let outcome = db_client::import(&state, &d, file).await?;
    log_write(
        &state,
        &user,
        &headers,
        "db_client_import",
        d.id,
        serde_json::json!({ "database": d.name, "bytes": size, "ok": outcome.ok }),
    )
    .await;
    Ok(Json(outcome))
}
