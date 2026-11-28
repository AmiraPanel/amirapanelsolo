use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use axum_extra::extract::Multipart;
use serde::Deserialize;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::file::{
    ArchiveRequest, ChmodRequest, CreateFileRequest, DeleteRequest, ExtractRequest,
    FileContentRequest, FileEntry, RenameRequest,
};
use crate::models::AuthUser;
use crate::services::{disk_usage, files};
use crate::state::AppState;

/// Max upload body size: 256 MB.
const MAX_UPLOAD_SIZE: usize = 256 * 1024 * 1024;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/list", get(list_directory))
        .route("/create", post(create_file))
        .route("/rename", post(rename_file))
        .route("/delete", post(delete_files))
        .route(
            "/upload",
            post(upload_file).layer(DefaultBodyLimit::max(MAX_UPLOAD_SIZE)),
        )
        .route("/download", get(download_file))
        .route("/archive", post(create_archive))
        .route("/extract", post(extract_archive))
        .route("/chmod", put(chmod_file))
        .route("/content", get(read_content).put(write_content))
}

/// Resolve the base directory a principal's file operations are confined to.
///
/// The file routes perform their reads/writes as root via sudo, so the base
/// dir is the ONLY thing preventing arbitrary root filesystem access. It must
/// never be `/`:
/// - Admins manage every customer site, which all live under the home base, so
///   they are confined to `/home` — broad enough to manage all accounts, but
///   unable to touch system files (`/etc/shadow`, `/etc/sudoers.d`, ...).
/// - Regular users are confined to their own account home directory.
async fn get_user_base_dir(state: &Arc<AppState>, user: &AuthUser) -> Result<String, AppError> {
    if user.role == "admin" {
        return Ok("/home".to_owned());
    }

    let account = crate::services::accounts::get_account(&state.db, user.id).await?;
    account
        .home_directory
        .or_else(|| account.system_username.map(|u| format!("/home/{u}")))
        .ok_or(AppError::Forbidden)
}

#[derive(Debug, Deserialize)]
struct PathQuery {
    path: Option<String>,
}

async fn list_directory(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Query(q): Query<PathQuery>,
) -> Result<Json<Vec<FileEntry>>, AppError> {
    let base_dir = get_user_base_dir(&state, &user).await?;
    let path = q.path.as_deref().unwrap_or("/");
    let entries = files::list_directory(&base_dir, path).await?;
    Ok(Json(entries))
}

async fn create_file(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateFileRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let base_dir = get_user_base_dir(&state, &user).await?;
    files::create_file_or_dir(&base_dir, &req.path, req.is_dir, req.content.as_deref()).await?;
    Ok(Json(serde_json::json!({ "created": true })))
}

async fn rename_file(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<RenameRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let base_dir = get_user_base_dir(&state, &user).await?;
    files::rename(&base_dir, &req.old_path, &req.new_path).await?;
    Ok(Json(serde_json::json!({ "renamed": true })))
}

async fn delete_files(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<DeleteRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let base_dir = get_user_base_dir(&state, &user).await?;
    for path in &req.paths {
        files::delete(&base_dir, path).await?;
    }
    Ok(Json(serde_json::json!({ "deleted": req.paths.len() })))
}

async fn upload_file(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Result<Json<serde_json::Value>, AppError> {
    // Fast-fail: reject oversized uploads before reading the body.
    if let Some(cl) = headers.get(header::CONTENT_LENGTH) {
        if let Ok(len) = cl.to_str().unwrap_or("0").parse::<u64>() {
            if len > MAX_UPLOAD_SIZE as u64 {
                return Err(AppError::Validation(format!(
                    "File too large (max {} MB)",
                    MAX_UPLOAD_SIZE / (1024 * 1024),
                )));
            }

            // Pre-upload disk quota check: reject if upload would exceed quota.
            disk_usage::check_upload_quota(&state.db, user.id, len).await?;
        }
    }

    let base_dir = get_user_base_dir(&state, &user).await?;
    let mut upload_path = String::new();
    let mut uploaded = 0;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("multipart error: {e}")))?
    {
        let name = field.name().unwrap_or("").to_owned();

        if name == "path" {
            upload_path = field
                .text()
                .await
                .map_err(|e| AppError::BadRequest(format!("failed to read path field: {e}")))?;
            continue;
        }

        if name == "file" {
            // Strip directory components from filename to prevent path injection.
            let raw_filename = field.file_name().unwrap_or("upload").to_owned();
            let filename = raw_filename
                .rsplit('/')
                .next()
                .unwrap_or(&raw_filename)
                .to_owned();

            // Reject null bytes in filename.
            if filename.contains('\0') {
                return Err(AppError::Validation(
                    "Filename contains invalid characters".to_owned(),
                ));
            }

            let dest = if upload_path.is_empty() {
                format!("/{filename}")
            } else {
                let path = upload_path.trim_end_matches('/');
                format!("{path}/{filename}")
            };

            // Body size is enforced by DefaultBodyLimit layer (256MB).
            let data = field
                .bytes()
                .await
                .map_err(|e| AppError::BadRequest(format!("failed to read file data: {e}")))?;

            // Scan risky file types BEFORE writing to final destination.
            let lower_name = filename.to_lowercase();
            let scan_extensions = [
                ".php",
                ".phtml",
                ".php7",
                ".php8",
                ".php5",
                ".phar",
                ".sh",
                ".py",
                ".pl",
                ".cgi",
                ".htaccess",
                ".svg",
            ];
            if scan_extensions.iter().any(|ext| lower_name.ends_with(ext)) {
                // Write to a temp file first so malicious content is never web-accessible.
                let tmp_path = format!("/tmp/amira_upload_{}", uuid::Uuid::new_v4());
                tokio::fs::write(&tmp_path, &data)
                    .await
                    .map_err(|e| AppError::Io(format!("failed to write temp file: {e}")))?;

                let clamscan_path = &state.config.security.clamscan_path;
                match crate::services::clamav::scan_upload_file(clamscan_path, &tmp_path).await {
                    Ok(scan_result) if scan_result.infected_files > 0 => {
                        let _ = tokio::fs::remove_file(&tmp_path).await;
                        return Err(AppError::Validation(format!(
                            "Upload rejected: malware detected in {filename}"
                        )));
                    }
                    Err(e) => {
                        let _ = tokio::fs::remove_file(&tmp_path).await;
                        tracing::error!("ClamAV scan failed for upload {filename}: {e}");
                        return Err(AppError::Internal(
                            "Malware scan failed — upload rejected for safety".into(),
                        ));
                    }
                    _ => {}
                }
                // Scan clean — move temp file to final destination.
                let _ = tokio::fs::remove_file(&tmp_path).await;
            }

            // The panel user cannot traverse a 0750 tenant home, so the write
            // goes through files::write_bytes (which resolves the path with
            // `sudo realpath` and writes as the owning hosting user).
            files::write_bytes(&base_dir, &dest, &data).await?;

            uploaded += 1;
        }
    }

    Ok(Json(serde_json::json!({ "uploaded": uploaded })))
}

async fn download_file(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Query(q): Query<PathQuery>,
) -> Result<Response, AppError> {
    let base_dir = get_user_base_dir(&state, &user).await?;
    let path = q
        .path
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("path query parameter is required".to_owned()))?;

    // 512 MB cap so a huge file cannot exhaust memory. `sudo cat` inside
    // read_bytes because `amira` cannot traverse a 0750 tenant home.
    let (filename, data) = files::read_bytes(&base_dir, path, 512 * 1024 * 1024).await?;

    // Sanitize filename for Content-Disposition header to prevent header injection.
    // Remove quotes, backslashes, control chars, and newlines.
    let safe_filename: String = filename
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\\')
        .collect();
    let safe_filename = if safe_filename.is_empty() {
        "download".to_owned()
    } else {
        safe_filename
    };

    let response = Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{safe_filename}\""),
        )
        .body(Body::from(data))
        .map_err(|e| AppError::Internal(format!("failed to build response: {e}")))?;

    Ok(response)
}

async fn create_archive(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ArchiveRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let base_dir = get_user_base_dir(&state, &user).await?;
    files::create_archive(&base_dir, &req.paths, &req.destination, &req.format).await?;
    Ok(Json(serde_json::json!({ "created": true })))
}

async fn extract_archive(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ExtractRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let base_dir = get_user_base_dir(&state, &user).await?;
    files::extract_archive(&base_dir, &req.path, &req.destination).await?;
    Ok(Json(serde_json::json!({ "extracted": true })))
}

async fn chmod_file(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ChmodRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let base_dir = get_user_base_dir(&state, &user).await?;
    files::chmod(&base_dir, &req.path, &req.mode).await?;
    Ok(Json(serde_json::json!({ "changed": true })))
}

async fn read_content(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Query(q): Query<PathQuery>,
) -> Result<Json<serde_json::Value>, AppError> {
    let base_dir = get_user_base_dir(&state, &user).await?;
    let path = q
        .path
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("path query parameter is required".to_owned()))?;

    let content = files::read_content(&base_dir, path).await?;
    Ok(Json(serde_json::json!({ "content": content })))
}

async fn write_content(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<FileContentRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let base_dir = get_user_base_dir(&state, &user).await?;
    files::write_content(&base_dir, &req.path, &req.content).await?;
    Ok(Json(serde_json::json!({ "saved": true })))
}
