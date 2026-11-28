//! Compose uploads, kept per session in `<upload_dir>/<session-hash-hex>/`.
//!
//! Each upload is `<id>` (the bytes) plus `<id>.json` (name, size, type).
//! Folders are 0700 and owned by the panel user; they go when the session
//! ends (logout, expiry, password change) and stale ones are swept daily.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::io::AsyncWriteExt;

use super::{WmError, LOG_TARGET};
use crate::config::WebmailConfig;

/// Most files one session may hold.
pub const MAX_FILES: usize = 50;
/// Used when `postconf` cannot be read.
const DEFAULT_MESSAGE_SIZE_LIMIT: u64 = 50 * 1024 * 1024;

/// Upload metadata, also the API response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Upload {
    pub id: String,
    pub filename: String,
    pub size: u64,
    pub content_type: String,
}

static MESSAGE_SIZE_LIMIT: tokio::sync::OnceCell<u64> = tokio::sync::OnceCell::const_new();

/// Postfix `message_size_limit` in bytes (read once).
pub async fn message_size_limit() -> u64 {
    *MESSAGE_SIZE_LIMIT
        .get_or_init(|| async {
            let out = tokio::process::Command::new("/usr/sbin/postconf")
                .args(["-h", "message_size_limit"])
                .output()
                .await;
            match out {
                Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .unwrap_or(DEFAULT_MESSAGE_SIZE_LIMIT),
                _ => DEFAULT_MESSAGE_SIZE_LIMIT,
            }
        })
        .await
}

/// Raw bytes that still fit in a message once base64-encoded (4/3) with
/// some room for headers.
pub async fn attachment_budget() -> u64 {
    message_size_limit().await / 100 * 73
}

fn session_dir(cfg: &WebmailConfig, id_hash: &[u8]) -> PathBuf {
    Path::new(&cfg.upload_dir).join(hex::encode(id_hash))
}

/// Upload ids are 32 lowercase hex characters.
#[must_use]
pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

async fn ensure_dir(dir: &Path) -> Result<(), WmError> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = dir.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| WmError::internal(format!("create {}: {e}", parent.display())))?;
        let _ = tokio::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).await;
    }
    match tokio::fs::create_dir(dir).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(WmError::internal(format!("create {}: {e}", dir.display()))),
    }
    tokio::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .await
        .map_err(|e| WmError::internal(format!("chmod {}: {e}", dir.display())))
}

/// List a session's uploads.
pub async fn list(cfg: &WebmailConfig, id_hash: &[u8]) -> Vec<Upload> {
    let dir = session_dir(cfg, id_hash);
    let mut out = Vec::new();
    let Ok(mut rd) = tokio::fs::read_dir(&dir).await else { return out };
    while let Ok(Some(e)) = rd.next_entry().await {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(id) = name.strip_suffix(".json") {
            if valid_id(id) {
                if let Ok(Some(u)) = meta(cfg, id_hash, id).await {
                    out.push(u);
                }
            }
        }
    }
    out
}

/// Metadata of one upload.
pub async fn meta(cfg: &WebmailConfig, id_hash: &[u8], id: &str) -> Result<Option<Upload>, WmError> {
    if !valid_id(id) {
        return Ok(None);
    }
    let path = session_dir(cfg, id_hash).join(format!("{id}.json"));
    match tokio::fs::read(&path).await {
        Ok(b) => Ok(serde_json::from_slice(&b).ok()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(WmError::internal(format!("read {}: {e}", path.display()))),
    }
}

/// Bytes and metadata of one upload.
pub async fn load(cfg: &WebmailConfig, id_hash: &[u8], id: &str) -> Result<Option<(Upload, Vec<u8>)>, WmError> {
    let Some(m) = meta(cfg, id_hash, id).await? else { return Ok(None) };
    let path = session_dir(cfg, id_hash).join(id);
    match tokio::fs::read(&path).await {
        Ok(b) => Ok(Some((m, b))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(WmError::internal(format!("read {}: {e}", path.display()))),
    }
}

/// Store one multipart field, enforcing the per-file and per-session budget.
pub async fn store(
    cfg: &WebmailConfig,
    id_hash: &[u8],
    filename: &str,
    content_type: &str,
    mut field: axum_extra::extract::multipart::Field,
) -> Result<Upload, WmError> {
    let existing = list(cfg, id_hash).await;
    if existing.len() >= MAX_FILES {
        return Err(WmError::bad_request(format!("At most {MAX_FILES} attachments")));
    }
    let budget = attachment_budget().await;
    let used: u64 = existing.iter().map(|u| u.size).sum();
    let dir = session_dir(cfg, id_hash);
    ensure_dir(&dir).await?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let path = dir.join(&id);
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .await
        .map_err(|e| WmError::internal(format!("create {}: {e}", path.display())))?;
    let mut size: u64 = 0;
    let result: Result<(), WmError> = async {
        while let Some(chunk) = field.chunk().await.map_err(|e| WmError::bad_request(format!("Upload failed: {e}")))? {
            size += chunk.len() as u64;
            if used + size > budget {
                return Err(WmError::new(
                    axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                    format!("Attachments are limited to {} MB per message", budget / 1024 / 1024),
                    "too_large",
                ));
            }
            file.write_all(&chunk).await.map_err(|e| WmError::internal(format!("write upload: {e}")))?;
        }
        file.flush().await.map_err(|e| WmError::internal(format!("write upload: {e}")))?;
        Ok(())
    }
    .await;
    if let Err(e) = result {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(e);
    }
    let upload = Upload {
        id: id.clone(),
        filename: super::mime::sanitize_filename(filename).chars().take(200).collect::<String>(),
        size,
        content_type: safe_content_type(content_type),
    };
    let upload = if upload.filename.is_empty() { Upload { filename: "attachment".to_owned(), ..upload } } else { upload };
    let meta_path = dir.join(format!("{id}.json"));
    tokio::fs::write(&meta_path, serde_json::to_vec(&upload).map_err(WmError::internal)?)
        .await
        .map_err(|e| WmError::internal(format!("write {}: {e}", meta_path.display())))?;
    Ok(upload)
}

/// `type/subtype` from a client-supplied content type, else octet-stream.
#[must_use]
pub fn safe_content_type(ct: &str) -> String {
    let ct = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let ok = ct.split_once('/').is_some_and(|(t, s)| {
        !t.is_empty()
            && !s.is_empty()
            && ct.len() <= 100
            && ct.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'+' | b'.'))
    });
    if ok { ct } else { "application/octet-stream".to_owned() }
}

/// Delete one upload. `false` when it did not exist.
pub async fn remove(cfg: &WebmailConfig, id_hash: &[u8], id: &str) -> bool {
    if !valid_id(id) {
        return false;
    }
    let dir = session_dir(cfg, id_hash);
    let a = tokio::fs::remove_file(dir.join(id)).await.is_ok();
    let b = tokio::fs::remove_file(dir.join(format!("{id}.json"))).await.is_ok();
    a || b
}

/// Delete a session's upload folder.
pub async fn remove_session_dir(cfg: &WebmailConfig, id_hash: &[u8]) {
    let dir = session_dir(cfg, id_hash);
    match tokio::fs::remove_dir_all(&dir).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(target: LOG_TARGET, path = %dir.display(), error = %e, "could not remove webmail uploads"),
    }
}

/// Delete upload folders whose session no longer exists.
pub async fn remove_stale_dirs(db: &PgPool, cfg: &WebmailConfig) {
    let Ok(mut rd) = tokio::fs::read_dir(&cfg.upload_dir).await else { return };
    while let Ok(Some(e)) = rd.next_entry().await {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(hash) = hex::decode(&name) else { continue };
        if hash.len() != 32 {
            continue;
        }
        let live: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM webmail_sessions WHERE id_hash = $1")
            .bind(&hash)
            .fetch_optional(db)
            .await
            .unwrap_or(Some((1,)));
        if live.is_none() {
            remove_session_dir(cfg, &hash).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_types() {
        assert!(valid_id(&uuid::Uuid::new_v4().simple().to_string()));
        assert!(!valid_id("../../etc/passwd"));
        assert!(!valid_id("ABCDEF0123456789ABCDEF0123456789"));
        assert_eq!(safe_content_type("image/PNG; charset=x"), "image/png");
        assert_eq!(safe_content_type("text/html\r\nX: y"), "application/octet-stream");
        assert_eq!(safe_content_type(""), "application/octet-stream");
    }
}
