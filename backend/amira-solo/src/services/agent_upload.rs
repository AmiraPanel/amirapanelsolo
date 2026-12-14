//! Large file uploads for AI agents.
//!
//! MCP tools carry file contents inside the conversation, which is fine for
//! source files and hopeless for a project archive, images or a database
//! dump. An agent with a terminal (Claude Code, Cursor, Codex…) asks for an
//! upload session instead (`upload_open`), runs the command it gets back, and
//! the file travels over plain HTTPS in pieces, outside the conversation:
//!
//! - The session is for one file: the agent states its destination, size
//!   and SHA-256 up front. Only those bytes are accepted, so a token seen by
//!   someone else still cannot put other content on the server.
//! - The token is returned only to the agent (the MCP tool result), travels
//!   in a header — never in the URL, so it is not in access logs — and is
//!   stored hashed. The first piece pins the session to the uploader's IP.
//! - Pieces are at most [`MAX_CHUNK_BYTES`] (below Cloudflare's 100 MB request
//!   limit) and must arrive in order; an interrupted upload resumes from
//!   the offset the server reports.
//! - When the last byte arrives the session turns `processing` and the rest
//!   runs in the background — checksum, ClamAV for risky file types, the
//!   file written into the site as its owner, then optionally unpacked or
//!   imported into a database — because for big files that takes longer
//!   than a proxied request may last (Cloudflare gives up after 100 s), and
//!   a dropped request must not cut it short. The command the agent runs
//!   waits for `complete` or `failed`. A session also closes on cancel,
//!   after [`IDLE_MINUTES`] without a piece, or at its deadline; partial
//!   data is deleted.
//!
//! People use the File Manager; sessions are opened through MCP (API key or
//! OAuth connection).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::state::AppState;

/// Largest piece accepted in one request (Cloudflare's proxy refuses
/// request bodies above 100 MB on its free plan).
pub const MAX_CHUNK_BYTES: usize = 64 * 1024 * 1024;
/// Largest file one session accepts.
pub const MAX_FILE_BYTES: u64 = 20 * 1024 * 1024 * 1024;
/// A session without a piece for this long is closed.
pub const IDLE_MINUTES: i64 = 15;
/// Open sessions per account.
const MAX_OPEN_PER_ACCOUNT: i64 = 3;
/// Staging directory, private to the panel user.
const STAGING_DIR: &str = "/opt/amira-solo/tmp/agent-uploads";
/// File names ClamAV looks at before they are written into a site.
const SCAN_EXTENSIONS: &[&str] = &[
    ".php", ".phtml", ".php7", ".php8", ".php5", ".phar", ".sh", ".py", ".pl", ".cgi", ".htaccess",
    ".svg", ".zip", ".tar", ".gz", ".tgz", ".jar",
];

/// Sessions a request is currently writing to (one writer per session).
static BUSY: LazyLock<Mutex<HashSet<Uuid>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

#[derive(Debug, Clone, sqlx::FromRow)]
struct Row {
    id: Uuid,
    account_id: Uuid,
    domain_id: Uuid,
    dest_path: String,
    size_bytes: i64,
    sha256: String,
    token_hash: String,
    overwrite: bool,
    extract: bool,
    import_db_id: Option<Uuid>,
    received_bytes: i64,
    client_ip: Option<String>,
    status: String,
    error: Option<String>,
    result: Option<Value>,
    expires_at: DateTime<Utc>,
}

/// What the agent and the REST status endpoint see.
#[derive(Debug, Serialize)]
pub struct UploadStatus {
    pub id: Uuid,
    pub status: String,
    pub path: String,
    pub size_bytes: i64,
    pub received_bytes: i64,
    pub expires_at: DateTime<Utc>,
    pub error: Option<String>,
    pub result: Option<Value>,
}

impl From<&Row> for UploadStatus {
    fn from(r: &Row) -> Self {
        Self {
            id: r.id,
            status: r.status.clone(),
            path: r.dest_path.clone(),
            size_bytes: r.size_bytes,
            received_bytes: r.received_bytes,
            expires_at: r.expires_at,
            error: r.error.clone(),
            result: r.result.clone(),
        }
    }
}

pub struct OpenRequest<'a> {
    pub domain: &'a str,
    pub path: &'a str,
    pub size: u64,
    pub sha256: &'a str,
    pub overwrite: bool,
    pub extract: bool,
    pub import_into: Option<&'a str>,
}

fn staging_path(id: Uuid) -> PathBuf {
    Path::new(STAGING_DIR).join(format!("{id}.part"))
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A destination inside the site: relative, no `..`, no hidden traversal.
fn valid_dest(path: &str) -> bool {
    let p = path.trim_start_matches('/');
    !p.is_empty()
        && !p.ends_with('/')
        && p.len() <= 1024
        && !p.contains('\0')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Time allowed for the whole upload: 30 minutes plus 0.5 MB/s, at most a day.
fn deadline_for(size: u64) -> chrono::Duration {
    let secs = 1800 + (size / (512 * 1024)) as i64;
    chrono::Duration::seconds(secs.min(86_400))
}

pub(crate) async fn panel_base_url(db: &PgPool) -> String {
    let host: Option<String> = sqlx::query_scalar(
        "SELECT value FROM panel_settings WHERE key = 'hostname' AND value <> ''",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    format!("https://{}", host.unwrap_or_else(|| "localhost".to_owned()))
}

/// The commands the agent runs: resumable, in pieces, on Linux or macOS.
fn upload_command(url: &str, token: &str, local_hint: &str) -> String {
    format!(
        "F='{local_hint}'; U='{url}'; T='{token}'\n\
         S=$(stat -c%s \"$F\" 2>/dev/null || stat -f%z \"$F\"); O=$(curl -fsS -H \"X-Upload-Token: $T\" \"$U?offset\"); N=0\n\
         while [ \"$O\" -lt \"$S\" ]; do\n\
         \x20 R=$(tail -c +$((O+1)) \"$F\" | head -c {MAX_CHUNK_BYTES} | curl -fsS -X PUT -H \"X-Upload-Token: $T\" -H \"Upload-Offset: $O\" --data-binary @- \"$U?offset\") && O=$R && N=0 || {{ N=$((N+1)); [ $N -gt 5 ] && break; sleep 5; O=$(curl -fsS -H \"X-Upload-Token: $T\" \"$U?offset\") || break; }}\n\
         done\n\
         while R=$(curl -fsS -H \"X-Upload-Token: $T\" \"$U\"); do case \"$R\" in *'\"status\":\"processing\"'*) sleep 5;; *) echo \"$R\"; break;; esac; done"
    )
}

/// `upload_open`: create a session for one file.
pub async fn open(state: &Arc<AppState>, user: &AuthUser, req: OpenRequest<'_>) -> Result<Value, AppError> {
    // Every MCP caller may open one: an API key, or an OAuth connection
    // (claude.ai / Claude Desktop connectors carry no API key — requiring
    // one refused them, and agents told the user to upload by hand). The
    // session's own protections (one file with its SHA-256, header-only
    // token, IP pin) do not depend on how the agent signed in.
    let api_key_id = user.api_key_id;
    if req.size == 0 || req.size > MAX_FILE_BYTES {
        return Err(AppError::Validation(format!(
            "size must be between 1 byte and {} GB",
            MAX_FILE_BYTES / (1024 * 1024 * 1024)
        )));
    }
    let sha256 = req.sha256.trim().to_ascii_lowercase();
    if !valid_sha256(&sha256) {
        return Err(AppError::Validation(
            "sha256 must be the file's SHA-256 in hex (sha256sum FILE, or shasum -a 256 FILE on macOS)".to_owned(),
        ));
    }
    let dest = req.path.trim_start_matches('/').to_owned();
    if !valid_dest(&dest) {
        return Err(AppError::Validation(
            "path must be a file path inside the site, e.g. wp-content/uploads/media.zip".to_owned(),
        ));
    }
    if req.extract && req.import_into.is_some() {
        return Err(AppError::Validation("Choose either extract or import_into, not both.".to_owned()));
    }
    let lower = dest.to_ascii_lowercase();
    if req.extract
        && ![".zip", ".tar.gz", ".tgz", ".tar"].iter().any(|e| lower.ends_with(e))
    {
        return Err(AppError::Validation("extract works for .zip, .tar, .tar.gz and .tgz files".to_owned()));
    }

    let (docroot, _sys_user, domain) =
        crate::mcp::tools::deploy::resolve_domain_context(req.domain, user, state).await?;
    let target = crate::services::files::resolve_safe_path_new(&docroot, &dest).await?;
    if !req.overwrite && crate::services::files::exists(&docroot, &dest).await {
        return Err(AppError::Conflict(format!(
            "{dest} already exists in {}; pass overwrite: true to replace it",
            req.domain
        )));
    }
    drop(target);

    let import_db_id = match req.import_into {
        None => None,
        Some(name) => {
            if !(lower.ends_with(".sql") || lower.ends_with(".sql.gz")) {
                return Err(AppError::Validation("import_into needs a .sql or .sql.gz file".to_owned()));
            }
            if req.size > crate::services::db_client::MAX_IMPORT_BYTES as u64 {
                return Err(AppError::Validation(format!(
                    "Database imports through the panel are limited to {} MB; split the dump or import it from the terminal.",
                    crate::services::db_client::MAX_IMPORT_BYTES / (1024 * 1024)
                )));
            }
            let id: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM databases WHERE account_id = $1 AND (name = $2 OR id::text = $2) LIMIT 1",
            )
            .bind(user.id)
            .bind(name)
            .fetch_optional(&state.db)
            .await?;
            Some(id.ok_or_else(|| AppError::Validation(format!("No database named {name} in this account")))?)
        }
    };

    let open_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM agent_uploads WHERE account_id = $1 AND status IN ('open', 'processing')",
    )
    .bind(user.id)
    .fetch_one(&state.db)
    .await?;
    if open_count >= MAX_OPEN_PER_ACCOUNT {
        return Err(AppError::Conflict(format!(
            "{open_count} uploads are already open for this account; finish or cancel one first (upload_status / upload_cancel)"
        )));
    }

    tokio::fs::create_dir_all(STAGING_DIR)
        .await
        .map_err(|e| AppError::Io(format!("staging directory: {e}")))?;
    let _ = tokio::fs::set_permissions(STAGING_DIR, std::os::unix::fs::PermissionsExt::from_mode(0o700)).await;
    let free = fs2::available_space(STAGING_DIR).unwrap_or(u64::MAX);
    let needed = req.size.saturating_mul(if req.extract { 4 } else { 2 });
    if free < needed {
        return Err(AppError::Validation(format!(
            "Not enough disk space: {} MB free, about {} MB needed",
            free / (1024 * 1024),
            needed / (1024 * 1024)
        )));
    }

    let token = hex::encode(rand::random::<[u8; 32]>());
    let expires_at = Utc::now() + deadline_for(req.size);
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO agent_uploads (account_id, api_key_id, domain_id, dest_path, size_bytes, sha256, token_hash, \
         overwrite, extract, import_db_id, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id",
    )
    .bind(user.id)
    .bind(api_key_id)
    .bind(domain.id)
    .bind(&dest)
    .bind(i64::try_from(req.size).unwrap_or(i64::MAX))
    .bind(&sha256)
    .bind(hash_token(&token))
    .bind(req.overwrite)
    .bind(req.extract)
    .bind(import_db_id)
    .bind(expires_at)
    .fetch_one(&state.db)
    .await?;
    tracing::info!(upload_id = %id, domain = req.domain, path = %dest, size = req.size, "agent upload opened");

    let url = format!("{}/api/v1/agent-upload/{id}", panel_base_url(&state.db).await);
    let local = Path::new(&dest).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    Ok(json!({
        "upload_id": id,
        "url": url,
        "token": token,
        "expires_at": expires_at,
        "chunk_bytes": MAX_CHUNK_BYTES,
        "how_to_upload": format!(
            "Run these commands in a terminal on the machine that has the file (replace the file path in F if it is not ./{local}). \
             They send the file in {} MB pieces, resume after a dropped connection, and print the final result. \
             Keep the token to yourself: it goes only in the X-Upload-Token header.",
            MAX_CHUNK_BYTES / (1024 * 1024)
        ),
        "command": upload_command(&url, &token, &format!("./{local}")),
        "protocol": {
            "status": "GET {url}  (header X-Upload-Token) → JSON; GET {url}?offset → bytes received so far",
            "piece": "PUT {url}?offset with headers X-Upload-Token and Upload-Offset: <bytes already sent>, body = next piece (max chunk_bytes) → new offset",
            "cancel": "DELETE {url} (header X-Upload-Token), or the upload_cancel tool",
            "finish": "after the last piece the status is \"processing\" until it becomes \"complete\" or \"failed\" (with error)",
        },
        "after_upload": if req.extract { "the archive is unpacked next to it" } else if import_db_id.is_some() { "the dump is imported into the database, then removed" } else { "the file is placed at path" },
    }))
}

async fn load(db: &PgPool, id: Uuid) -> Result<Row, AppError> {
    sqlx::query_as::<_, Row>("SELECT * FROM agent_uploads WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// The session a request's token opens; anything else is "not found".
async fn authorize(db: &PgPool, id: Uuid, token: &str) -> Result<Row, AppError> {
    let row = load(db, id).await.map_err(|_| AppError::NotFound)?;
    let given = hash_token(token.trim());
    if token.trim().is_empty() || !bool::from(subtle_eq(given.as_bytes(), row.token_hash.as_bytes())) {
        return Err(AppError::NotFound);
    }
    if !session_still_valid(db, id).await? {
        return Err(AppError::Forbidden);
    }
    Ok(row)
}

/// The upload token is no stronger than what created it: once the API key
/// is revoked or expired, the account suspended, or its password (or sign-in
/// email) changed after the session was opened, the session stops too.
/// Checked on every request AND again when the received file is put in
/// place (the last piece may be followed by a long scan).
async fn session_still_valid(db: &PgPool, id: Uuid) -> Result<bool, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT a.status = 'active' \
             AND (a.password_changed_at IS NULL OR u.created_at >= date_trunc('second', a.password_changed_at)) \
             AND (u.api_key_id IS NULL OR EXISTS ( \
             SELECT 1 FROM api_keys k WHERE k.id = u.api_key_id AND k.is_revoked = FALSE \
             AND (k.expires_at IS NULL OR k.expires_at > NOW()))) \
         FROM agent_uploads u JOIN accounts a ON a.id = u.account_id WHERE u.id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?
    .unwrap_or(false))
}

fn subtle_eq(a: &[u8], b: &[u8]) -> std::primitive::bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// REST: status of a session (token-authorised).
pub async fn status_by_token(db: &PgPool, id: Uuid, token: &str) -> Result<UploadStatus, AppError> {
    Ok(UploadStatus::from(&authorize(db, id, token).await?))
}

/// MCP: status of a session of the calling account.
pub async fn status_for_user(db: &PgPool, user: &AuthUser, id: Uuid) -> Result<UploadStatus, AppError> {
    let row = load(db, id).await?;
    if row.account_id != user.id {
        return Err(AppError::NotFound);
    }
    Ok(UploadStatus::from(&row))
}

/// Close a session that is still `from` (open or processing) and delete its
/// staged data.
async fn close(db: &PgPool, id: Uuid, from: &str, status: &str, error: Option<&str>, result: Option<Value>) {
    let _ = sqlx::query(
        "UPDATE agent_uploads SET status = $2, error = $3, result = $4, closed_at = NOW(), last_activity = NOW() \
         WHERE id = $1 AND status = $5",
    )
    .bind(id)
    .bind(status)
    .bind(error)
    .bind(result)
    .bind(from)
    .execute(db)
    .await;
    let _ = tokio::fs::remove_file(staging_path(id)).await;
}

/// Cancel (REST with the token, or MCP for the owning account).
pub async fn cancel(db: &PgPool, id: Uuid, token: Option<&str>, user: Option<&AuthUser>) -> Result<UploadStatus, AppError> {
    let row = match (token, user) {
        (Some(t), _) => authorize(db, id, t).await?,
        (None, Some(u)) => {
            let r = load(db, id).await?;
            if r.account_id != u.id {
                return Err(AppError::NotFound);
            }
            r
        }
        _ => return Err(AppError::NotFound),
    };
    if row.status == "open" {
        close(db, id, "open", "cancelled", None, None).await;
        tracing::info!(upload_id = %id, "agent upload cancelled");
    }
    Ok(UploadStatus::from(&load(db, id).await?))
}

struct BusyGuard(Uuid);
impl Drop for BusyGuard {
    fn drop(&mut self) {
        if let Ok(mut b) = BUSY.lock() {
            b.remove(&self.0);
        }
    }
}

/// REST: one piece at `offset`. Returns the session after it (complete when
/// this was the last piece).
pub async fn put_piece(
    state: &Arc<AppState>,
    id: Uuid,
    token: &str,
    offset: u64,
    client_ip: Option<String>,
    bytes: &[u8],
) -> Result<UploadStatus, AppError> {
    use tokio::io::AsyncWriteExt;
    let row = authorize(&state.db, id, token).await?;
    if row.status != "open" {
        return Err(AppError::Conflict(format!("This upload is {}.", row.status)));
    }
    if Utc::now() > row.expires_at {
        close(&state.db, id, "open", "expired", Some("deadline passed"), None).await;
        return Err(AppError::Conflict("This upload has expired; open a new one.".to_owned()));
    }
    match (&row.client_ip, &client_ip) {
        (Some(pinned), Some(ip)) if pinned != ip => {
            tracing::warn!(upload_id = %id, %pinned, %ip, "agent upload piece from another address refused");
            return Err(AppError::Forbidden);
        }
        // Pinned to an address, and this piece has none known: refused too.
        (Some(pinned), None) => {
            tracing::warn!(upload_id = %id, %pinned, "agent upload piece without a known address refused");
            return Err(AppError::Forbidden);
        }
        (None, Some(ip)) => {
            sqlx::query("UPDATE agent_uploads SET client_ip = $2 WHERE id = $1 AND client_ip IS NULL")
                .bind(id)
                .bind(ip)
                .execute(&state.db)
                .await?;
        }
        _ => {}
    }
    if bytes.len() > MAX_CHUNK_BYTES {
        return Err(AppError::Validation(format!("A piece may be at most {MAX_CHUNK_BYTES} bytes.")));
    }
    {
        let mut busy = BUSY.lock().map_err(|_| AppError::Internal("upload lock poisoned".to_owned()))?;
        if !busy.insert(id) {
            return Err(AppError::Conflict("Another piece of this upload is being written; retry.".to_owned()));
        }
    }
    let _guard = BusyGuard(id);

    let path = staging_path(id);
    let current = tokio::fs::metadata(&path).await.map(|m| m.len()).unwrap_or(0);
    if offset != current {
        return Err(AppError::Conflict(format!(
            "Piece out of order: the server has {current} bytes, this piece starts at {offset}."
        )));
    }
    let total = current + bytes.len() as u64;
    if total > row.size_bytes as u64 {
        return Err(AppError::Validation("More data than the announced file size.".to_owned()));
    }
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&path)
        .await
        .map_err(|e| AppError::Io(format!("could not write the upload: {e}")))?;
    file.write_all(bytes).await.map_err(|e| AppError::Io(format!("could not write the upload: {e}")))?;
    file.flush().await.map_err(|e| AppError::Io(e.to_string()))?;
    drop(file);
    sqlx::query("UPDATE agent_uploads SET received_bytes = $2, last_activity = NOW() WHERE id = $1")
        .bind(id)
        .bind(i64::try_from(total).unwrap_or(i64::MAX))
        .execute(&state.db)
        .await?;

    if total == row.size_bytes as u64 {
        let claimed = sqlx::query(
            "UPDATE agent_uploads SET status = 'processing', last_activity = NOW() WHERE id = $1 AND status = 'open'",
        )
        .bind(id)
        .execute(&state.db)
        .await?
        .rows_affected();
        if claimed == 1 {
            let state = state.clone();
            let row = row.clone();
            tokio::spawn(async move { finish(&state, &row).await });
        }
    }
    Ok(UploadStatus::from(&load(&state.db, id).await?))
}

async fn sha256_file(path: &Path) -> Result<String, AppError> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<String> {
        use std::io::Read;
        let mut f = std::fs::File::open(path)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Ok(hex::encode(h.finalize()))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?
    .map_err(|e| AppError::Io(e.to_string()))
}

/// The last byte arrived (session `processing`): verify, scan, place, then
/// extract or import. Always closes the session (complete or failed) and
/// removes the staging file.
async fn finish(state: &Arc<AppState>, row: &Row) {
    let id = row.id;
    match finish_inner(state, row).await {
        Ok(result) => {
            tracing::info!(upload_id = %id, path = %row.dest_path, "agent upload complete");
            close(&state.db, id, "processing", "complete", None, Some(result)).await;
        }
        Err(e) => {
            let msg = match &e {
                AppError::Validation(m) | AppError::Conflict(m) => m.clone(),
                AppError::Busy(m) => (*m).to_owned(),
                other => other.to_string(),
            };
            tracing::warn!(upload_id = %id, error = %msg, "agent upload failed");
            close(&state.db, id, "processing", "failed", Some(&msg), None).await;
        }
    }
}

async fn finish_inner(state: &Arc<AppState>, row: &Row) -> Result<Value, AppError> {
    if !session_still_valid(&state.db, row.id).await? {
        return Err(AppError::Validation(
            "The upload's API key was revoked, the account suspended or its password changed; the file was discarded.".to_owned(),
        ));
    }
    let staged = staging_path(row.id);
    let got = sha256_file(&staged).await?;
    if got != row.sha256 {
        return Err(AppError::Validation(format!(
            "SHA-256 mismatch: expected {}, the received file has {got}. The upload was discarded.",
            row.sha256
        )));
    }
    let lower = row.dest_path.to_ascii_lowercase();
    if SCAN_EXTENSIONS.iter().any(|e| lower.ends_with(e)) {
        let scan = crate::services::clamav::scan_staged_agent_upload(
            &state.config.security.clamscan_path,
            &staged.to_string_lossy(),
        )
        .await?;
        if scan.infected_files > 0 {
            return Err(AppError::Validation("Malware was detected in the file; it was discarded.".to_owned()));
        }
    }

    // Checked again after the (possibly long) scan, right before the file
    // reaches the site.
    if !session_still_valid(&state.db, row.id).await? {
        return Err(AppError::Validation(
            "The upload's API key was revoked, the account suspended or its password changed; the file was discarded.".to_owned(),
        ));
    }
    let domain: crate::models::Domain = sqlx::query_as("SELECT * FROM domains WHERE id = $1")
        .bind(row.domain_id)
        .fetch_one(&state.db)
        .await?;
    let account = crate::services::accounts::get_account(&state.db, row.account_id).await?;
    let sys_user = account
        .system_username
        .clone()
        .ok_or_else(|| AppError::Internal("Account has no system username".to_owned()))?;
    let configured = domain.document_root.clone().unwrap_or_else(|| {
        format!("{}/{}/public_html/{}", state.config.paths.home_base, sys_user, domain.domain)
    });
    let docroot =
        crate::services::domains::prepare_document_root(&state.config.paths.home_base, &sys_user, &configured).await?;
    if !row.overwrite && crate::services::files::exists(&docroot, &row.dest_path).await {
        return Err(AppError::Conflict(format!("{} appeared meanwhile; not overwritten.", row.dest_path)));
    }
    crate::services::files::write_from_staged(&docroot, &row.dest_path, &staged).await?;
    let mut result = json!({ "path": row.dest_path, "domain": domain.domain, "size_bytes": row.size_bytes, "sha256": row.sha256 });

    if row.extract {
        let parent = Path::new(&row.dest_path)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "/".to_owned());
        crate::services::files::extract_archive(&docroot, &row.dest_path, &parent).await?;
        result["extracted_to"] = json!(parent);
    } else if let Some(db_id) = row.import_db_id {
        let owner = AuthUser {
            id: row.account_id,
            email: account.email.clone(),
            role: account.role.clone(),
            is_api_key: false,
            api_key_id: None,
            api_permissions: None,
        };
        let d = crate::services::db_client::resolve(&state.db, &owner, db_id).await?;
        let bytes = tokio::fs::read(&staged).await.map_err(|e| AppError::Io(e.to_string()))?;
        let outcome = crate::services::db_client::import(state, &d, bytes).await?;
        let _ = crate::services::files::delete(&docroot, &row.dest_path).await;
        result["import"] = json!({ "database": d.name, "ok": outcome.ok, "output": outcome.output });
        if !outcome.ok {
            return Err(AppError::Validation(format!("The import into {} failed: {}", d.name, outcome.output)));
        }
        result["path"] = Value::Null;
    }
    Ok(result)
}

/// Every minute: close sessions that went idle or passed their deadline.
pub async fn expire_task(db: PgPool) {
    // Sessions this process was still processing when it stopped cannot
    // finish any more: fail them and delete their staged data.
    let interrupted: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE agent_uploads SET status = 'failed', error = 'the panel restarted while processing the upload', \
         closed_at = NOW() WHERE status = 'processing' RETURNING id",
    )
    .fetch_all(&db)
    .await
    .unwrap_or_default();
    for id in interrupted {
        let _ = tokio::fs::remove_file(staging_path(id)).await;
    }
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let stale: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM agent_uploads WHERE status = 'open' \
             AND (expires_at < NOW() OR last_activity < NOW() - make_interval(mins => $1))",
        )
        .bind(i32::try_from(IDLE_MINUTES).unwrap_or(15))
        .fetch_all(&db)
        .await
        .unwrap_or_default();
        for id in stale {
            let busy = BUSY.lock().map(|b| b.contains(&id)).unwrap_or(true);
            if !busy {
                close(&db, id, "open", "expired", Some("no piece arrived in time"), None).await;
                tracing::info!(upload_id = %id, "agent upload expired");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_stay_inside_the_site() {
        assert!(valid_dest("wp-content/uploads/media.zip"));
        assert!(valid_dest("/backup.sql.gz"));
        for bad in ["", "a/../b", "../x", "dir/", "a//b", "./x"] {
            assert!(!valid_dest(bad), "{bad}");
        }
    }

    #[test]
    fn checksums_and_tokens() {
        assert!(valid_sha256(&"a".repeat(64)));
        assert!(!valid_sha256(&"A".repeat(64)));
        assert!(!valid_sha256("abc"));
        assert_eq!(hash_token("x").len(), 64);
        assert!(subtle_eq(b"abc", b"abc"));
        assert!(!subtle_eq(b"abc", b"abd"));
        assert!(!subtle_eq(b"abc", b"ab"));
    }

    #[test]
    fn deadline_grows_with_size_and_is_capped() {
        assert_eq!(deadline_for(0).num_seconds(), 1800);
        assert!(deadline_for(10 * 1024 * 1024 * 1024).num_seconds() > 1800);
        assert_eq!(deadline_for(u64::MAX / 2).num_seconds(), 86_400);
    }

    #[test]
    fn the_command_keeps_the_token_out_of_the_url() {
        let c = upload_command("https://p.example/api/v1/agent-upload/1", "tok", "./f.zip");
        assert!(c.contains("X-Upload-Token: $T"));
        assert!(!c.contains("?token="));
        assert!(c.contains("Upload-Offset: $O"));
        assert!(c.contains(r#"*'"status":"processing"'*) sleep 5;;"#));
    }
}
