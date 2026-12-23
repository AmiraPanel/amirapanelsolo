//! Amira Webmail — the mail client built into the panel (Solo 1.11, ported from Amira Pro 1.13/1.14).
//!
//! The panel never stores a mailbox
//! password: the user's password is checked once with an IMAP LOGIN as that
//! user, and every later IMAP / ManageSieve / submission connection logs in
//! as `<mailbox>*<master_user>` (Dovecot master passdb restricted to
//! loopback). The browser holds only a random session id (cookie
//! `amira_wm`); the database keeps its SHA-256.
//!
//! Modules:
//! - [`stream`]: TCP + STARTTLS transport shared by IMAP and ManageSieve
//! - [`imap`]: connection pool, folders, message list/fetch/flags/move, IDLE
//! - [`mime`]: BODYSTRUCTURE walking, part decoding, previews
//! - [`sanitize`]: HTML mail sanitizer (ammonia + CSS filter + cid rewrite)
//! - [`compose`]: compose validation, MIME building, submission
//! - [`sieve`]: ManageSieve client, the vacation script and the active script
//! - [`filters`]: mail filter rules → Sieve (phase 2)
//! - [`vcard`]: vCard / CSV contacts import and vCard export
//! - [`roundcube`]: one-time import of Roundcube address books and identities
//! - [`session`]: cookie sessions, CSRF rule, login throttling
//! - [`contacts`], [`settings`], [`uploads`]: per-mailbox data

pub mod compose;
pub mod contacts;
pub mod filters;
pub mod image_proxy;
pub mod imap;
pub mod limiter;
#[cfg(test)]
mod live_tests;
pub mod mime;
pub mod roundcube;
pub mod sanitize;
pub mod search;
pub mod session;
pub mod settings;
pub mod sieve;
pub mod sso;
pub mod stream;
pub mod uploads;
pub mod utf7;
pub mod vcard;
pub mod vhost;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;

use crate::config::WebmailConfig;
use crate::error::AppError;

pub use limiter::SlidingWindow;

/// Tracing target for webmail events. The fail2ban jail `amira-webmail`
/// matches the login-failure line logged under it.
pub const LOG_TARGET: &str = "webmail";

/// Shared webmail runtime: configuration, IMAP pool and throttles.
pub struct Webmail {
    pub cfg: Arc<WebmailConfig>,
    pub pool: imap::ImapPool,
    /// Caps the IMAP IDLE connections held open by SSE streams.
    pub idle_slots: Arc<tokio::sync::Semaphore>,
    /// Login failures per mailbox: 5 per 10 minutes.
    pub mailbox_failures: SlidingWindow,
    /// Messages sent per mailbox per hour.
    pub sends: SlidingWindow,
    /// Key for the short-lived tokens on inline-image URLs (see
    /// [`session::inline_token`]); random per process.
    pub token_key: [u8; 32],
    /// Whether submission accepted the master-user SASL login last time:
    /// 0 = unknown, 1 = works, 2 = refused (use local sendmail).
    pub smtp_master_state: std::sync::atomic::AtomicU8,
    /// Remote-image proxy (signed links, SSRF-guarded fetch, disk cache).
    pub images: image_proxy::Proxy,
}

impl std::fmt::Debug for Webmail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Webmail").field("cfg", &self.cfg).finish_non_exhaustive()
    }
}

/// Maximum login failures per mailbox inside [`MAILBOX_FAILURE_WINDOW`].
pub const MAILBOX_FAILURE_LIMIT: usize = 5;
/// Window for [`MAILBOX_FAILURE_LIMIT`].
pub const MAILBOX_FAILURE_WINDOW: Duration = Duration::from_secs(600);

impl Webmail {
    /// Build the runtime when `[webmail]` is usable; `None` keeps webmail off
    /// (every route answers 503).
    pub fn from_config(cfg: Option<&WebmailConfig>) -> Option<Arc<Self>> {
        let cfg = cfg?;
        if !cfg.is_usable() {
            tracing::warn!(target: LOG_TARGET, "[webmail] has no master_password; webmail is disabled");
            return None;
        }
        let cfg = Arc::new(cfg.clone());
        let mut token_key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut token_key);
        Some(Arc::new(Self {
            pool: imap::ImapPool::new(cfg.clone()),
            idle_slots: Arc::new(tokio::sync::Semaphore::new(cfg.max_idle_connections.max(1))),
            mailbox_failures: SlidingWindow::new(MAILBOX_FAILURE_WINDOW),
            sends: SlidingWindow::new(Duration::from_secs(3600)),
            token_key,
            smtp_master_state: std::sync::atomic::AtomicU8::new(0),
            images: image_proxy::Proxy::new(&cfg.master_password, &cfg.image_cache_dir),
            cfg,
        }))
    }

    /// Background upkeep: idle IMAP connections, expired sessions and their
    /// upload folders, limiter memory, orphaned rows of deleted mailboxes.
    pub fn spawn_maintenance(self: &Arc<Self>, db: PgPool) {
        let _ = ALERT_DB.set(db.clone());
        let wm = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            let mut n: u64 = 0;
            loop {
                tick.tick().await;
                n += 1;
                wm.pool.reap_idle().await;
                wm.mailbox_failures.prune();
                wm.sends.prune();
                if n % 10 == 1 {
                    wm.images.maintain().await;
                }
                if n % 5 == 1 {
                    match session::purge_expired(&db, &wm.cfg).await {
                        Ok(gone) => {
                            for id_hash in gone {
                                wm.pool.drop_session(&id_hash);
                                uploads::remove_session_dir(&wm.cfg, &id_hash).await;
                            }
                        }
                        Err(e) => tracing::warn!(target: LOG_TARGET, error = %e, "webmail session purge failed"),
                    }
                    if let Err(e) = sso::purge(&db).await {
                        tracing::warn!(target: LOG_TARGET, error = %e, "webmail SSO token purge failed");
                    }
                }
                if n % 360 == 1 {
                    // Rows of mailboxes deleted by paths that do not call the
                    // cleanup hook (domain or hosting-account deletion).
                    if let Err(e) = purge_orphans(&db).await {
                        tracing::warn!(target: LOG_TARGET, error = %e, "webmail orphan purge failed");
                    }
                    uploads::remove_stale_dirs(&db, &wm.cfg).await;
                }
            }
        });
    }
}

/// Remove sessions, contacts and settings whose mailbox no longer exists.
async fn purge_orphans(db: &PgPool) -> Result<(), sqlx::Error> {
    for table in ["webmail_contacts", "webmail_settings"] {
        sqlx::query(&format!(
            "DELETE FROM {table} t WHERE NOT EXISTS \
             (SELECT 1 FROM email_accounts a WHERE lower(a.email) = t.mailbox)"
        ))
        .execute(db)
        .await?;
    }
    sqlx::query(
        "DELETE FROM webmail_sessions s WHERE NOT EXISTS \
         (SELECT 1 FROM email_accounts a WHERE lower(a.email) = s.email AND a.is_active = TRUE)",
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Remove every webmail row of a mailbox (it was deleted).
pub async fn purge_mailbox(db: &PgPool, email: &str) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    let mailbox = email.trim().to_lowercase();
    let ids = end_all_sessions(db, &mailbox, None).await?;
    sqlx::query("DELETE FROM webmail_contacts WHERE mailbox = $1")
        .bind(&mailbox)
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM webmail_settings WHERE mailbox = $1")
        .bind(&mailbox)
        .execute(db)
        .await?;
    Ok(ids)
}

/// End the sessions of a mailbox, except `keep` (the caller's own session).
/// Returns the ended session hashes so pooled connections can be closed.
pub async fn end_all_sessions(
    db: &PgPool,
    email: &str,
    keep: Option<&[u8]>,
) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    let mailbox = email.trim().to_lowercase();
    let rows: Vec<(Vec<u8>,)> = match keep {
        Some(k) => {
            sqlx::query_as(
                "DELETE FROM webmail_sessions WHERE email = $1 AND id_hash <> $2 RETURNING id_hash",
            )
            .bind(&mailbox)
            .bind(k)
            .fetch_all(db)
            .await?
        }
        None => {
            sqlx::query_as("DELETE FROM webmail_sessions WHERE email = $1 RETURNING id_hash")
                .bind(&mailbox)
                .fetch_all(db)
                .await?
        }
    };
    Ok(rows.into_iter().map(|(h,)| h).collect())
}

/// Hook for the panel's mailbox code paths (password change, disable,
/// delete): end the webmail sessions of `email` and close their pooled IMAP
/// connections. Rows go even when webmail is not configured on this server.
pub async fn on_mailbox_credentials_changed(db: &PgPool, email: &str) {
    match end_all_sessions(db, email, None).await {
        Ok(ids) => close_pooled(&ids).await,
        Err(e) => tracing::warn!(target: LOG_TARGET, error = %e, email, "could not end webmail sessions"),
    }
}

/// Hook for mailbox deletion: sessions, contacts and settings are removed.
pub async fn on_mailbox_deleted(db: &PgPool, email: &str) {
    match purge_mailbox(db, email).await {
        Ok(ids) => close_pooled(&ids).await,
        Err(e) => tracing::warn!(target: LOG_TARGET, error = %e, email, "could not remove webmail data"),
    }
}

/// Hook for domain deletion: every webmail row of the domain's mailboxes.
pub async fn on_domain_deleted(db: &PgPool, domain: &str) {
    let domain = domain.trim().to_lowercase();
    if domain.is_empty() || domain.contains(['%', '_', '\\']) {
        return;
    }
    let pattern = format!("%@{domain}");
    let ids: Vec<(Vec<u8>,)> = sqlx::query_as(
        "DELETE FROM webmail_sessions WHERE email LIKE $1 RETURNING id_hash",
    )
    .bind(&pattern)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for table in ["webmail_contacts", "webmail_settings"] {
        let _ = sqlx::query(&format!("DELETE FROM {table} WHERE mailbox LIKE $1"))
            .bind(&pattern)
            .execute(db)
            .await;
    }
    let ids: Vec<Vec<u8>> = ids.into_iter().map(|(h,)| h).collect();
    close_pooled(&ids).await;
}

async fn close_pooled(ids: &[Vec<u8>]) {
    if let Some(wm) = runtime() {
        for id in ids {
            wm.pool.drop_session(id);
            uploads::remove_session_dir(&wm.cfg, id).await;
        }
    }
}

static RUNTIME: std::sync::OnceLock<Arc<Webmail>> = std::sync::OnceLock::new();

/// Register the runtime so the panel's mailbox code paths (which do not hold
/// the router state) can close pooled connections.
pub fn set_runtime(wm: &Arc<Webmail>) {
    let _ = RUNTIME.set(Arc::clone(wm));
}

/// The registered runtime, if webmail is configured.
pub fn runtime() -> Option<&'static Arc<Webmail>> {
    RUNTIME.get()
}

// ── Errors ─────────────────────────────────────────────────────────────

/// Webmail API error: `{"error": "...", "code"?: "..."}`.
#[derive(Debug)]
pub struct WmError {
    pub status: StatusCode,
    pub message: String,
    pub code: Option<&'static str>,
    pub retry_after: Option<u64>,
}

impl WmError {
    pub fn new(status: StatusCode, message: impl Into<String>, code: &'static str) -> Self {
        Self { status, message: message.into(), code: Some(code), retry_after: None }
    }
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message, "invalid")
    }
    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "Not logged in", "unauthorized")
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message, "not_found")
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message, "forbidden")
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message, "conflict")
    }
    /// The mailbox is full (Dovecot `[OVERQUOTA]`): 422, code `over_quota`.
    pub fn over_quota(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, message, "over_quota")
    }
    pub fn not_configured() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Webmail is not configured on this server",
            "not_configured",
        )
    }
    pub fn mail_unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, message, "mail_unavailable")
    }
    pub fn too_many(message: impl Into<String>, code: &'static str, retry_after: u64) -> Self {
        let mut e = Self::new(StatusCode::TOO_MANY_REQUESTS, message, code);
        e.retry_after = Some(retry_after.max(1));
        e
    }
    pub fn internal(detail: impl std::fmt::Display) -> Self {
        tracing::error!(target: LOG_TARGET, error = %detail, "webmail internal error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error", "internal")
    }
}

impl std::fmt::Display for WmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.status)
    }
}

impl IntoResponse for WmError {
    fn into_response(self) -> Response {
        let mut body = serde_json::json!({ "error": self.message });
        if let Some(code) = self.code {
            body["code"] = serde_json::Value::from(code);
        }
        if let Some(r) = self.retry_after {
            body["retry_after"] = serde_json::Value::from(r);
        }
        let mut resp = (self.status, axum::Json(body)).into_response();
        if let Some(r) = self.retry_after {
            if let Ok(v) = axum::http::HeaderValue::from_str(&r.to_string()) {
                resp.headers_mut().insert(axum::http::header::RETRY_AFTER, v);
            }
        }
        resp
    }
}

impl From<sqlx::Error> for WmError {
    fn from(e: sqlx::Error) -> Self {
        Self::internal(format!("database: {e}"))
    }
}

impl From<AppError> for WmError {
    fn from(e: AppError) -> Self {
        match e {
            AppError::Unauthorized => Self::unauthorized(),
            AppError::Forbidden => Self::forbidden("Forbidden"),
            AppError::NotFoundMsg(m) => Self::not_found(m),
            AppError::NotFound => Self::not_found("Not found"),
            AppError::BadRequest(m) => Self::bad_request(m),
            AppError::Validation(m) => Self::new(StatusCode::UNPROCESSABLE_ENTITY, m, "invalid"),
            AppError::Conflict(m) => Self::conflict(m),
            other => Self::internal(other),
        }
    }
}

impl From<imap::ImapError> for WmError {
    fn from(e: imap::ImapError) -> Self {
        use imap::ImapError as E;
        match e {
            E::No(msg) => {
                let upper = msg.to_ascii_uppercase();
                if upper.contains("NONEXISTENT") || upper.contains("DOESN'T EXIST") || upper.contains("NOT EXIST") {
                    Self::not_found(clean_server_text(&msg))
                } else if upper.contains("ALREADYEXISTS") || upper.contains("ALREADY EXISTS") {
                    Self::conflict(clean_server_text(&msg))
                } else if upper.contains("OVERQUOTA") || upper.contains("QUOTA") {
                    // 422, not 507: proxies replace 5xx bodies with error pages.
                    Self::over_quota(clean_server_text(&msg))
                } else {
                    Self::bad_request(clean_server_text(&msg))
                }
            }
            E::Bad(msg) => Self::bad_request(clean_server_text(&msg)),
            E::Busy => Self::too_many(
                "Too many open mail connections, try again shortly",
                "busy",
                5,
            ),
            E::MasterLogin(msg) => {
                tracing::error!(target: LOG_TARGET, error = %msg, "webmail master login refused by Dovecot (check [webmail] master_password and the master passdb)");
                master_login_alert();
                Self::mail_unavailable("The mail server refused the webmail service login")
            }
            E::Connect(msg) | E::Protocol(msg) | E::TempAuth(msg) => {
                tracing::warn!(target: LOG_TARGET, error = %msg, "webmail IMAP failure");
                Self::mail_unavailable("The mail server is not reachable")
            }
            E::Timeout => Self::mail_unavailable("The mail server did not answer in time"),
        }
    }
}

/// The panel's database for [`master_login_alert`] (set when the webmail's
/// upkeep starts).
static ALERT_DB: std::sync::OnceLock<PgPool> = std::sync::OnceLock::new();
/// When [`master_login_alert`] last raised one (Unix seconds).
static LAST_MASTER_ALERT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// What the administrator reads when Dovecot refuses the webmail's own
/// login (every visitor then sees "the mail server refused the webmail
/// service login").
pub const MASTER_LOGIN_ALERT: &str = "Webmail sign-in does not work: Dovecot refuses the webmail's service login. \
The webmail's login is set up in /etc/dovecot/dovecot.conf (the blocks between '# BEGIN AMIRA WEBMAIL MASTER USER' and '# END AMIRA WEBMAIL LOGIN') \
and /etc/dovecot/master-users; an upgrade writes them, but leaves the file unchanged when it cannot (its log says why, \
for example a dovecot.conf without the quota plugin line). Run amira-solo-upgrade again and read its \
'Amira Webmail' and 'Mail server' steps.";

/// An alert on the Alerts page for a refused service login: at most one a
/// day — none while an earlier one is not acknowledged, and none when one
/// was raised in the last 24 hours (also before a restart). The day counts
/// from an alert that was saved.
fn master_login_alert() {
    static IN_FLIGHT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let now = chrono::Utc::now().timestamp();
    if now - LAST_MASTER_ALERT.load(std::sync::atomic::Ordering::Relaxed) < 86_400 {
        return;
    }
    let Some(db) = ALERT_DB.get().cloned() else { return };
    if IN_FLIGHT.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    tokio::spawn(async move {
        let saved = sqlx::query(
            "INSERT INTO alerts (alert_type, severity, message) SELECT 'webmail', 'critical', $1 \
             WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE alert_type = 'webmail' AND message = $1 \
                               AND (NOT COALESCE(acknowledged, FALSE) OR created_at > NOW() - INTERVAL '24 hours'))",
        )
        .bind(MASTER_LOGIN_ALERT)
        .execute(&db)
        .await;
        match saved {
            // Raised now, or one stands already: either way the day starts.
            Ok(_) => LAST_MASTER_ALERT.store(now, std::sync::atomic::Ordering::Relaxed),
            Err(e) => tracing::warn!(target: LOG_TARGET, error = %e, "the webmail service login alert could not be saved"),
        }
        IN_FLIGHT.store(false, std::sync::atomic::Ordering::Release);
    });
}

/// Dovecot answers like `[NONEXISTENT] Mailbox doesn't exist: X (0.001 + ...)`:
/// keep the readable part only.
fn clean_server_text(msg: &str) -> String {
    let mut s = msg.trim();
    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            s = s[end + 1..].trim();
        }
    }
    if let Some(i) = s.rfind(" (") {
        if s[i..].contains("secs)") {
            s = &s[..i];
        }
    }
    let out: String = s.chars().filter(|c| !c.is_control()).take(300).collect();
    if out.is_empty() { "The mail server refused the request".to_owned() } else { out }
}

/// Lowercased mailbox address, refusing anything that is not a plain
/// `local@domain` (no control characters, separators or spaces).
pub fn normalize_mailbox(email: &str) -> Option<String> {
    let e = email.trim().to_lowercase();
    if e.len() > 254 || e.is_empty() {
        return None;
    }
    let (local, domain) = e.rsplit_once('@')?;
    if local.is_empty() || domain.is_empty() || !domain.contains('.') {
        return None;
    }
    if e.chars().any(|c| c.is_control() || c.is_whitespace() || matches!(c, '*' | '"' | '\\' | '/' | ',' | ';' | '<' | '>' | '(' | ')' | '[' | ']' | ':'))
        || e.matches('@').count() != 1
    {
        return None;
    }
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_mailbox_rejects_master_separator_and_injection() {
        assert_eq!(normalize_mailbox(" User@Example.COM ").as_deref(), Some("user@example.com"));
        assert!(normalize_mailbox("a*amira-webmail@example.com").is_none());
        assert!(normalize_mailbox("a@b@example.com").is_none());
        assert!(normalize_mailbox("a\r\n@example.com").is_none());
        assert!(normalize_mailbox("a b@example.com").is_none());
        assert!(normalize_mailbox("nodomain").is_none());
        assert!(normalize_mailbox("a@localhost").is_none());
    }

    #[test]
    fn over_quota_is_a_422_with_its_code() {
        let e = WmError::from(imap::ImapError::No("[OVERQUOTA] Quota exceeded (mailbox for user is full) (0.001 + 0.000 secs).".into()));
        assert_eq!(e.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(e.code, Some("over_quota"));
        assert_eq!(e.message, "Quota exceeded (mailbox for user is full)");
    }

    #[test]
    fn server_text_is_trimmed() {
        assert_eq!(
            clean_server_text("[NONEXISTENT] Mailbox doesn't exist: Foo (0.001 + 0.000 secs)."),
            "Mailbox doesn't exist: Foo"
        );
        assert_eq!(clean_server_text("[ALREADYEXISTS] Mailbox already exists"), "Mailbox already exists");
    }

    /// The administrator's alert names the blocks the installer really
    /// writes, and what to run.
    #[test]
    fn the_service_login_alert_names_the_real_blocks() {
        let installer = include_str!("../../../../../installer/solo/lib/webmail.sh");
        for marker in ["# BEGIN AMIRA WEBMAIL MASTER USER", "# END AMIRA WEBMAIL LOGIN"] {
            assert!(MASTER_LOGIN_ALERT.contains(marker.trim_start_matches("# ")) && installer.contains(marker), "{marker}");
        }
        assert!(MASTER_LOGIN_ALERT.contains("amira-solo-upgrade") && MASTER_LOGIN_ALERT.contains("/etc/dovecot/master-users"));
    }
}
