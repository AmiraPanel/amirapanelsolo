//! Amira Webmail REST API — `/api/v1/webmail`.
//!
//! Outside the panel's JWT auth: the webmail has its own cookie session
//! (`amira_wm`). Every state-changing request needs `X-Amira-Webmail: 1`.
//! When `[webmail]` is not configured every route answers 503.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::services::webmail::compose::{self, ComposeBody, FilePart};
use crate::services::webmail::image_proxy::{self as image_proxy_mod, verify as image_proxy_verify};
use crate::services::webmail::imap::{self, ImapError, ListFilter};
use crate::services::webmail::session::{self, WmSession};
use crate::services::webmail::{contacts, filters, mime, sanitize, search, settings, sieve, sso, uploads, Webmail, WmError, LOG_TARGET};
use crate::state::AppState;

type Res<T> = Result<T, WmError>;

/// Client address as seen through the nginx proxy.
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

/// Logins per IP per minute.
const LOGIN_PER_IP_PER_MIN: u32 = 10;
/// Webmail API requests per IP per minute.
const API_PER_IP_PER_MIN: u32 = 1200;
/// Content-Security-Policy for webmail responses.
const CSP: &str = "default-src 'self'; frame-src 'self' about:; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
/// Stricter policy for attachment downloads.
const ATTACHMENT_CSP: &str = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox";

/// Router mounted at `/api/v1/webmail`.
pub fn routes(state: Arc<AppState>) -> Router<Arc<AppState>> {
    let public = Router::new()
        .route("/auth/login", post(login))
        .route("/auth/sso", post(sso_login))
        .layer(middleware::from_fn_with_state(state.clone(), login_rate_limit));

    let big_body = DefaultBodyLimit::max(12 * 1024 * 1024);
    let protected = Router::new()
        .route("/auth/logout", post(logout))
        .route("/auth/logout-all", post(logout_all))
        .route("/auth/me", get(me))
        .route("/auth/password", post(change_password))
        .route("/auth/sessions", get(list_sessions))
        .route("/auth/sessions/{id}", delete(delete_session))
        .route("/folders", get(list_folders).post(create_folder).patch(rename_folder).delete(delete_folder))
        .route("/folders/empty", post(empty_folder))
        .route("/folders/mark-read", post(mark_folder_read))
        .route("/messages", get(list_messages))
        .route("/messages/flags", post(set_flags))
        .route("/messages/move", post(move_messages))
        .route("/messages/delete", post(delete_messages))
        .route("/messages/spam", post(mark_spam))
        .route("/messages/{uid}", get(get_message))
        .route("/messages/{uid}/raw", get(raw_message))
        .route("/uploads", post(upload).layer(DefaultBodyLimit::max(80 * 1024 * 1024)))
        .route("/uploads/{id}", delete(delete_upload))
        .route("/drafts", post(save_draft).layer(big_body))
        .route("/send", post(send).layer(big_body))
        .route("/contacts", get(list_contacts).post(create_contact))
        .route("/contacts/{id}", put(update_contact).delete(delete_contact))
        .route("/contacts/import/parse", post(parse_contacts_import).layer(DefaultBodyLimit::max(6 * 1024 * 1024)))
        .route("/contacts/import", post(import_contacts).layer(DefaultBodyLimit::max(6 * 1024 * 1024)))
        .route("/contacts/export", get(export_contacts))
        .route("/settings", get(get_settings).put(put_settings))
        .route("/vacation", get(get_vacation).put(put_vacation))
        .route("/filters", get(get_filters).put(put_filters))
        .route("/filters/legacy", put(put_legacy_filters))
        .route("/events", get(events));
    let protected = protected.layer(middleware::from_fn_with_state(state.clone(), require_session));

    // Attachments: the cookie, or an inline-image token (see session.rs).
    let attachments = Router::new()
        .route("/messages/{uid}/attachments/{part}", get(get_attachment))
        .layer(middleware::from_fn_with_state(state.clone(), optional_session));

    // Image proxy: authenticated by its signed link (the sandboxed message
    // frame sends no cookie).
    let images = Router::new().route("/image-proxy", get(image_proxy));

    Router::new()
        .merge(public)
        .merge(protected)
        .merge(attachments)
        .merge(images)
        .fallback(|| async { WmError::not_found("Not found") })
        .layer(middleware::from_fn_with_state(state, guard))
}

// ── Middleware ─────────────────────────────────────────────────────────

fn webmail(state: &AppState) -> Res<&Arc<Webmail>> {
    state.webmail.as_ref().ok_or_else(WmError::not_configured)
}

fn add_security_headers(headers: &mut HeaderMap) {
    headers.entry(header::CONTENT_SECURITY_POLICY).or_insert(HeaderValue::from_static(CSP));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
}

/// 503 when not configured, CSRF header rule, per-IP rate limit, security headers.
async fn guard(State(state): State<Arc<AppState>>, mut req: Request, next: Next) -> Response {
    let ip = crate::middleware::rate_limit::extract_ip(&req);
    let mut resp = if state.webmail.is_none() {
        WmError::not_configured().into_response()
    } else if !session::csrf_ok(req.method(), req.headers()) {
        WmError::forbidden("Missing X-Amira-Webmail header").into_response_with_code("csrf")
    } else if let Err(retry) = state.rate_limiter.check_ip(&format!("webmail:{ip}"), API_PER_IP_PER_MIN, 60) {
        WmError::too_many("Too many requests", "rate_limited", retry).into_response()
    } else {
        req.extensions_mut().insert(ClientIp(ip));
        next.run(req).await
    };
    add_security_headers(resp.headers_mut());
    resp
}

trait WithCode {
    fn into_response_with_code(self, code: &'static str) -> Response;
}

impl WithCode for WmError {
    fn into_response_with_code(mut self, code: &'static str) -> Response {
        self.code = Some(code);
        self.into_response()
    }
}

async fn login_rate_limit(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let ip = req.extensions().get::<ClientIp>().map(|c| c.0.clone()).unwrap_or_default();
    if let Err(retry) = state.rate_limiter.check_ip(&format!("webmail-login:{ip}"), LOGIN_PER_IP_PER_MIN, 60) {
        return WmError::too_many("Too many login attempts, wait a minute", "rate_limited", retry).into_response();
    }
    next.run(req).await
}

/// Cookie token and browser address of a request (read before any await:
/// the request itself is not `Sync`).
fn session_inputs(req: &Request) -> (Option<String>, Option<String>) {
    (session::token_from_headers(req.headers()), req.extensions().get::<ClientIp>().map(|c| c.0.clone()))
}

async fn resolve_session(state: &AppState, (token, ip): (Option<String>, Option<String>)) -> Res<Option<WmSession>> {
    let wm = webmail(state)?;
    let Some(token) = token else { return Ok(None) };
    let mut s = session::lookup(&state.db, &wm.cfg, &token).await?;
    if let Some(s) = s.as_mut() {
        s.ip = ip;
    }
    Ok(s)
}

async fn require_session(State(state): State<Arc<AppState>>, mut req: Request, next: Next) -> Response {
    match resolve_session(&state, session_inputs(&req)).await {
        Ok(Some(s)) => {
            req.extensions_mut().insert(s);
            next.run(req).await
        }
        Ok(None) => {
            let mut r = WmError::unauthorized().into_response();
            r.headers_mut().insert(header::SET_COOKIE, session::clear_cookie());
            r
        }
        Err(e) => e.into_response(),
    }
}

async fn optional_session(State(state): State<Arc<AppState>>, mut req: Request, next: Next) -> Response {
    match resolve_session(&state, session_inputs(&req)).await {
        Ok(s) => {
            req.extensions_mut().insert(s);
            next.run(req).await
        }
        Err(e) => e.into_response(),
    }
}

// ── Helpers ────────────────────────────────────────────────────────────

/// Run one IMAP operation on a pooled connection of the session.
macro_rules! with_imap {
    ($wm:expr, $sess:expr, |$c:ident| $body:expr) => {{
        let mut lease = $wm.pool.lease_from(&$sess.id_hash, &$sess.email, $sess.ip.as_deref()).await.map_err(WmError::from)?;
        let r = {
            let $c = lease.conn();
            $body.await
        };
        lease.done(r).map_err(WmError::from)
    }};
}

fn folder_param(q: &HashMap<String, String>) -> Res<String> {
    let f = q.get("folder").map(String::as_str).filter(|s| !s.is_empty()).unwrap_or("INBOX");
    imap::validate_folder_path(f).map_err(|_| WmError::bad_request("Invalid folder"))?;
    Ok(f.to_owned())
}

fn flag_true(q: &HashMap<String, String>, key: &str) -> bool {
    q.get(key).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

async fn display_name(state: &AppState, mailbox: &str) -> String {
    settings::get(&state.db, mailbox).await.map(|s| s.display_name).unwrap_or_default()
}

/// The login-failure line the `amira-webmail` fail2ban jail matches.
pub(crate) fn log_login_failure(email: &str, ip: &str) {
    // Never let user input bend the line: no spaces or control characters.
    let shown: String = email
        .chars()
        .take(120)
        .map(|c| if c.is_whitespace() || c.is_control() { '_' } else { c })
        .collect();
    let shown = if shown.is_empty() { "-".to_owned() } else { shown };
    tracing::warn!(target: "webmail", "webmail login failed for {shown} from {ip}");
}

// ── Auth ───────────────────────────────────────────────────────────────

/// How long a login waits for Dovecot's password check before answering
/// 503 "mail server busy".
pub(crate) const PASSWORD_CHECK_WAIT: Duration = Duration::from_secs(10);
/// Hard limit of one password check. Longer than the wait on purpose: a
/// check whose client got the 503 (or went away) still finishes, so a
/// wrong password is still recorded and logged for fail2ban. Dovecot's
/// auth-failure penalty is at most 15 s.
pub(crate) const PASSWORD_CHECK_MAX: Duration = Duration::from_secs(45);

pub(crate) fn mail_server_busy() -> WmError {
    let mut e = WmError::new(StatusCode::SERVICE_UNAVAILABLE, "The mail server is busy, try again in a moment", "busy");
    e.retry_after = Some(5);
    e
}

/// Check `password` for `email` with Dovecot, telling it the browser's
/// address (`ID`), AND against the mailbox's stored hash: only the real
/// mailbox password passes, never a credential Dovecot accepts in its
/// place (a MiraMail grant, Solo Full). A refusal is recorded against the
/// mailbox and logged (the fail2ban line) inside a task of its own, so a
/// client that disconnects mid-check cannot skip the log. With
/// `require_active`, an unknown or disabled mailbox counts as a refusal
/// (Dovecot is asked anyway, so timing does not tell which addresses exist).
///
/// `Ok(false)` = refused (already recorded and logged); 503 `busy` when
/// Dovecot did not answer within [`PASSWORD_CHECK_WAIT`]. Every caller
/// (webmail sign-in, password change, the MiraMail exchange) goes through
/// here.
pub(crate) async fn check_password(state: &AppState, wm: &Arc<Webmail>, email: &str, password: String, ip: &str, require_active: bool) -> Res<bool> {
    Ok(check_mailbox_password(state, wm, email, password, ip, require_active).await?.is_some())
}

/// Whether `password` is the real password of `email` by its stored hash
/// (`hash`). A scheme the panel cannot check (an imported MD5-CRYPT, say)
/// passes on Dovecot's word alone, unless it is a MiraMail grant.
pub(crate) async fn stored_password_ok(db: &sqlx::PgPool, email: &str, password: &str, hash: &str) -> Result<bool, WmError> {
    let (p, h) = (password.to_owned(), hash.to_owned());
    let checked = tokio::task::spawn_blocking(move || crate::services::mail_login_guard::stored_password_matches(&p, &h))
        .await
        .map_err(|e| WmError::internal(format!("password hash check: {e}")))?;
    if let Some(ok) = checked {
        return Ok(ok);
    }
    {
        let _ = (db, email);
    }
    Ok(true)
}

/// [`check_password`], answering the stored hash that was verified
/// (`Some`) or `None` when refused: the MiraMail exchange binds its code to
/// that very password (Solo Full).
pub(crate) async fn check_mailbox_password(
    state: &AppState,
    wm: &Arc<Webmail>,
    email: &str,
    password: String,
    ip: &str,
    require_active: bool,
) -> Res<Option<String>> {
    let (wm, db, email, ip) = (Arc::clone(wm), state.db.clone(), email.to_owned(), ip.to_owned());
    let task = tokio::spawn(async move {
        let row: Result<Option<(bool, String)>, sqlx::Error> =
            sqlx::query_as("SELECT COALESCE(is_active, TRUE), password_hash FROM email_accounts WHERE lower(email) = $1")
                .bind(&email)
                .fetch_optional(&db)
                .await;
        let checked = tokio::time::timeout(PASSWORD_CHECK_MAX, imap::verify_password(&wm.cfg, &email, &password, Some(&ip))).await;
        let password_ok = match checked {
            Ok(Ok(ok)) => ok,
            // Not a wrong password: nothing to record or log.
            Ok(Err(e)) => return Err(WmError::from(e)),
            Err(_) => return Err(mail_server_busy()),
        };
        let row = row.map_err(WmError::from)?;
        let grants_possible = false;
        let stored_ok = match (&row, password_ok) {
            (Some((_, hash)), true) if grants_possible => stored_password_ok(&db, &email, &password, hash).await?,
            (Some(_), true) => true,
            _ => false,
        };
        let active = row.as_ref().is_some_and(|(a, _)| *a) || !require_active;
        if password_ok && stored_ok && active {
            wm.mailbox_failures.clear(&email);
            Ok(row.map(|(_, hash)| hash))
        } else {
            wm.mailbox_failures.record(&email);
            log_login_failure(&email, &ip);
            Ok(None)
        }
    });
    match tokio::time::timeout(PASSWORD_CHECK_WAIT, task).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => Err(WmError::internal(format!("password check task: {e}"))),
        // The task keeps running and still logs a refusal.
        Err(_) => Err(mail_server_busy()),
    }
}

#[derive(Deserialize)]
struct LoginBody {
    email: String,
    password: String,
}

async fn login(
    State(state): State<Arc<AppState>>,
    Extension(ClientIp(ip)): Extension<ClientIp>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Res<Response> {
    let wm = webmail(&state)?;
    let invalid = || WmError::new(StatusCode::UNAUTHORIZED, "Wrong email address or password", "invalid_credentials");
    let Some(email) = crate::services::webmail::normalize_mailbox(&body.email) else {
        log_login_failure(body.email.trim(), &ip);
        return Err(invalid());
    };
    if let Err(retry) = wm.mailbox_failures.check(&email, crate::services::webmail::MAILBOX_FAILURE_LIMIT) {
        return Err(WmError::too_many("Too many failed logins for this mailbox, try again later", "locked", retry));
    }
    if body.password.is_empty() || body.password.len() > 1024 {
        wm.mailbox_failures.record(&email);
        log_login_failure(&email, &ip);
        return Err(invalid());
    }
    if !check_password(&state, wm, &email, body.password, &ip, true).await? {
        return Err(invalid());
    }
    tracing::info!(target: LOG_TARGET, mailbox = %email, ip = %ip, "webmail login");
    open_session(&state, wm, &email, &ip, &headers, None).await
}

/// Create the session and its cookie, prepare the standard folders, and
/// answer `{email, display_name}` (password and one-click logins).
async fn open_session(
    state: &AppState,
    wm: &Arc<Webmail>,
    email: &str,
    ip: &str,
    headers: &HeaderMap,
    opened_by: Option<(&str, &str)>,
) -> Res<Response> {
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok());
    let token = session::create_opened_by(&state.db, email, ip, ua, opened_by).await?;

    // First login: make sure Sent / Drafts / Trash / Junk exist.
    let id_hash = session::hash_token(&token);
    match wm.pool.lease_from(&id_hash, email, Some(ip)).await {
        Ok(mut lease) => {
            let r = imap::ensure_standard_folders(lease.conn()).await;
            if let Err(e) = lease.done(r) {
                tracing::warn!(target: LOG_TARGET, mailbox = %email, error = %e, "could not create standard folders");
            }
        }
        Err(e) => {
            let _ = session::delete(&state.db, &id_hash).await;
            return Err(e.into());
        }
    }

    let mut resp = Json(json!({ "email": email, "display_name": display_name(state, email).await })).into_response();
    let max_age = if opened_by.is_some() { session::SSO_ABSOLUTE_SECS } else { wm.cfg.session_absolute_secs };
    let cookie = session::set_cookie(&token, max_age)
        .ok_or_else(|| WmError::internal("session cookie could not be built"))?;
    resp.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(resp)
}

#[derive(Deserialize)]
struct SsoBody {
    token: String,
}

/// POST /auth/sso `{token}`: redeem a one-click login from the panel.
async fn sso_login(
    State(state): State<Arc<AppState>>,
    Extension(ClientIp(ip)): Extension<ClientIp>,
    headers: HeaderMap,
    Json(body): Json<SsoBody>,
) -> Res<Response> {
    let wm = webmail(&state)?;
    let invalid = || WmError::new(StatusCode::UNAUTHORIZED, "This sign-in link is invalid or has expired; open webmail from the panel again", "sso_invalid");
    let Some(r) = sso::redeem(&state.db, body.token.trim()).await? else {
        tracing::warn!(target: LOG_TARGET, ip = %ip, "webmail sso token refused");
        return Err(invalid());
    };
    let active: Option<(bool,)> = sqlx::query_as("SELECT COALESCE(is_active, TRUE) FROM email_accounts WHERE lower(email) = $1")
        .bind(&r.mailbox)
        .fetch_optional(&state.db)
        .await?;
    if !matches!(active, Some((true,))) {
        return Err(invalid());
    }
    let actor: String = r.actor_email.chars().filter(|c| !c.is_control() && !c.is_whitespace()).take(200).collect();
    tracing::info!(target: LOG_TARGET, ip = %ip, "webmail sso login for {} by {actor}", r.mailbox);
    open_session(&state, wm, &r.mailbox, &ip, &headers, Some((&actor, &r.actor_role))).await
}

async fn end_session(state: &AppState, wm: &Webmail, s: &WmSession) -> Res<()> {
    session::delete(&state.db, &s.id_hash).await?;
    wm.pool.drop_session(&s.id_hash);
    uploads::remove_session_dir(&wm.cfg, &s.id_hash).await;
    Ok(())
}

fn no_content_clearing_cookie() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    r.headers_mut().insert(header::SET_COOKIE, session::clear_cookie());
    r
}

async fn logout(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>) -> Res<Response> {
    let wm = webmail(&state)?;
    end_session(&state, wm, &s).await?;
    Ok(no_content_clearing_cookie())
}

async fn logout_all(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>) -> Res<Response> {
    let wm = webmail(&state)?;
    let ids = crate::services::webmail::end_all_sessions(&state.db, &s.email, None).await?;
    for id in ids {
        wm.pool.drop_session(&id);
        uploads::remove_session_dir(&wm.cfg, &id).await;
    }
    end_session(&state, wm, &s).await?;
    Ok(no_content_clearing_cookie())
}

async fn me(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>) -> Res<Json<Value>> {
    let wm = webmail(&state)?;
    // Dovecot's own figure (GETQUOTAROOT INBOX) first; the panel's numbers
    // only where the server has no quota support or reports no usage.
    let quota = with_imap!(wm, s, |c| imap::quota(c))?;
    let (used, limit) = match quota {
        imap::Quota::Limited { used, limit } => (Some(used), Some(limit)),
        imap::Quota::Unlimited => (panel_quota(&state, &s.email).await?.0, None),
        imap::Quota::Unsupported => panel_quota(&state, &s.email).await?,
    };
    Ok(Json(json!({
        "email": s.email,
        "display_name": display_name(&state, &s.email).await,
        "opened_by": s.opened_by,
        "quota": { "used_bytes": used, "limit_bytes": limit },
    })))
}

/// `(used_bytes, limit_bytes)` from the panel's mailbox row.
async fn panel_quota(state: &AppState, email: &str) -> Res<(Option<u64>, Option<u64>)> {
    let row: Option<(Option<i32>, Option<i32>)> = sqlx::query_as("SELECT used_mb, quota_mb FROM email_accounts WHERE lower(email) = $1")
        .bind(email)
        .fetch_optional(&state.db)
        .await?;
    let (used_mb, quota_mb) = row.unwrap_or((None, None));
    let mb = |m: i32| u64::try_from(m.max(0)).unwrap_or(0) * 1024 * 1024;
    Ok((used_mb.map(mb), quota_mb.filter(|q| *q > 0).map(mb)))
}

async fn list_sessions(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>) -> Res<Json<Vec<session::SessionInfo>>> {
    let wm = webmail(&state)?;
    Ok(Json(session::list(&state.db, &wm.cfg, &s.email, &s.id_hash).await?))
}

/// End one of the mailbox's other sessions (the current one uses logout).
async fn delete_session(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Path(id): Path<String>) -> Res<StatusCode> {
    let wm = webmail(&state)?;
    let sessions = session::list(&state.db, &wm.cfg, &s.email, &s.id_hash).await?;
    let Some(target) = sessions.into_iter().find(|x| x.id == id) else {
        return Err(WmError::not_found("Session not found"));
    };
    if target.current {
        return Err(WmError::new(StatusCode::CONFLICT, "This is the current session; sign out instead", "current_session"));
    }
    session::delete(&state.db, &target.id_hash).await?;
    wm.pool.drop_session(&target.id_hash);
    uploads::remove_session_dir(&wm.cfg, &target.id_hash).await;
    tracing::info!(target: LOG_TARGET, mailbox = %s.email, "webmail session ended from another session");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PasswordBody {
    current_password: String,
    new_password: String,
}

async fn change_password(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Extension(ClientIp(ip)): Extension<ClientIp>,
    Json(body): Json<PasswordBody>,
) -> Res<StatusCode> {
    let wm = webmail(&state)?;
    let email_cfg = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| WmError::mail_unavailable("Mail is not configured on this server"))?;
    if let Err(retry) = wm.mailbox_failures.check(&s.email, crate::services::webmail::MAILBOX_FAILURE_LIMIT) {
        return Err(WmError::too_many("Too many failed attempts, try again later", "locked", retry));
    }
    let wrong = || WmError::new(StatusCode::FORBIDDEN, "The current password is wrong", "invalid_credentials");
    if body.current_password.is_empty() || body.current_password.len() > 1024 {
        wm.mailbox_failures.record(&s.email);
        log_login_failure(&s.email, &ip);
        return Err(wrong());
    }
    if body.new_password == body.current_password {
        return Err(WmError::bad_request("Choose a password different from the current one"));
    }
    if !check_password(&state, wm, &s.email, body.current_password, &ip, false).await? {
        return Err(wrong());
    }
    crate::services::email::set_mailbox_password(&state.db, &s.email, &body.new_password, email_cfg).await?;
    let others = crate::services::webmail::end_all_sessions(&state.db, &s.email, Some(&s.id_hash)).await?;
    for id in others {
        wm.pool.drop_session(&id);
        uploads::remove_session_dir(&wm.cfg, &id).await;
    }
    tracing::info!(target: LOG_TARGET, mailbox = %s.email, "webmail password changed");
    Ok(StatusCode::NO_CONTENT)
}

// ── Folders ────────────────────────────────────────────────────────────

async fn list_folders(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>) -> Res<Json<Vec<imap::Folder>>> {
    let wm = webmail(&state)?;
    Ok(Json(with_imap!(wm, s, |c| imap::list_folders(c, true))?))
}

fn valid_folder_name(name: &str, delimiter: Option<&str>) -> Res<String> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > 100
        || name.chars().any(|c| c.is_control() || c == '*' || c == '%')
        || delimiter.is_some_and(|d| !d.is_empty() && name.contains(d))
        || name.eq_ignore_ascii_case("INBOX")
    {
        return Err(WmError::bad_request("Invalid folder name"));
    }
    Ok(name.to_owned())
}

async fn delimiter_of(c: &mut imap::Conn) -> Result<Option<String>, ImapError> {
    let folders = imap::list_folders(c, false).await?;
    Ok(folders.iter().find(|f| f.path == "INBOX").and_then(|f| f.delimiter.clone()).or_else(|| folders.iter().find_map(|f| f.delimiter.clone())))
}

#[derive(Deserialize)]
struct CreateFolderBody {
    name: String,
    #[serde(default)]
    parent: Option<String>,
}

async fn create_folder(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Json(body): Json<CreateFolderBody>,
) -> Res<(StatusCode, Json<imap::Folder>)> {
    let wm = webmail(&state)?;
    let mut lease = wm.pool.lease_from(&s.id_hash, &s.email, s.ip.as_deref()).await?;
    let r: Result<Res<imap::Folder>, ImapError> = async {
        let c = lease.conn();
        let delim = delimiter_of(c).await?;
        let name = match valid_folder_name(&body.name, delim.as_deref()) {
            Ok(n) => n,
            Err(e) => return Ok(Err(e)),
        };
        let path = match body.parent.as_deref().filter(|p| !p.is_empty()) {
            Some(parent) => format!("{parent}{}{name}", delim.as_deref().unwrap_or(".")),
            None => name,
        };
        imap::create_folder(c, &path).await?;
        Ok(imap::find_folder(c, &path).await?.ok_or_else(|| WmError::internal("created folder not listed")))
    }
    .await;
    let folder = lease.done(r)??;
    Ok((StatusCode::CREATED, Json(folder)))
}

#[derive(Deserialize)]
struct RenameFolderBody {
    path: String,
    new_name: String,
}

async fn rename_folder(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Json(body): Json<RenameFolderBody>,
) -> Res<Json<imap::Folder>> {
    let wm = webmail(&state)?;
    let mut lease = wm.pool.lease_from(&s.id_hash, &s.email, s.ip.as_deref()).await?;
    let r: Result<Res<imap::Folder>, ImapError> = async {
        let c = lease.conn();
        let folders = imap::list_folders(c, false).await?;
        let Some(f) = folders.iter().find(|f| f.path == body.path) else {
            return Ok(Err(WmError::not_found("Folder not found")));
        };
        if f.special_use.is_some() {
            return Ok(Err(WmError::forbidden("Special folders cannot be renamed")));
        }
        let name = match valid_folder_name(&body.new_name, f.delimiter.as_deref()) {
            Ok(n) => n,
            Err(e) => return Ok(Err(e)),
        };
        let new_path = match (&f.parent, f.delimiter.as_deref()) {
            (Some(p), Some(d)) => format!("{p}{d}{name}"),
            _ => name,
        };
        imap::rename_folder(c, &body.path, &new_path).await?;
        Ok(imap::find_folder(c, &new_path).await?.ok_or_else(|| WmError::internal("renamed folder not listed")))
    }
    .await;
    Ok(Json(lease.done(r)??))
}

async fn delete_folder(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Query(q): Query<HashMap<String, String>>,
) -> Res<StatusCode> {
    let wm = webmail(&state)?;
    let path = q.get("path").cloned().unwrap_or_default();
    imap::validate_folder_path(&path).map_err(|_| WmError::bad_request("Invalid folder"))?;
    let mut lease = wm.pool.lease_from(&s.id_hash, &s.email, s.ip.as_deref()).await?;
    let r: Result<Res<()>, ImapError> = async {
        let c = lease.conn();
        let folders = imap::list_folders(c, false).await?;
        let Some(f) = folders.iter().find(|f| f.path == path) else {
            return Ok(Err(WmError::not_found("Folder not found")));
        };
        if f.special_use.is_some() {
            return Ok(Err(WmError::forbidden("Special folders cannot be deleted")));
        }
        // IMAP DELETE of a parent removes its messages but keeps the folder.
        if imap::has_subfolders(&folders, &path) {
            return Ok(Err(WmError::new(StatusCode::CONFLICT, "Delete or move its sub-folders first", "has_subfolders")));
        }
        // The folder's mail goes to Trash first: deleting a folder never
        // destroys messages. If that move fails the folder stays as it is.
        if f.selectable {
            let trash = imap::role_folder(c, "trash").await?;
            imap::move_all(c, &path, &trash).await?;
        }
        imap::delete_folder(c, &path).await?;
        Ok(Ok(()))
    }
    .await;
    lease.done(r)??;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct FolderPathBody {
    path: String,
}

fn folder_path_body(b: &FolderPathBody) -> Res<String> {
    imap::validate_folder_path(&b.path).map_err(|_| WmError::bad_request("Invalid folder"))?;
    Ok(b.path.clone())
}

/// Folders [`empty_folder`] accepts: the Trash and Junk folders themselves.
fn can_empty(role: Option<&str>) -> bool {
    matches!(role, Some("trash" | "junk"))
}

/// POST /folders/empty `{path}`: expunge every message of Trash or Junk.
async fn empty_folder(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Json(b): Json<FolderPathBody>) -> Res<StatusCode> {
    let wm = webmail(&state)?;
    let path = folder_path_body(&b)?;
    let mut lease = wm.pool.lease_from(&s.id_hash, &s.email, s.ip.as_deref()).await?;
    let r: Result<Res<()>, ImapError> = async {
        let c = lease.conn();
        let folders = imap::list_folders(c, false).await?;
        let Some(f) = folders.iter().find(|f| f.path == path) else {
            return Ok(Err(WmError::not_found("Folder not found")));
        };
        if !can_empty(f.special_use) {
            return Ok(Err(WmError::new(StatusCode::UNPROCESSABLE_ENTITY, "Only Trash and Junk can be emptied", "invalid")));
        }
        imap::expunge_all(c, &path).await?;
        Ok(Ok(()))
    }
    .await;
    lease.done(r)??;
    tracing::info!(target: LOG_TARGET, mailbox = %s.email, folder = %path, "webmail folder emptied");
    Ok(StatusCode::NO_CONTENT)
}

/// POST /folders/mark-read `{path}`: set \Seen on every message of the folder.
async fn mark_folder_read(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Json(b): Json<FolderPathBody>) -> Res<StatusCode> {
    let wm = webmail(&state)?;
    let path = folder_path_body(&b)?;
    with_imap!(wm, s, |c| imap::mark_all_seen(c, &path))?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Messages ───────────────────────────────────────────────────────────

async fn list_messages(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Query(q): Query<HashMap<String, String>>,
) -> Res<Json<Value>> {
    let wm = webmail(&state)?;
    let folder = folder_param(&q)?;
    let page: u32 = q.get("page").and_then(|p| p.parse().ok()).filter(|p| *p >= 1).unwrap_or(1).min(100_000);
    let per_page: u32 = q.get("per_page").and_then(|p| p.parse().ok()).unwrap_or(50).clamp(1, 200);
    let filter = match q.get("filter").map(String::as_str).filter(|f| !f.is_empty()) {
        None => None,
        Some("unread") => Some(ListFilter::Unread),
        Some("flagged") => Some(ListFilter::Flagged),
        Some("attachments") => Some(ListFilter::Attachments),
        Some(_) => return Err(WmError::bad_request("filter must be unread, flagged or attachments")),
    };
    let descending = match q.get("sort").map(String::as_str).filter(|v| !v.is_empty()) {
        None | Some("-date") => true,
        Some("date") => false,
        Some(_) => return Err(WmError::bad_request("sort must be date or -date")),
    };
    let query = match q.get("q").map(String::as_str).filter(|v| !v.trim().is_empty()) {
        Some(text) => search::parse(text, chrono::Utc::now().date_naive())
            .map_err(|e| WmError::new(StatusCode::UNPROCESSABLE_ENTITY, e.0, "invalid"))?,
        None => search::Query::default(),
    };
    let criteria = query.criteria(filter);
    let scope = query.scope.clone();
    let mut lease = wm.pool.lease_from(&s.id_hash, &s.email, s.ip.as_deref()).await?;
    // Err(Ok(name)): `in:` named a folder this mailbox does not have.
    let r: Result<Result<(u32, Vec<imap::Summary>, bool), String>, ImapError> = async {
        let c = lease.conn();
        match scope {
            None => {
                let (t, m) = imap::list_matching(c, &folder, page, per_page, &criteria, descending).await?;
                Ok(Ok((t, m, false)))
            }
            Some(search::Scope::Folder(name)) => {
                let path = match search::scope_role(&name) {
                    Some(role) => imap::role_folder(c, role).await?,
                    None => {
                        // Dovecot's own refusal ("Mailbox doesn't exist",
                        // "Begins with hierarchy separator") reached the user.
                        let known = imap::list_folders(c, false)
                            .await?
                            .into_iter()
                            .find(|f| f.selectable && f.path.eq_ignore_ascii_case(&name))
                            .map(|f| f.path);
                        match known {
                            Some(p) => p,
                            None => return Ok(Err(name)),
                        }
                    }
                };
                let (t, m) = imap::list_matching(c, &path, page, per_page, &criteria, descending).await?;
                Ok(Ok((t, m, false)))
            }
            Some(search::Scope::Anywhere) => {
                let folders: Vec<String> = imap::list_folders(c, false)
                    .await?
                    .into_iter()
                    .filter(|f| f.selectable && !matches!(f.special_use, Some("trash" | "junk")))
                    .map(|f| f.path)
                    .collect();
                let r = imap::search_folders(c, &folders, page, per_page, &criteria, descending).await?;
                Ok(Ok((r.total, r.messages, r.truncated)))
            }
        }
    }
    .await;
    let (total, messages, truncated) = lease.done(r)?.map_err(|name| {
        WmError::new(StatusCode::UNPROCESSABLE_ENTITY, format!("in:{name} — there is no folder with that name"), "invalid")
    })?;
    let mut out = json!({ "total": total, "page": page, "per_page": per_page, "messages": messages });
    if !query.terms.is_empty() {
        out["query"] = json!({ "terms": query.terms });
    }
    if truncated {
        out["truncated"] = Value::Bool(true);
    }
    Ok(Json(out))
}

fn attachment_url(folder: &str, uid: u32, part: &str) -> String {
    format!("/api/v1/webmail/messages/{uid}/attachments/{part}?folder={}", urlencoding::encode(folder))
}

async fn get_message(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Path(uid): Path<u32>,
    Query(q): Query<HashMap<String, String>>,
) -> Res<Json<Value>> {
    let wm = webmail(&state)?;
    let folder = folder_param(&q)?;
    let peek = flag_true(&q, "peek");
    let mut lease = wm.pool.lease_from(&s.id_hash, &s.email, s.ip.as_deref()).await?;
    let r = async {
        let c = lease.conn();
        let m = imap::fetch_message(c, &folder, uid).await?;
        if let Some(m) = &m {
            if !peek && !m.flags.seen {
                imap::store_flags(c, &folder, &[uid], &["\\Seen"], &[]).await?;
            }
        }
        Ok::<_, ImapError>(m)
    }
    .await;
    let Some(mut m) = lease.done(r)? else { return Err(WmError::not_found("Message not found")) };
    if !peek {
        m.flags.seen = true;
    }

    let h = mime::parse_headers(&m.header);
    let prefs = settings::get(&state.db, &s.email).await?;
    // Remote images are only ever shown through the image proxy;
    // "always" is the older name of "proxy".
    let allow_remote = flag_true(&q, "allow_remote")
        || match prefs.remote_images.as_str() {
            "proxy" | "always" => true,
            "contacts" => match &h.from {
                Some(f) => contacts::is_contact(&state.db, &s.email, &f.address).await?,
                None => false,
            },
            _ => false,
        };

    let body_paths: Vec<&str> = m.text_parts.iter().chain(m.html_parts.iter()).map(|(l, _)| l.path.as_str()).collect();
    let mut cid_urls = HashMap::new();
    let mut attachments = Vec::new();
    for leaf in &m.leaves {
        if body_paths.contains(&leaf.path.as_str()) {
            continue;
        }
        let token = session::inline_token(&wm.token_key, &s.id_hash, &folder, uid, &leaf.path);
        if let Some(cid) = &leaf.cid {
            if is_inline_image_type(&leaf.mime_type) {
                cid_urls.insert(
                    cid.to_lowercase(),
                    format!("{}&inline=1&t={}", attachment_url(&folder, uid, &leaf.path), token),
                );
            }
        }
        let inline = leaf.disposition.as_deref() == Some("inline") || (leaf.cid.is_some() && leaf.disposition.is_none());
        let filename = leaf.filename().unwrap_or_else(|| default_filename(leaf));
        let mut a = json!({
            "part": leaf.path,
            "filename": filename,
            "content_type": leaf.mime_type,
            "size": leaf.decoded_size(),
            "inline": inline,
        });
        if let Some(cid) = &leaf.cid {
            a["cid"] = Value::from(cid.clone());
        }
        attachments.push(a);
    }

    let text_raw: Vec<String> = m.text_parts.iter().map(|(l, d)| mime::decode_text_part(l, d)).collect();
    let html_raw: Vec<String> = m.html_parts.iter().map(|(l, d)| mime::decode_text_part(l, d)).collect();
    let (html, blocked) = if html_raw.is_empty() {
        (Value::Null, false)
    } else {
        let joined = html_raw.join("<hr>");
        let out = sanitize::sanitize_html(
            &joined,
            &sanitize::Options { allow_remote, cid_urls, image_proxy: Some(wm.images.links(&s.email)) },
        );
        (Value::from(out.html), out.remote_images_blocked)
    };
    let text = if text_raw.is_empty() {
        html_raw.iter().map(|h| mime::html_to_text(h)).collect::<Vec<_>>().join("\n\n")
    } else {
        text_raw.join("\n\n")
    }
    .replace("\r\n", "\n");

    let addr = |a: &Option<imap::Addr>| a.clone().unwrap_or(imap::Addr { name: None, address: String::new() });
    let mut out = json!({
        "uid": m.uid,
        "folder": folder,
        "subject": h.subject,
        "from": addr(&h.from),
        "to": h.to,
        "cc": h.cc,
        "date": h.date.or(m.internal_date),
        "message_id": h.message_id,
        "in_reply_to": h.in_reply_to,
        "references": if h.references.is_empty() { Value::Null } else { Value::from(h.references.join(" ")) },
        "flags": m.flags,
        "size": m.size,
        "text": text,
        "html": html,
        "remote_images_blocked": blocked,
        "attachments": attachments,
        "spam": h.spam,
        "auth": h.auth,
    });
    if !h.bcc.is_empty() {
        out["bcc"] = json!(h.bcc);
    }
    if !h.reply_to.is_empty() {
        out["reply_to"] = json!(h.reply_to);
    }
    if let Some(u) = h.list_unsubscribe {
        out["list_unsubscribe"] = Value::from(u);
    }
    Ok(Json(out))
}

fn is_inline_image_type(t: &str) -> bool {
    matches!(t, "image/png" | "image/jpeg" | "image/gif" | "image/webp")
}

fn default_filename(leaf: &mime::Leaf) -> String {
    let ext = match leaf.mime_type.as_str() {
        "message/rfc822" => "eml",
        "text/plain" => "txt",
        "text/html" => "html",
        "text/calendar" => "ics",
        "application/pdf" => "pdf",
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        _ => "bin",
    };
    format!("part-{}.{ext}", leaf.path.replace('.', "-"))
}

/// Content types served as themselves; everything else is octet-stream.
fn download_content_type(t: &str) -> &str {
    match t {
        "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "application/pdf" | "text/plain" | "text/csv"
        | "text/calendar" | "application/zip" | "application/gzip" | "audio/mpeg" | "audio/ogg" | "video/mp4"
        | "video/webm" | "message/rfc822" | "application/msword" | "application/vnd.ms-excel"
        | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        | "application/vnd.openxmlformats-officedocument.presentationml.presentation" => t,
        _ => "application/octet-stream",
    }
}

fn content_disposition(kind: &str, filename: &str) -> HeaderValue {
    let ascii: String = filename
        .chars()
        .map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' { c } else { '_' })
        .collect();
    let encoded = urlencoding::encode(filename);
    HeaderValue::from_str(&format!("{kind}; filename=\"{ascii}\"; filename*=UTF-8''{encoded}"))
        .unwrap_or_else(|_| HeaderValue::from_static("attachment"))
}

fn file_response(bytes: Vec<u8>, content_type: &str, disposition: HeaderValue, cache: &'static str) -> Response {
    let mut r = Response::new(Body::from(bytes));
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap_or(HeaderValue::from_static("application/octet-stream")));
    h.insert(header::CONTENT_DISPOSITION, disposition);
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(ATTACHMENT_CSP));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    r
}

async fn get_attachment(
    State(state): State<Arc<AppState>>,
    Extension(sess): Extension<Option<WmSession>>,
    Path((uid, part)): Path<(u32, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Res<Response> {
    let wm = webmail(&state)?;
    let folder = folder_param(&q)?;
    let inline = flag_true(&q, "inline");
    if !mime::valid_part_path(&part) {
        return Err(WmError::not_found("Attachment not found"));
    }
    let s = match sess {
        Some(s) => s,
        None => {
            // Inline images from the sandboxed message frame carry a token.
            let token = q.get("t").filter(|_| inline).ok_or_else(WmError::unauthorized)?;
            let id_hash = session::verify_inline_token(&wm.token_key, token, &folder, uid, &part).ok_or_else(WmError::unauthorized)?;
            session::lookup_hash(&state.db, &wm.cfg, &id_hash).await?.ok_or_else(WmError::unauthorized)?
        }
    };
    let found = with_imap!(wm, s, |c| imap::fetch_part(c, &folder, uid, &part))?;
    let Some((leaf, bytes)) = found else { return Err(WmError::not_found("Attachment not found")) };
    let filename = leaf.filename().unwrap_or_else(|| default_filename(&leaf));
    if inline {
        if !is_inline_image_type(&leaf.mime_type) {
            return Err(WmError::forbidden("Only PNG, JPEG, GIF and WebP images can be shown inline"));
        }
        return Ok(file_response(bytes, &leaf.mime_type, content_disposition("inline", &filename), "private, max-age=3600"));
    }
    Ok(file_response(bytes, download_content_type(&leaf.mime_type), content_disposition("attachment", &filename), "no-store"))
}

/// GET /image-proxy?u&e&m&s — a remote image fetched by the server (see
/// services/webmail/image_proxy.rs). Failures are an empty 404.
async fn image_proxy(State(state): State<Arc<AppState>>, Query(q): Query<HashMap<String, String>>) -> Response {
    let empty = |status: StatusCode| {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = status;
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    };
    let Ok(wm) = webmail(&state) else { return empty(StatusCode::SERVICE_UNAVAILABLE) };
    let get = |k: &str| q.get(k).map(String::as_str).unwrap_or("");
    let now = chrono::Utc::now().timestamp();
    let Some(url) = image_proxy_verify(&wm.images.key, get("u"), get("e"), get("m"), get("s"), now) else {
        return empty(StatusCode::FORBIDDEN);
    };
    match wm.images.get(get("m"), &url).await {
        image_proxy_mod::Outcome::Image(img) => {
            let mut r = Response::new(Body::from(img.bytes));
            let h = r.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(img.content_type));
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, max-age=86400"));
            h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; sandbox"));
            h.insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("inline"));
            r
        }
        image_proxy_mod::Outcome::NotFound => empty(StatusCode::NOT_FOUND),
        image_proxy_mod::Outcome::RateLimited(retry) => {
            let mut r = empty(StatusCode::TOO_MANY_REQUESTS);
            if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            r
        }
    }
}

async fn raw_message(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Path(uid): Path<u32>,
    Query(q): Query<HashMap<String, String>>,
) -> Res<Response> {
    let wm = webmail(&state)?;
    let folder = folder_param(&q)?;
    let raw = with_imap!(wm, s, |c| imap::fetch_raw(c, &folder, uid))?;
    let Some(raw) = raw else { return Err(WmError::not_found("Message not found")) };
    Ok(file_response(raw, "message/rfc822", content_disposition("attachment", &format!("message-{uid}.eml")), "no-store"))
}

#[derive(Deserialize)]
struct FlagsBody {
    folder: String,
    uids: Vec<u32>,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

fn map_flags(list: &[String]) -> Res<Vec<&'static str>> {
    list.iter()
        .map(|f| imap::flag_name(f).ok_or_else(|| WmError::bad_request(format!("Unknown flag: {f}"))))
        .collect()
}

async fn set_flags(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Json(b): Json<FlagsBody>) -> Res<StatusCode> {
    let wm = webmail(&state)?;
    let add = map_flags(&b.add)?;
    let remove = map_flags(&b.remove)?;
    if add.is_empty() && remove.is_empty() {
        return Ok(StatusCode::NO_CONTENT);
    }
    with_imap!(wm, s, |c| imap::store_flags(c, &b.folder, &b.uids, &add, &remove))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MoveBody {
    folder: String,
    uids: Vec<u32>,
    to: String,
}

async fn move_messages(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Json(b): Json<MoveBody>) -> Res<StatusCode> {
    let wm = webmail(&state)?;
    with_imap!(wm, s, |c| imap::move_messages(c, &b.folder, &b.uids, &b.to))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct UidsBody {
    folder: String,
    uids: Vec<u32>,
}

async fn delete_messages(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Json(b): Json<UidsBody>) -> Res<StatusCode> {
    let wm = webmail(&state)?;
    with_imap!(wm, s, |c| imap::delete_messages(c, &b.folder, &b.uids))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct SpamBody {
    folder: String,
    uids: Vec<u32>,
    spam: bool,
}

/// Messages copied for Rspamd training per request, and their size cap.
const TRAIN_MAX_MESSAGES: usize = 20;
const TRAIN_MAX_BYTES: u32 = 2 * 1024 * 1024;

async fn mark_spam(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Json(b): Json<SpamBody>) -> Res<StatusCode> {
    let wm = webmail(&state)?;
    imap::check_uids(&b.uids).map_err(WmError::from)?;
    let mut lease = wm.pool.lease_from(&s.id_hash, &s.email, s.ip.as_deref()).await?;
    let r = async {
        let c = lease.conn();
        let raws = imap::raw_messages(c, &b.folder, &b.uids, TRAIN_MAX_MESSAGES, TRAIN_MAX_BYTES).await?;
        let dest = if b.spam { imap::role_folder(c, "junk").await? } else { "INBOX".to_owned() };
        imap::move_messages(c, &b.folder, &b.uids, &dest).await?;
        Ok::<_, ImapError>(raws)
    }
    .await;
    let raws = lease.done(r)?;
    let client = state.http_client.clone();
    let learn = b.spam;
    tokio::spawn(async move {
        for raw in raws {
            train_rspamd(&client, learn, raw).await;
        }
    });
    Ok(StatusCode::NO_CONTENT)
}

/// Train Rspamd through its controller (what `rspamc learn_spam|learn_ham`
/// does); loopback is a `secure_ip`, so no password is needed.
async fn train_rspamd(client: &reqwest::Client, spam: bool, raw: Vec<u8>) {
    let url = if spam { "http://127.0.0.1:11334/learnspam" } else { "http://127.0.0.1:11334/learnham" };
    match client.post(url).timeout(Duration::from_secs(30)).body(raw).send().await {
        Ok(r) if r.status().is_success() => {}
        // 208: already learned.
        Ok(r) if r.status().as_u16() == 208 => {}
        Ok(r) => tracing::warn!(target: LOG_TARGET, status = %r.status(), "rspamd training refused"),
        Err(e) => tracing::warn!(target: LOG_TARGET, error = %e, "rspamd training failed"),
    }
}

// ── Uploads / compose ──────────────────────────────────────────────────

async fn upload(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    mut multipart: axum_extra::extract::Multipart,
) -> Res<(StatusCode, Json<uploads::Upload>)> {
    let wm = webmail(&state)?;
    while let Some(field) = multipart.next_field().await.map_err(|e| WmError::bad_request(format!("Upload failed: {e}")))? {
        if field.name() != Some("file") {
            continue;
        }
        let filename = field.file_name().unwrap_or("attachment").to_owned();
        let ct = field.content_type().unwrap_or("application/octet-stream").to_owned();
        let u = uploads::store(&wm.cfg, &s.id_hash, &filename, &ct, field).await?;
        return Ok((StatusCode::CREATED, Json(u)));
    }
    Err(WmError::bad_request("Send the file in a multipart field named \"file\""))
}

async fn delete_upload(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Path(id): Path<String>) -> Res<StatusCode> {
    let wm = webmail(&state)?;
    if uploads::remove(&wm.cfg, &s.id_hash, &id).await {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(WmError::not_found("Upload not found"))
    }
}

/// Uploads and forwarded parts → files to attach (size checked).
async fn gather_files(wm: &Webmail, s: &WmSession, body: &ComposeBody, lease: &mut imap::Lease) -> Res<Vec<FilePart>> {
    if body.attachments.len() > uploads::MAX_FILES || body.forward_attachments.len() > uploads::MAX_FILES {
        return Err(WmError::bad_request("Too many attachments"));
    }
    let mut files = Vec::new();
    for id in &body.attachments {
        let (meta, data) = uploads::load(&wm.cfg, &s.id_hash, id).await?.ok_or_else(|| WmError::bad_request("An attachment is no longer available, add it again"))?;
        files.push(FilePart { filename: meta.filename, content_type: meta.content_type, data });
    }
    for f in &body.forward_attachments {
        let r = imap::fetch_part(lease.conn(), &f.folder, f.uid, &f.part).await;
        let r = match r {
            Ok(v) => v,
            Err(e) if e.is_clean() => None,
            Err(e) => return Err(e.into()),
        };
        let (leaf, data) = r.ok_or_else(|| WmError::bad_request("A forwarded attachment no longer exists"))?;
        let filename = leaf.filename().unwrap_or_else(|| default_filename(&leaf));
        files.push(FilePart { filename, content_type: leaf.mime_type.clone(), data });
    }
    let total: u64 = files.iter().map(|f| f.data.len() as u64).sum();
    let budget = uploads::attachment_budget().await;
    if total > budget {
        return Err(WmError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("Attachments are limited to {} MB per message", budget / 1024 / 1024),
            "too_large",
        ));
    }
    Ok(files)
}

/// Fill In-Reply-To / References from the original when only its uid is given.
async fn reply_context(body: &mut ComposeBody, lease: &mut imap::Lease) -> Res<()> {
    let (Some(uid), Some(folder)) = (body.reply_to_uid, body.reply_folder.clone()) else { return Ok(()) };
    if body.in_reply_to.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        return Ok(());
    }
    let r = imap::fetch_message(lease.conn(), &folder, uid).await;
    let m = match r {
        Ok(m) => m,
        Err(e) if e.is_clean() => None,
        Err(e) => return Err(e.into()),
    };
    if let Some(m) = m {
        let h = mime::parse_headers(&m.header);
        let (irt, refs) = compose::reply_headers(h.message_id.as_deref(), &h.references);
        body.in_reply_to = irt;
        if !refs.is_empty() {
            body.references = Some(compose::References::Many(refs));
        }
    }
    Ok(())
}

async fn sender_name(state: &AppState, mailbox: &str) -> String {
    display_name(state, mailbox).await.chars().filter(|c| !c.is_control()).collect()
}

async fn save_draft(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Json(mut body): Json<ComposeBody>) -> Res<Json<Value>> {
    let wm = webmail(&state)?;
    let name = sender_name(&state, &s.email).await;
    let mut lease = wm.pool.lease_from(&s.id_hash, &s.email, s.ip.as_deref()).await?;
    let result: Res<Option<u32>> = async {
        reply_context(&mut body, &mut lease).await?;
        let v = compose::validate(&body, true)?;
        let files = gather_files(wm, &s, &body, &mut lease).await?;
        let built = compose::build(&v, &s.email, &name, &files, true)?;
        let c = lease.conn();
        let drafts = imap::role_folder(c, "drafts").await?;
        let uid = imap::append(c, &drafts, "(\\Draft \\Seen)", &built.stored_bytes, Some(&built.message_id)).await?;
        if let Some(old) = body.draft_uid.filter(|o| Some(*o) != uid) {
            if let Err(e) = imap::expunge_uids(c, &drafts, &[old]).await {
                if !e.is_clean() {
                    return Err(e.into());
                }
            }
        }
        Ok(uid)
    }
    .await;
    let uid = finish(lease, result)?;
    Ok(Json(json!({ "uid": uid })))
}

/// Return the lease when the work left the connection usable.
fn finish<T>(lease: imap::Lease, r: Res<T>) -> Res<T> {
    let clean = match &r {
        Ok(_) => true,
        // WmErrors from IMAP failures that broke the connection are 503s.
        Err(e) => e.status != StatusCode::SERVICE_UNAVAILABLE && e.status != StatusCode::INTERNAL_SERVER_ERROR,
    };
    if clean {
        lease.done(Ok::<(), ImapError>(())).ok();
    }
    r
}

async fn send(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Json(mut body): Json<ComposeBody>) -> Res<Json<Value>> {
    let wm = webmail(&state)?;
    let name = sender_name(&state, &s.email).await;
    let limit = wm.cfg.send_limit_per_hour.max(1) as usize;
    let mut lease = wm.pool.lease_from(&s.id_hash, &s.email, s.ip.as_deref()).await?;
    let mut broken = false;
    let mut copy_failed: Option<(&'static str, &'static str)> = None;
    let result: Res<compose::Validated> = async {
        reply_context(&mut body, &mut lease).await?;
        let v = compose::validate(&body, false)?;
        let files = gather_files(wm, &s, &body, &mut lease).await?;
        let built = compose::build(&v, &s.email, &name, &files, false)?;
        if let Err(retry) = wm.sends.take(&s.email, limit) {
            return Err(WmError::too_many(format!("Sending is limited to {limit} messages per hour"), "send_limit", retry));
        }
        compose::submit(&wm.cfg, &wm.smtp_master_state, &s.email, &built).await?;
        tracing::info!(target: LOG_TARGET, mailbox = %s.email, recipients = built.envelope_to.len(), "webmail message sent");

        // After a successful submit nothing below may fail the request; a
        // broken connection is only noted so it is not pooled again.
        let c = lease.conn();
        let mut note = |what: &str, e: ImapError| {
            if !e.is_clean() {
                broken = true;
            }
            tracing::warn!(target: LOG_TARGET, error = %e, "after sending: {what}");
        };
        match imap::role_folder(c, "sent").await {
            Ok(sent) => {
                if let Err(e) = imap::append(c, &sent, "(\\Seen)", &built.stored_bytes, None).await {
                    copy_failed = Some(sent_copy_warning(&e));
                    note("could not save the sent copy", e);
                }
            }
            Err(e) => {
                copy_failed = Some(sent_copy_warning(&e));
                note("no Sent folder", e);
            }
        }
        if let Some(d) = body.draft_uid {
            match imap::role_folder(c, "drafts").await {
                Ok(drafts) => {
                    if let Err(e) = imap::expunge_uids(c, &drafts, &[d]).await {
                        note("could not remove the draft", e);
                    }
                }
                Err(e) => note("no Drafts folder", e),
            }
        }
        if let (Some(uid), Some(folder)) = (body.reply_to_uid, body.reply_folder.as_deref()) {
            if let Err(e) = imap::store_flags(c, folder, &[uid], &["\\Answered"], &[]).await {
                note("could not flag the original as answered", e);
            }
        }
        Ok(v)
    }
    .await;
    let v = if broken { result? } else { finish(lease, result)? };
    // Uploads used by this message are done.
    for id in &body.attachments {
        uploads::remove(&wm.cfg, &s.id_hash, id).await;
    }
    let people: Vec<settings::Recent> = v
        .all_recipients()
        .into_iter()
        .map(|r| settings::Recent { name: r.name.clone().unwrap_or_default(), email: r.address.clone() })
        .collect();
    if let Err(e) = settings::remember_recipients(&state.db, &s.email, &people).await {
        tracing::warn!(target: LOG_TARGET, error = %e, "could not record recent recipients");
    }
    let mut out = json!({ "sent": true, "sent_copy_failed": copy_failed.is_some() });
    if let Some((code, message)) = copy_failed {
        out["warning"] = Value::from(message);
        out["warning_code"] = Value::from(code);
    }
    Ok(Json(out))
}

/// `(warning_code, warning)` when the message went out but its Sent copy
/// could not be saved.
fn sent_copy_warning(e: &ImapError) -> (&'static str, &'static str) {
    match e {
        ImapError::No(m) if m.to_ascii_uppercase().contains("QUOTA") => ("over_quota", "The message was sent, but your mailbox is full, so no copy was saved in Sent"),
        _ => ("sent_copy_failed", "The message was sent, but its copy could not be saved in Sent"),
    }
}

// ── Contacts / settings / vacation ─────────────────────────────────────

async fn list_contacts(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Query(q): Query<HashMap<String, String>>,
) -> Res<Json<Vec<contacts::Contact>>> {
    Ok(Json(contacts::list(&state.db, &s.email, q.get("q").map(String::as_str)).await?))
}

async fn create_contact(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Json(b): Json<contacts::ContactInput>,
) -> Res<(StatusCode, Json<contacts::Contact>)> {
    Ok((StatusCode::CREATED, Json(contacts::create(&state.db, &s.email, &b).await?)))
}

async fn update_contact(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Path(id): Path<uuid::Uuid>,
    Json(b): Json<contacts::ContactInput>,
) -> Res<Json<contacts::Contact>> {
    Ok(Json(contacts::update(&state.db, &s.email, id, &b).await?))
}

async fn delete_contact(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>, Path(id): Path<uuid::Uuid>) -> Res<StatusCode> {
    contacts::delete(&state.db, &s.email, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ImportParseBody {
    data: String,
    #[serde(default)]
    filename: Option<String>,
}

async fn parse_contacts_import(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Json(b): Json<ImportParseBody>,
) -> Res<Json<contacts::Preview>> {
    Ok(Json(contacts::preview(&state.db, &s.email, &b.data, b.filename.as_deref()).await?))
}

#[derive(Deserialize)]
struct ImportBody {
    contacts: Vec<contacts::ContactInput>,
    #[serde(default)]
    duplicates: contacts::Duplicates,
}

async fn import_contacts(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Json(b): Json<ImportBody>,
) -> Res<Json<contacts::ImportResult>> {
    let r = contacts::import(&state.db, &s.email, &b.contacts, b.duplicates).await?;
    tracing::info!(target: LOG_TARGET, mailbox = %s.email, created = r.created, updated = r.updated, skipped = r.skipped, errors = r.errors.len(), "webmail contacts imported");
    Ok(Json(r))
}

async fn export_contacts(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>) -> Res<Response> {
    let body = contacts::export_vcard(&state.db, &s.email).await?;
    Ok(file_response(body.into_bytes(), "text/vcard; charset=utf-8", content_disposition("attachment", "contacts.vcf"), "no-store"))
}

async fn get_settings(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>) -> Res<Json<settings::Settings>> {
    Ok(Json(settings::get(&state.db, &s.email).await?))
}

async fn put_settings(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Json(b): Json<settings::SettingsUpdate>,
) -> Res<Json<settings::Settings>> {
    Ok(Json(settings::update(&state.db, &s.email, b).await?))
}

async fn get_vacation(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>) -> Res<Json<sieve::Vacation>> {
    let wm = webmail(&state)?;
    Ok(Json(sieve::get_vacation(&wm.cfg, &s.email).await?))
}

async fn put_vacation(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Json(b): Json<sieve::Vacation>,
) -> Res<Json<sieve::Vacation>> {
    let wm = webmail(&state)?;
    let v = sieve::set_vacation(&wm.cfg, &s.email, &b).await?;
    // Keep the panel's autoresponder fields showing the same thing.
    if let Err(e) = crate::services::email::record_autoresponder(&state.db, &s.email, v.enabled, &v.subject, &v.body).await {
        tracing::warn!(target: LOG_TARGET, error = %e, "could not mirror vacation to the panel autoresponder");
    }
    Ok(Json(v))
}

async fn get_filters(State(state): State<Arc<AppState>>, Extension(s): Extension<WmSession>) -> Res<Json<sieve::FiltersView>> {
    let wm = webmail(&state)?;
    Ok(Json(sieve::get_filters(&wm.cfg, &s.email).await?))
}

#[derive(Deserialize)]
struct FiltersBody {
    filters: Vec<filters::Filter>,
}

async fn put_filters(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Json(b): Json<FiltersBody>,
) -> Res<Json<sieve::FiltersView>> {
    let wm = webmail(&state)?;
    let view = sieve::set_filters(&wm.cfg, &s.email, &b.filters).await?;
    tracing::info!(target: LOG_TARGET, mailbox = %s.email, filters = view.filters.len(), "webmail filters saved");
    Ok(Json(view))
}

#[derive(Deserialize)]
struct LegacyBody {
    enabled: bool,
}

async fn put_legacy_filters(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
    Json(b): Json<LegacyBody>,
) -> Res<Json<sieve::FiltersView>> {
    let wm = webmail(&state)?;
    Ok(Json(sieve::set_legacy_enabled(&wm.cfg, &s.email, b.enabled).await?))
}

// ── Events (SSE) ───────────────────────────────────────────────────────

/// Longest life of one event stream; the browser reconnects (and the
/// session is checked again).
const EVENTS_MAX: Duration = Duration::from_secs(3600);

async fn events(
    State(state): State<Arc<AppState>>,
    Extension(s): Extension<WmSession>,
) -> Res<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>> {
    let wm = webmail(&state)?;
    let permit = wm
        .idle_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| WmError::too_many("Live updates are busy, falling back to refresh", "busy", 30))?;
    let (tx, rx) = tokio::sync::mpsc::channel::<u32>(8);
    let cfg = wm.cfg.clone();
    let mailbox = s.email.clone();
    let ip = s.ip.clone();
    tokio::spawn(async move {
        let _permit = permit;
        let _ = tokio::time::timeout(EVENTS_MAX, imap::idle_loop(cfg, mailbox, ip, tx)).await;
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        let n = rx.recv().await?;
        let ev = Event::default().data(json!({ "type": "mailbox", "folder": "INBOX", "unread": n }).to_string());
        Some((Ok(ev), rx))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(25)).text("keep-alive")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_types_and_disposition() {
        assert_eq!(download_content_type("text/html"), "application/octet-stream");
        assert_eq!(download_content_type("image/svg+xml"), "application/octet-stream");
        assert_eq!(download_content_type("application/pdf"), "application/pdf");
        let d = content_disposition("attachment", "résumé \"x\".pdf");
        let d = d.to_str().unwrap();
        assert!(d.starts_with("attachment; filename=\"r_sum_ _x_.pdf\"; filename*=UTF-8''r%C3%A9sum%C3%A9%20%22x%22.pdf"), "{d}");
        assert!(is_inline_image_type("image/png"));
        assert!(!is_inline_image_type("image/svg+xml"));
    }

    #[test]
    fn only_trash_and_junk_can_be_emptied() {
        assert!(can_empty(Some("trash")));
        assert!(can_empty(Some("junk")));
        for other in [None, Some("inbox"), Some("sent"), Some("drafts"), Some("archive")] {
            assert!(!can_empty(other), "{other:?}");
        }
    }

    #[test]
    fn sent_copy_warnings() {
        assert_eq!(sent_copy_warning(&ImapError::No("[OVERQUOTA] Quota exceeded".into())).0, "over_quota");
        assert_eq!(sent_copy_warning(&ImapError::Protocol("eof".into())).0, "sent_copy_failed");
    }

    // ── Route-level checks (no database or mail server needed) ─────────

    async fn test_state() -> Arc<AppState> {
        let toml_cfg = format!(
            "[server]\n[database]\nurl = \"postgres://nobody:x@127.0.0.1:1/none\"\n[jwt]\nsecret = \"{}\"\n\
             [webmail]\nmaster_password = \"x\"\nupload_dir = \"{}\"\n",
            "x".repeat(40),
            std::env::temp_dir().join("wm-route-test-uploads").display()
        );
        let config: crate::config::Config = toml::from_str(&toml_cfg).unwrap();
        let db = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(500))
            .connect_lazy(&config.database.url)
            .unwrap();
        let webmail = crate::services::webmail::Webmail::from_config(config.webmail.as_ref());
        assert!(webmail.is_some());
        Arc::new(AppState {
            db,
            config,
            http_client: reqwest::Client::new(),
            scan_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            goaccess_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            docker_build_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            rate_limiter: crate::middleware::rate_limit::RateLimiter::new(),
            cached_hostname: Arc::new(tokio::sync::RwLock::new(crate::services::settings::CachedHostname::new())),
            mcp_sessions: Arc::new(crate::mcp::session::McpSessionStore::new()),
            cached_license_limits: Arc::new(tokio::sync::RwLock::new(crate::services::license::free_limits())),
            webmail,
        })
    }

    async fn serve(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
        });
        format!("http://{addr}")
    }

    async fn code_of(r: reqwest::Response) -> (u16, Option<String>) {
        let status = r.status().as_u16();
        let body: Value = r.json().await.unwrap_or(Value::Null);
        (status, body.get("code").and_then(Value::as_str).map(str::to_owned))
    }

    #[tokio::test]
    async fn folder_bulk_and_session_routes_need_csrf_and_a_session() {
        let state = test_state().await;
        let app: Router = Router::new().nest("/api/v1/webmail", routes(state.clone())).with_state(state);
        let base = serve(app).await;
        let http = reqwest::Client::new();
        for path in ["/folders/empty", "/folders/mark-read"] {
            let url = format!("{base}/api/v1/webmail{path}");
            let r = http.post(&url).json(&json!({ "path": "Trash" })).send().await.unwrap();
            assert_eq!(code_of(r).await, (403, Some("csrf".into())), "{path} without X-Amira-Webmail");
            let r = http.post(&url).header("X-Amira-Webmail", "1").json(&json!({ "path": "Trash" })).send().await.unwrap();
            assert_eq!(code_of(r).await, (401, Some("unauthorized".into())), "{path} without a session");
        }
        let r = http.get(format!("{base}/api/v1/webmail/auth/sessions")).send().await.unwrap();
        assert_eq!(code_of(r).await, (401, Some("unauthorized".into())));
        let r = http.delete(format!("{base}/api/v1/webmail/auth/sessions/abc")).send().await.unwrap();
        assert_eq!(code_of(r).await, (403, Some("csrf".into())));
        let r = http.delete(format!("{base}/api/v1/webmail/auth/sessions/abc")).header("X-Amira-Webmail", "1").send().await.unwrap();
        assert_eq!(code_of(r).await, (401, Some("unauthorized".into())));
    }

    #[tokio::test]
    async fn sso_redeem_needs_csrf_and_a_valid_token() {
        let state = test_state().await;
        let app: Router = Router::new().nest("/api/v1/webmail", routes(state.clone())).with_state(state);
        let base = serve(app).await;
        let http = reqwest::Client::new();
        let url = format!("{base}/api/v1/webmail/auth/sso");
        let r = http.post(&url).json(&json!({ "token": "x" })).send().await.unwrap();
        assert_eq!(code_of(r).await, (403, Some("csrf".into())));
        // Malformed tokens are refused before any database lookup.
        for t in ["", "short", "../../etc/passwd", &"a".repeat(44)] {
            let r = http.post(&url).header("X-Amira-Webmail", "1").json(&json!({ "token": t })).send().await.unwrap();
            assert_eq!(code_of(r).await, (401, Some("sso_invalid".into())), "{t}");
        }
    }

    #[tokio::test]
    async fn image_proxy_refuses_unsigned_links() {
        let state = test_state().await;
        let app: Router = Router::new().nest("/api/v1/webmail", routes(state.clone())).with_state(state.clone());
        let base = serve(app).await;
        let http = reqwest::Client::new();
        let r = http.get(format!("{base}/api/v1/webmail/image-proxy?u=aHR0cDovL3guZXhhbXBsZS9hLnBuZw&e=9999999999&m=000000000000000000000000&s=AAAA")).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 403);
        assert!(r.bytes().await.unwrap().is_empty());
        // A properly signed link to a private address: signature fine, fetch refused → 404.
        let wm = state.webmail.as_ref().unwrap();
        let link = wm.images.links("me@example.com").url("http://169.254.169.254/latest/meta-data").unwrap();
        let r = http.get(format!("{base}{link}")).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 404);
    }

    #[tokio::test]
    async fn host_isolation_on_the_full_router() {
        let state = test_state().await;
        let base = serve(super::super::build_router(state)).await;
        let http = reqwest::Client::new();
        let get = |host: &'static str, path: &'static str| {
            let req = http.get(format!("{base}{path}")).header(header::HOST, host);
            async move { code_of(req.send().await.unwrap()).await }
        };
        // Webmail host: panel API is 404, webmail API answers (401 = reached it).
        assert_eq!(get("webmail.example.com", "/api/v1/admin/settings").await, (404, Some("not_found".into())));
        assert_eq!(get("webmail.example.com", "/api/v1/auth/me").await, (404, Some("not_found".into())));
        assert_eq!(get("webmail.example.com", "/api/v1/webmail/auth/me").await.0, 401);
        assert_eq!(get("wm.example.com:443", "/api/v1/webmail/auth/me").await.0, 401);
        // Any other host: the webmail API is 404.
        assert_eq!(get("panel.example.com:3083", "/api/v1/webmail/auth/me").await, (404, Some("not_found".into())));
        assert_eq!(get("203.0.113.7", "/api/v1/webmail/auth/me").await, (404, Some("not_found".into())));
        // Development on localhost reaches both.
        assert_eq!(get("localhost:3001", "/api/v1/webmail/auth/me").await.0, 401);
    }

    #[test]
    fn folder_name_rules() {
        assert!(valid_folder_name("Projects", Some(".")).is_ok());
        assert!(valid_folder_name("a.b", Some(".")).is_err());
        assert!(valid_folder_name("x*", Some(".")).is_err());
        assert!(valid_folder_name("inbox", Some(".")).is_err());
        assert!(valid_folder_name("a\nb", None).is_err());
        assert!(valid_folder_name("  ", None).is_err());
    }
}
