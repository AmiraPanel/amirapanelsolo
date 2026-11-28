//! Webmail sessions: the `amira_wm` cookie, the CSRF header rule, and the
//! `webmail_sessions` table (which stores only SHA-256 of the session id).

use axum::http::{HeaderMap, HeaderValue, Method};
use base64::Engine;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::config::WebmailConfig;

/// Session cookie name.
pub const COOKIE_NAME: &str = "amira_wm";
/// Cookie path: the webmail API only.
pub const COOKIE_PATH: &str = "/api/v1/webmail";
/// Header every state-changing request must carry (value `1`).
pub const CSRF_HEADER: &str = "x-amira-webmail";
/// Lifetime of inline-image URL tokens.
pub const INLINE_TOKEN_SECS: i64 = 3600;
/// `last_active_at` is written at most this often.
const TOUCH_EVERY_SECS: i64 = 60;
/// Idle limit of a session opened from the panel (one-click login).
pub const SSO_IDLE_SECS: u64 = 2 * 3600;
/// Absolute lifetime of a session opened from the panel.
pub const SSO_ABSOLUTE_SECS: u64 = 12 * 3600;

/// An authenticated webmail session.
#[derive(Debug, Clone)]
pub struct WmSession {
    /// SHA-256 of the cookie value (primary key).
    pub id_hash: Vec<u8>,
    /// Lowercased mailbox address.
    pub email: String,
    /// Browser address of the current request (set by the route
    /// middleware; passed to Dovecot on new IMAP connections).
    pub ip: Option<String>,
    /// Panel account (email) that opened this session with the one-click
    /// login; `None` for password logins.
    pub opened_by: Option<String>,
}

/// One row of `GET /auth/sessions`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SessionInfo {
    /// Opaque id (see [`public_id`]); never the cookie or its hash.
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub last_active_at: DateTime<Utc>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// The session making this request.
    pub current: bool,
    /// Panel account that opened it ("Open webmail"); null for password logins.
    pub opened_by: Option<String>,
    #[serde(skip)]
    pub id_hash: Vec<u8>,
}

/// Opaque, stable id of a session for the sessions list: a domain-separated
/// SHA-256 of the id hash, 128 bits in hex. It cannot be turned back into
/// the cookie or the stored hash, so it authenticates nothing.
#[must_use]
pub fn public_id(id_hash: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"amira-webmail-session-id\0");
    h.update(id_hash);
    hex::encode(&h.finalize()[..16])
}

/// Live sessions of `email`, most recently active first.
pub async fn list(db: &PgPool, cfg: &WebmailConfig, email: &str, current: &[u8]) -> Result<Vec<SessionInfo>, sqlx::Error> {
    type Row = (Vec<u8>, DateTime<Utc>, DateTime<Utc>, Option<String>, Option<String>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id_hash, created_at, last_active_at, ip, user_agent, opened_by FROM webmail_sessions \
         WHERE email = $1 ORDER BY last_active_at DESC, created_at DESC",
    )
    .bind(email)
    .fetch_all(db)
    .await?;
    let now = Utc::now();
    Ok(rows
        .into_iter()
        .filter(|(h, created, active, _, _, by)| {
            h.as_slice() == current || is_live_for(cfg, by.is_some(), *created, *active, now)
        })
        .map(|(id_hash, created_at, last_active_at, ip, user_agent, opened_by)| SessionInfo {
            id: public_id(&id_hash),
            current: id_hash.as_slice() == current,
            created_at,
            last_active_at,
            ip,
            user_agent,
            opened_by,
            id_hash,
        })
        .collect())
}

/// New random session id: 32 bytes, base64url without padding (43 chars).
#[must_use]
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 of a session id.
#[must_use]
pub fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn valid_token(t: &str) -> bool {
    t.len() == 43 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The session id from the request's cookies, if well-formed.
#[must_use]
pub fn token_from_headers(headers: &HeaderMap) -> Option<String> {
    for header in headers.get_all(axum::http::header::COOKIE) {
        let Ok(value) = header.to_str() else { continue };
        for part in value.split(';') {
            if let Some((name, val)) = part.trim().split_once('=') {
                if name == COOKIE_NAME && valid_token(val) {
                    return Some(val.to_owned());
                }
            }
        }
    }
    None
}

/// `Set-Cookie` for a new session: host-only, HttpOnly, Secure, Strict.
pub fn set_cookie(token: &str, max_age_secs: u64) -> Option<HeaderValue> {
    if !valid_token(token) {
        return None;
    }
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={token}; Path={COOKIE_PATH}; Max-Age={max_age_secs}; HttpOnly; Secure; SameSite=Strict"
    ))
    .ok()
}

/// `Set-Cookie` that removes the session cookie.
#[must_use]
pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "amira_wm=; Path=/api/v1/webmail; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Strict",
    )
}

/// CSRF rule: safe methods pass; anything else needs `X-Amira-Webmail: 1`
/// (a cross-site form cannot set a custom header, and a cross-site `fetch`
/// with one needs a CORS preflight the API never grants).
#[must_use]
pub fn csrf_ok(method: &Method, headers: &HeaderMap) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim() == "1")
}

/// Store a new session and return its id (the cookie value). `opened_by`
/// is the panel account's `(email, role)` for a one-click login from the
/// panel (such sessions have the shorter [`SSO_IDLE_SECS`] /
/// [`SSO_ABSOLUTE_SECS`] limits); `None` for a password login.
pub async fn create_opened_by(
    db: &PgPool,
    email: &str,
    ip: &str,
    user_agent: Option<&str>,
    opened_by: Option<(&str, &str)>,
) -> Result<String, sqlx::Error> {
    let token = new_token();
    let ua: Option<String> = user_agent.map(|u| u.chars().filter(|c| !c.is_control()).take(400).collect());
    sqlx::query(
        "INSERT INTO webmail_sessions (id_hash, email, ip, user_agent, opened_by, opened_by_role) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(hash_token(&token))
    .bind(email)
    .bind(ip.chars().take(64).collect::<String>())
    .bind(ua)
    .bind(opened_by.map(|(e, _)| e))
    .bind(opened_by.map(|(_, r)| r))
    .execute(db)
    .await?;
    Ok(token)
}

/// Validity of a session row at `now`.
#[must_use]
pub fn is_live(cfg: &WebmailConfig, created_at: DateTime<Utc>, last_active_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    let idle = chrono::Duration::seconds(i64::try_from(cfg.session_idle_secs).unwrap_or(i64::MAX / 4));
    let absolute = chrono::Duration::seconds(i64::try_from(cfg.session_absolute_secs).unwrap_or(i64::MAX / 4));
    now - last_active_at < idle && now - created_at < absolute
}

/// [`is_live`], with the panel-opened limits when `opened_from_panel`.
#[must_use]
pub fn is_live_for(cfg: &WebmailConfig, opened_from_panel: bool, created_at: DateTime<Utc>, last_active_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    if !is_live(cfg, created_at, last_active_at, now) {
        return false;
    }
    !opened_from_panel
        || (now - last_active_at < chrono::Duration::seconds(SSO_IDLE_SECS as i64)
            && now - created_at < chrono::Duration::seconds(SSO_ABSOLUTE_SECS as i64))
}

/// Resolve a cookie to a live session of an existing, active mailbox; refresh
/// its activity time. Expired rows are removed.
pub async fn lookup(db: &PgPool, cfg: &WebmailConfig, token: &str) -> Result<Option<WmSession>, sqlx::Error> {
    lookup_hash(db, cfg, &hash_token(token)).await
}

/// [`lookup`] by id hash (inline-image tokens carry the hash).
pub async fn lookup_hash(db: &PgPool, cfg: &WebmailConfig, id_hash: &[u8]) -> Result<Option<WmSession>, sqlx::Error> {
    type Row = (String, DateTime<Utc>, DateTime<Utc>, Option<bool>, Option<String>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT s.email, s.created_at, s.last_active_at, \
                (SELECT a.is_active FROM email_accounts a WHERE lower(a.email) = s.email LIMIT 1), \
                s.opened_by \
         FROM webmail_sessions s WHERE s.id_hash = $1",
    )
    .bind(id_hash)
    .fetch_optional(db)
    .await?;
    let Some((email, created_at, last_active_at, active, opened_by)) = row else { return Ok(None) };
    let now = Utc::now();
    if active != Some(true) || !is_live_for(cfg, opened_by.is_some(), created_at, last_active_at, now) {
        delete(db, id_hash).await?;
        return Ok(None);
    }
    if (now - last_active_at).num_seconds() >= TOUCH_EVERY_SECS {
        sqlx::query("UPDATE webmail_sessions SET last_active_at = NOW() WHERE id_hash = $1")
            .bind(id_hash)
            .execute(db)
            .await?;
    }
    Ok(Some(WmSession { id_hash: id_hash.to_vec(), email, ip: None, opened_by }))
}

/// Remove one session.
pub async fn delete(db: &PgPool, id_hash: &[u8]) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM webmail_sessions WHERE id_hash = $1").bind(id_hash).execute(db).await?;
    Ok(())
}

/// Remove expired sessions; returns their hashes.
pub async fn purge_expired(db: &PgPool, cfg: &WebmailConfig) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    let idle = i64::try_from(cfg.session_idle_secs).unwrap_or(i64::MAX / 4);
    let absolute = i64::try_from(cfg.session_absolute_secs).unwrap_or(i64::MAX / 4);
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
        "DELETE FROM webmail_sessions \
         WHERE last_active_at < NOW() - make_interval(secs => $1) \
            OR created_at < NOW() - make_interval(secs => $2) \
            OR (opened_by IS NOT NULL AND (last_active_at < NOW() - make_interval(secs => $3) \
                                           OR created_at < NOW() - make_interval(secs => $4))) \
         RETURNING id_hash",
    )
    .bind(idle as f64)
    .bind(absolute as f64)
    .bind(SSO_IDLE_SECS as f64)
    .bind(SSO_ABSOLUTE_SECS as f64)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|(h,)| h).collect())
}

// ── Inline-image tokens ───────────────────────────────────────────────
//
// The message iframe is sandboxed without `allow-same-origin`, so its image
// requests come from an opaque origin and browsers do not send the
// SameSite=Strict cookie with them. `cid:` images therefore carry a short
// token bound to the session, the message and the part.

fn inline_mac(key: &[u8; 32], id_hash: &[u8], folder: &str, uid: u32, part: &str, exp: i64) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(hex::encode(id_hash).as_bytes());
    mac.update(b"\n");
    mac.update(folder.as_bytes());
    mac.update(b"\n");
    mac.update(uid.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(part.as_bytes());
    mac.update(b"\n");
    mac.update(exp.to_string().as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// Token for `?t=` on an inline attachment URL: `<id-hash-hex>.<exp>.<mac>`.
#[must_use]
pub fn inline_token(key: &[u8; 32], id_hash: &[u8], folder: &str, uid: u32, part: &str) -> String {
    let exp = Utc::now().timestamp() + INLINE_TOKEN_SECS;
    let mac = inline_mac(key, id_hash, folder, uid, part, exp);
    format!("{}.{exp}.{}", hex::encode(id_hash), base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac))
}

/// Check an inline token; returns the session id hash it is bound to.
#[must_use]
pub fn verify_inline_token(key: &[u8; 32], token: &str, folder: &str, uid: u32, part: &str) -> Option<Vec<u8>> {
    let mut it = token.split('.');
    let (h, exp, mac) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() {
        return None;
    }
    let id_hash = hex::decode(h).ok().filter(|v| v.len() == 32)?;
    let exp: i64 = exp.parse().ok()?;
    if exp < Utc::now().timestamp() {
        return None;
    }
    let given = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(mac).ok()?;
    let mut m = Hmac::<Sha256>::new_from_slice(key).ok()?;
    m.update(hex::encode(&id_hash).as_bytes());
    m.update(b"\n");
    m.update(folder.as_bytes());
    m.update(b"\n");
    m.update(uid.to_string().as_bytes());
    m.update(b"\n");
    m.update(part.as_bytes());
    m.update(b"\n");
    m.update(exp.to_string().as_bytes());
    m.verify_slice(&given).ok()?;
    Some(id_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> WebmailConfig {
        toml::from_str("master_password = \"x\"").unwrap()
    }

    #[test]
    fn token_format_and_hash() {
        let t = new_token();
        assert_eq!(t.len(), 43);
        assert!(valid_token(&t));
        assert_eq!(hash_token(&t).len(), 32);
        assert_ne!(hash_token(&t), hash_token(&new_token()));
    }

    #[test]
    fn cookie_attributes() {
        let t = new_token();
        let c = set_cookie(&t, 2_592_000).unwrap();
        let c = c.to_str().unwrap();
        assert!(c.starts_with(&format!("amira_wm={t};")));
        for attr in ["Path=/api/v1/webmail", "HttpOnly", "Secure", "SameSite=Strict", "Max-Age=2592000"] {
            assert!(c.contains(attr), "{attr} missing in {c}");
        }
        assert!(!c.contains("Domain="), "cookie must be host-only");
        assert!(set_cookie("short", 1).is_none());
        assert!(clear_cookie().to_str().unwrap().contains("Max-Age=0"));
    }

    #[test]
    fn cookie_parsing() {
        let t = new_token();
        let mut h = HeaderMap::new();
        h.insert(axum::http::header::COOKIE, HeaderValue::from_str(&format!("other=1; amira_wm={t}; x=y")).unwrap());
        assert_eq!(token_from_headers(&h), Some(t));
        let mut bad = HeaderMap::new();
        bad.insert(axum::http::header::COOKIE, HeaderValue::from_static("amira_wm=../../etc"));
        assert_eq!(token_from_headers(&bad), None);
        assert_eq!(token_from_headers(&HeaderMap::new()), None);
    }

    #[test]
    fn csrf_guard() {
        let empty = HeaderMap::new();
        assert!(csrf_ok(&Method::GET, &empty));
        assert!(csrf_ok(&Method::HEAD, &empty));
        assert!(!csrf_ok(&Method::POST, &empty));
        assert!(!csrf_ok(&Method::DELETE, &empty));
        assert!(!csrf_ok(&Method::PUT, &empty));
        let mut ok = HeaderMap::new();
        ok.insert(CSRF_HEADER, HeaderValue::from_static("1"));
        assert!(csrf_ok(&Method::POST, &ok));
        assert!(csrf_ok(&Method::PATCH, &ok));
        let mut wrong = HeaderMap::new();
        wrong.insert(CSRF_HEADER, HeaderValue::from_static("0"));
        assert!(!csrf_ok(&Method::POST, &wrong));
    }

    #[test]
    fn session_lifetimes() {
        let c = cfg();
        assert_eq!(c.session_idle_secs, 8 * 3600);
        assert_eq!(c.session_absolute_secs, 30 * 86400);
        let now = Utc::now();
        assert!(is_live(&c, now - chrono::Duration::days(1), now - chrono::Duration::hours(1), now));
        assert!(!is_live(&c, now - chrono::Duration::days(1), now - chrono::Duration::hours(9), now), "idle");
        assert!(!is_live(&c, now - chrono::Duration::days(31), now, now), "absolute");
        // Panel-opened sessions: 2 h idle, 12 h absolute.
        assert!(is_live_for(&c, true, now - chrono::Duration::hours(11), now - chrono::Duration::minutes(90), now));
        assert!(!is_live_for(&c, true, now - chrono::Duration::hours(3), now - chrono::Duration::minutes(121), now), "sso idle");
        assert!(!is_live_for(&c, true, now - chrono::Duration::hours(13), now, now), "sso absolute");
        assert!(is_live_for(&c, false, now - chrono::Duration::hours(13), now - chrono::Duration::hours(3), now));
    }

    #[test]
    fn public_session_ids_are_opaque_and_stable() {
        let h = hash_token(&new_token());
        let id = public_id(&h);
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(id, public_id(&h), "stable");
        assert_ne!(id, hex::encode(&h[..16]), "not a prefix of the stored hash");
        assert_ne!(id, public_id(&hash_token(&new_token())));
    }

    #[test]
    fn inline_tokens_are_bound() {
        let key = [7u8; 32];
        let id = vec![1u8; 32];
        let t = inline_token(&key, &id, "INBOX", 5, "2");
        assert_eq!(verify_inline_token(&key, &t, "INBOX", 5, "2"), Some(id.clone()));
        assert!(verify_inline_token(&key, &t, "INBOX", 6, "2").is_none());
        assert!(verify_inline_token(&key, &t, "INBOX", 5, "3").is_none());
        assert!(verify_inline_token(&key, &t, "Sent", 5, "2").is_none());
        assert!(verify_inline_token(&[8u8; 32], &t, "INBOX", 5, "2").is_none());
        assert!(verify_inline_token(&key, "garbage", "INBOX", 5, "2").is_none());
    }
}
