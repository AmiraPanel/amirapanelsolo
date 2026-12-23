//! Passkeys (WebAuthn): a signed-in account adds one in its profile and can
//! then sign in with it instead of password + authenticator code.
//!
//! * A passkey is tied to the host name it was made on (`rp_id`). A panel can
//!   be reached under several names, so the verifier is built per request
//!   from the page's `Origin`; a passkey made on `panel.example.com` is only
//!   offered, and only accepted, there. An IP address cannot hold passkeys.
//! * Sign-in is "discoverable": the browser offers the passkeys it holds for
//!   this address and the passkey itself says whose it is.
//! * The device must verify the person (fingerprint, face, PIN), so a passkey
//!   sign-in is two-factor by itself and does not ask for a TOTP code.
//! * Password sign-in stays as it is. Adding a passkey needs the current
//!   password; API keys, MCP tokens and "log in as customer" sessions cannot
//!   add or remove passkeys.

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::net::SocketAddr;
use std::sync::Arc;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::error::AppError;
use crate::models::{AuthUser, LoginResponse};
use crate::services::audit;
use crate::state::AppState;

/// Most passkeys one account may hold (a phone, a laptop, a security key…).
const MAX_PASSKEYS: i64 = 10;
/// How long a started registration or sign-in stays valid (5 minutes).
const CHALLENGE_SECS: i32 = 5 * 60;

/// Signed-in account: list, add, remove. Nested under `/auth`.
///
/// Registration checks the account password (and TOTP): it gets the same
/// strict per-IP limit as `/totp/*`, the rest the general API limit
/// (routes::build_router). Without either, wrong passwords could be tried
/// (and bcrypt run) without any limit.
pub fn protected_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/passkeys", get(list))
        .route("/passkeys/{id}", delete(remove))
}

/// Passkey registration (password + TOTP checked): rate-limited like TOTP.
pub fn registration_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/passkeys/register/start", post(register_start))
        .route("/passkeys/register/finish", post(register_finish))
}

/// The per-account attempt budget shared with the TOTP routes
/// (`totp-acct:<id>`, 10 per minute). `true` when it is used up.
fn account_attempt_limited(state: &AppState, account_id: uuid::Uuid) -> bool {
    state.rate_limiter.check_ip(&format!("totp-acct:{account_id}"), 10, 60).is_err()
}

/// Not signed in: sign in with a passkey. Nested under `/auth`.
pub fn login_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/passkey/start", post(login_start))
        .route("/passkey/finish", post(login_finish))
}

// ---------------------------------------------------------------------------
// The address this request came from
// ---------------------------------------------------------------------------

/// The verifier for the page that sent this request, and its host name.
///
/// A passkey is tied to a host name, not to a port: any page on that host
/// name — another port included — could ask the browser for it. So the
/// page must be one of the panel's own addresses ([`PanelOrigins`]), the
/// request must come from the browser itself (`Sec-Fetch-Site:
/// same-origin`, one `Origin`), and only then is the verifier built for it.
///
/// The request's own checks come first: one that will be refused costs no
/// database read.
async fn site(state: &AppState, headers: &HeaderMap) -> Result<(Webauthn, String), AppError> {
    let origin = browser_page(headers)?;
    let allowed = PanelOrigins::load(state).await;
    webauthn_for(&allowed_page(origin, &allowed)?, CHALLENGE_SECS)
}

fn passkeys_unavailable() -> AppError {
    AppError::BadRequest(
        "Passkeys need the panel's secure host name (https://…), not an IP address.".to_owned(),
    )
}

/// The panel's own addresses, where passkeys may be made and used: https,
/// a host name, and one of the panel's ports (443 only under the panel's
/// host names). `http://localhost` only in debug builds.
#[derive(Debug, Clone, Default)]
pub struct PanelOrigins {
    /// The panel's ports.
    ports: Vec<u16>,
    /// The panel's host names: on port 443, and on the panel ports too
    /// when those are not the panel's alone (`shared_ports`).
    names: Vec<String>,
    /// The panel ports also serve other sites (MiraServe: one listener
    /// set, the site picked by host name), so there too only `names`.
    shared_ports: bool,
}

impl PanelOrigins {
    pub(crate) fn new(ports: Vec<u16>, names: Vec<String>) -> Self {
        let mut ports: Vec<u16> = ports.into_iter().filter(|p| *p != 443 && *p != 0).collect();
        ports.sort_unstable();
        ports.dedup();
        let mut names: Vec<String> = names
            .iter()
            .map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|n| !n.is_empty())
            .collect();
        names.sort();
        names.dedup();
        Self { ports, names, shared_ports: false }
    }

    /// The panel ports are shared with other sites: only the panel's host
    /// names there.
    #[must_use]
    pub(crate) fn shared_ports(mut self) -> Self {
        self.shared_ports = true;
        self
    }

    /// Solo, from `solo.toml` ([`PanelListeners::of`]), MiraServe's panel
    /// record and `panel_settings`.
    pub async fn load(state: &AppState) -> Self {
        let mut listeners = PanelListeners::of(&state.config);
        if let Some((_, hosts)) = &mut listeners.miraserve {
            match crate::services::webserver::miraserve::served_panel_hosts().await {
                Some(served) => *hosts = served,
                None => {
                    tracing::warn!("panel addresses for passkeys: MiraServe's panel names unknown");
                    hosts.clear();
                }
            }
        }
        Self::load_with(&state.db, &listeners).await
    }

    /// Solo: the panel ports — `[panel] port` (3080, the installer's port,
    /// when it is not set), `panel_settings.panel_port` and, while MiraServe
    /// is the web server, its `panel_port` — never 443 nor a terminal or
    /// code editor port, and 3080 when none is left. Which names, per web
    /// server:
    /// - Nginx: the panel ports are the panel's own `server` blocks, so any
    ///   name there; port 443 only under `panel_settings.hostname` (not the
    ///   seeded `localhost`), as other names on 443 are the owner's sites.
    /// - MiraServe: one set of listeners for the panel and the sites, the
    ///   site picked by host name — on every port only the names its panel
    ///   site block answers under (`listeners.miraserve`: the panel record's
    ///   hostname, or the installer's `panel_hosts` until there is one).
    pub async fn load_with(db: &PgPool, listeners: &PanelListeners) -> Self {
        let settings: Vec<(String, String)> = sqlx::query_as(
            "SELECT key, value FROM panel_settings WHERE key IN ('hostname', 'panel_port')",
        )
        .fetch_all(db)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "panel addresses for passkeys: panel_settings unreadable");
            Vec::new()
        });
        let mut ports = vec![listeners.panel_port.unwrap_or(DEFAULT_PANEL_PORT)];
        let mut hostname = None;
        for (key, value) in settings {
            if key == "panel_port" {
                ports.extend(value.trim().parse::<u16>().ok());
            } else if !matches!(value.trim().to_ascii_lowercase().as_str(), "" | "localhost") {
                // (`localhost`: the seeded value before the setup wizard.)
                hostname = Some(value);
            }
        }
        let shared = listeners.miraserve.is_some();
        let names: Vec<String> = match &listeners.miraserve {
            Some((port, hosts)) => {
                ports.extend(*port);
                hosts.clone()
            }
            None => hostname.into_iter().collect(),
        };
        ports.retain(|p| *p != 443 && *p != 0 && !listeners.tool_ports.iter().any(|r| r.contains(p)));
        if ports.is_empty() {
            ports.push(DEFAULT_PANEL_PORT);
        }
        let origins = Self::new(ports, names);
        if shared { origins.shared_ports() } else { origins }
    }

    /// Whether passkeys may be used on the page `origin` (`https://host[:port]`).
    #[must_use]
    pub fn allows_page(&self, origin: &str) -> bool {
        Url::parse(origin).is_ok_and(|u| self.allows(&u))
    }

    fn allows(&self, origin: &Url) -> bool {
        let Some(host) = site_host(origin) else {
            return false;
        };
        if host == "localhost" {
            return cfg!(debug_assertions);
        }
        if origin.scheme() != "https" {
            return false;
        }
        // `port()` is `None` for the scheme's own port (443).
        match origin.port() {
            None => self.names.contains(&host),
            Some(port) => self.ports.contains(&port) && (!self.shared_ports || self.names.contains(&host)),
        }
    }
}

/// The installer's panel port, when `[panel] port` is not in solo.toml.
const DEFAULT_PANEL_PORT: u16 = 3080;

/// What `solo.toml` says about the panel's listeners, for [`PanelOrigins`].
#[derive(Debug, Clone, Default)]
pub struct PanelListeners {
    /// `[panel] port`.
    pub panel_port: Option<u16>,
    /// `[web.miraserve]` `panel_port` and `panel_hosts`, only while
    /// MiraServe is the web server (the section stays in solo.toml after a
    /// switch back to Nginx).
    pub miraserve: Option<(Option<u16>, Vec<String>)>,
    /// The terminal and code editor ports (`[terminal]` range and the
    /// HTTPS ports 1000 above it): they serve the user's own tools under
    /// the panel's host name, so they are never panel ports.
    pub tool_ports: Vec<std::ops::RangeInclusive<u16>>,
}

impl PanelListeners {
    #[must_use]
    pub fn of(config: &crate::config::Config) -> Self {
        let (start, end) = config
            .terminal
            .as_ref()
            .map_or((10000, 10999), |t| (t.port_range_start, t.port_range_end));
        Self {
            panel_port: config.panel.port,
            miraserve: (config.web.server == crate::config::WebServerKind::Miraserve)
                .then(|| (config.web.miraserve.panel_port, config.web.miraserve.panel_hosts.clone())),
            tool_ports: vec![start..=end, start.saturating_add(1000)..=end.saturating_add(1000)],
        }
    }
}

/// The page this browser request came from, when it is one of the panel's
/// own addresses: `Sec-Fetch-Site: same-origin` (every browser with
/// passkeys sends it), a JSON body, exactly one `Origin`.
fn page_origin(headers: &HeaderMap, allowed: &PanelOrigins) -> Result<Url, AppError> {
    allowed_page(browser_page(headers)?, allowed)
}

/// The request's own part of [`page_origin`], before any lookup: sent by
/// the browser from a page (`Sec-Fetch-Site: same-origin`, JSON, one
/// `Origin`). Returns that page.
fn browser_page(headers: &HeaderMap) -> Result<Url, AppError> {
    require_passkey_browser_request(headers)?;
    request_origin(headers)
}

/// `origin` when it is one of the panel's own addresses.
fn allowed_page(origin: Url, allowed: &PanelOrigins) -> Result<Url, AppError> {
    if !allowed.allows(&origin) {
        return Err(AppError::BadRequest(
            "Passkeys work only on the panel's own address.".to_owned(),
        ));
    }
    Ok(origin)
}

/// A request sent by the browser from a page of this panel (not by another
/// site, not by a script outside a browser).
fn require_passkey_browser_request(headers: &HeaderMap) -> Result<(), AppError> {
    let fetch_site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    if fetch_site != Some("same-origin") {
        return Err(AppError::Forbidden);
    }
    super::auth_cookie::require_same_origin_browser_request(headers)
}

/// The one `Origin` of the request.
fn request_origin(headers: &HeaderMap) -> Result<Url, AppError> {
    let mut all = headers.get_all("origin").iter();
    let (Some(one), None) = (all.next(), all.next()) else {
        return Err(passkeys_unavailable());
    };
    one.to_str().ok().and_then(|v| Url::parse(v).ok()).ok_or_else(passkeys_unavailable)
}

/// The verifier for one origin, and its host name. The browser is told to
/// give up after `lifetime_secs`, the time the challenge is kept: an answer
/// later than that would only meet an expired request.
fn webauthn_for(origin: &Url, lifetime_secs: i32) -> Result<(Webauthn, String), AppError> {
    let unavailable = passkeys_unavailable;
    let rp_id = site_host(origin).ok_or_else(unavailable)?;
    let webauthn = WebauthnBuilder::new(&rp_id, origin)
        .map_err(|_| unavailable())?
        .timeout(std::time::Duration::from_secs(u64::from(lifetime_secs.unsigned_abs())))
        .rp_name("Amira Solo")
        .build()
        .map_err(|_| unavailable())?;
    Ok((webauthn, rp_id))
}

/// The host name of an origin that may hold passkeys: a DNS name over https
/// (or `localhost` for development).
fn site_host(origin: &Url) -> Option<String> {
    let Some(url::Host::Domain(host)) = origin.host() else {
        return None;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 255 {
        return None;
    }
    match origin.scheme() {
        "https" => Some(host),
        "http" if host == "localhost" => Some(host),
        _ => None,
    }
}

fn rejected() -> AppError {
    AppError::BadRequest("the passkey was not accepted; please try again".to_owned())
}

/// Passkeys are a browser-session matter: not for API keys.
fn require_browser_session(user: &AuthUser) -> Result<(), AppError> {
    if user.is_api_key {
        return Err(AppError::Forbidden);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct PasskeyView {
    pub id: Uuid,
    pub name: String,
    /// The panel address this passkey works on.
    pub rp_id: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

async fn stored_passkeys(
    db: &PgPool,
    account_id: Uuid,
    rp_id: &str,
) -> Result<Vec<(Uuid, Passkey)>, AppError> {
    let rows = sqlx::query_as::<_, (Uuid, serde_json::Value)>(
        "SELECT id, passkey FROM account_passkeys WHERE account_id = $1 AND rp_id = $2",
    )
    .bind(account_id)
    .bind(rp_id)
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|(id, json)| {
            serde_json::from_value::<Passkey>(json)
                .map(|p| (id, p))
                .map_err(|e| AppError::Internal(format!("stored passkey is unreadable: {e}")))
        })
        .collect()
}

async fn save_challenge(
    db: &PgPool,
    kind: &str,
    account_id: Option<Uuid>,
    rp_id: &str,
    state: serde_json::Value,
    lifetime_secs: i32,
) -> Result<Uuid, AppError> {
    // Old rows are of no use to anyone; clear them as we go.
    sqlx::query("DELETE FROM passkey_challenges WHERE expires_at < NOW()")
        .execute(db)
        .await?;
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO passkey_challenges (id, kind, account_id, rp_id, state, expires_at) \
         VALUES ($1, $2, $3, $4, $5, NOW() + $6 * INTERVAL '1 second')",
    )
    .bind(id)
    .bind(kind)
    .bind(account_id)
    .bind(rp_id)
    .bind(state)
    .bind(lifetime_secs)
    .execute(db)
    .await?;
    Ok(id)
}

/// Take a started ceremony out of the table: it can be finished once, by the
/// account and on the address that started it.
async fn take_challenge(
    db: &PgPool,
    id: Uuid,
    kind: &str,
    account_id: Option<Uuid>,
    rp_id: &str,
) -> Result<serde_json::Value, AppError> {
    sqlx::query_scalar::<_, serde_json::Value>(
        "DELETE FROM passkey_challenges \
         WHERE id = $1 AND kind = $2 AND account_id IS NOT DISTINCT FROM $3 \
           AND rp_id = $4 AND expires_at > NOW() \
         RETURNING state",
    )
    .bind(id)
    .bind(kind)
    .bind(account_id)
    .bind(rp_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::BadRequest("this request has expired; please start again".to_owned()))
}

fn to_json<T: Serialize>(value: &T) -> Result<serde_json::Value, AppError> {
    serde_json::to_value(value).map_err(|e| AppError::Internal(e.to_string()))
}

/// A started ceremony: the browser gets `options`, and sends `challenge_id`
/// back with its answer.
#[derive(Debug, Serialize)]
pub struct Started<T> {
    pub challenge_id: Uuid,
    pub options: T,
}

// ---------------------------------------------------------------------------
// Signed in: list, add, remove
// ---------------------------------------------------------------------------

/// `GET /api/v1/auth/passkeys`
async fn list(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<PasskeyView>>, AppError> {
    require_browser_session(&user)?;
    Ok(Json(
        sqlx::query_as::<_, PasskeyView>(
            "SELECT id, name, rp_id, created_at, last_used_at FROM account_passkeys \
             WHERE account_id = $1 ORDER BY created_at",
        )
        .bind(user.id)
        .fetch_all(&state.db)
        .await?,
    ))
}

#[derive(Deserialize)]
struct RegisterStart {
    current_password: String,
    /// A code from the current authenticator: required when the account
    /// has TOTP on (a passkey signs in without TOTP, so adding one must
    /// prove the second factor too).
    #[serde(default)]
    totp_code: Option<String>,
}

/// `POST /api/v1/auth/passkeys/register/start`
///
/// Needs the current password: a passkey is a new way into the account, so a
/// borrowed session alone must not be able to add one.
async fn register_start(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Json(body): Json<RegisterStart>,
) -> Result<Json<Started<serde_json::Value>>, AppError> {
    require_browser_session(&user)?;
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    let (webauthn, rp_id) = site(&state, &headers).await?;

    let wrong_password = || AppError::BadRequest("current password is incorrect".to_owned());
    // Per account, before any password check (bcrypt) and whether or not
    // TOTP is on: the password confirmation is what stops a borrowed
    // session from adding a passkey, so it must not be guessable freely.
    if account_attempt_limited(&state, user.id) {
        return Err(AppError::BadRequest("too many attempts; wait a minute and try again".to_owned()));
    }
    if body.current_password.is_empty() || body.current_password.len() > 128 {
        return Err(wrong_password());
    }
    let (password_hash, email, username, totp_enabled, totp_secret): (String, String, String, bool, Option<String>) =
        sqlx::query_as("SELECT password_hash, email, username, totp_enabled, totp_secret FROM accounts WHERE id = $1")
            .bind(user.id)
            .fetch_optional(&state.db)
            .await?
            .ok_or(AppError::NotFound)?;
    let password = body.current_password;
    let password_ok = tokio::task::spawn_blocking(move || {
        bcrypt::verify(&password, &password_hash).unwrap_or(false)
    })
    .await
    .unwrap_or(false);
    if !password_ok {
        return Err(wrong_password());
    }
    if totp_enabled {
        // (The per-account limit above also covers the TOTP code.)
        let code = body.totp_code.as_deref().unwrap_or("").trim();
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AppError::BadRequest(
                "a code from your authenticator app is required to add a passkey".to_owned(),
            ));
        }
        let secret = totp_secret.ok_or_else(|| AppError::Internal("totp_secret missing".to_owned()))?;
        let totp = super::auth::totp_for(secret, email.clone())?;
        if !totp.check_current(code).unwrap_or(false) {
            return Err(AppError::BadRequest("invalid TOTP code".to_owned()));
        }
    }

    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM account_passkeys WHERE account_id = $1")
            .bind(user.id)
            .fetch_one(&state.db)
            .await?;
    if total >= MAX_PASSKEYS {
        return Err(AppError::BadRequest(format!(
            "you already have {MAX_PASSKEYS} passkeys; remove one before adding another"
        )));
    }
    // A device that already holds a passkey for this account is told so,
    // instead of silently creating a second one.
    let exclude: Vec<CredentialID> = stored_passkeys(&state.db, user.id, &rp_id)
        .await?
        .iter()
        .map(|(_, p)| p.cred_id().clone())
        .collect();
    let (options, registration) = webauthn
        .start_passkey_registration(user.id, &email, &username, Some(exclude))
        .map_err(|e| AppError::Internal(format!("passkey registration could not start: {e}")))?;
    // Sign-in asks the device "which passkeys do you hold for this site?", so
    // the passkey has to be stored on the device (discoverable). The library
    // leaves that optional; ask for it explicitly.
    let mut options = to_json(&options)?;
    if let Some(public_key) = options.get_mut("publicKey").and_then(|v| v.as_object_mut()) {
        let selection = public_key
            .entry("authenticatorSelection")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(selection) = selection.as_object_mut() {
            selection.insert("residentKey".to_owned(), serde_json::json!("required"));
            selection.insert("requireResidentKey".to_owned(), serde_json::json!(true));
            selection.insert("userVerification".to_owned(), serde_json::json!("required"));
        }
    }
    let challenge_id = save_challenge(
        &state.db,
        "register",
        Some(user.id),
        &rp_id,
        to_json(&registration)?,
        CHALLENGE_SECS,
    )
    .await?;
    Ok(Json(Started { challenge_id, options }))
}

#[derive(Deserialize)]
struct RegisterFinish {
    challenge_id: Uuid,
    #[serde(default)]
    name: String,
    credential: RegisterPublicKeyCredential,
}

/// `POST /api/v1/auth/passkeys/register/finish`
async fn register_finish(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    user: AuthUser,
    headers: HeaderMap,
    Json(body): Json<RegisterFinish>,
) -> Result<Json<PasskeyView>, AppError> {
    require_browser_session(&user)?;
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    let (webauthn, rp_id) = site(&state, &headers).await?;
    let name: String = body.name.chars().filter(|c| !c.is_control()).take(100).collect();
    let name = name.trim();
    let name = if name.is_empty() { "Passkey" } else { name };

    let saved = take_challenge(&state.db, body.challenge_id, "register", Some(user.id), &rp_id).await?;
    let registration: PasskeyRegistration =
        serde_json::from_value(saved).map_err(|e| AppError::Internal(e.to_string()))?;
    let passkey = webauthn
        .finish_passkey_registration(&body.credential, &registration)
        .map_err(|e| {
            tracing::warn!(account_id = %user.id, error = %e, "passkey registration rejected");
            rejected()
        })?;

    let view = sqlx::query_as::<_, PasskeyView>(
        "INSERT INTO account_passkeys (id, account_id, credential_id, rp_id, name, passkey) \
         SELECT $1, $2, $3, $4, $5, $6 \
         WHERE (SELECT COUNT(*) FROM account_passkeys WHERE account_id = $2) < $7 \
         RETURNING id, name, rp_id, created_at, last_used_at",
    )
    .bind(Uuid::new_v4())
    .bind(user.id)
    .bind(passkey.cred_id().as_ref())
    .bind(&rp_id)
    .bind(name)
    .bind(to_json(&passkey)?)
    .bind(MAX_PASSKEYS)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err) if db_err.constraint().is_some() => {
            AppError::Conflict("this passkey is already registered".to_owned())
        }
        _ => AppError::Database(e),
    })?
    .ok_or_else(|| AppError::BadRequest("you have reached the passkey limit".to_owned()))?;

    let client_ip = super::auth::extract_client_ip(&headers, peer_addr);
    audit::log_action(
        &state.db,
        Some(user.id),
        "passkey_added",
        Some("account"),
        Some(user.id),
        Some(serde_json::json!({ "name": view.name, "address": view.rp_id })),
        Some(&client_ip),
        None,
    )
    .await;
    Ok(Json(view))
}

/// `DELETE /api/v1/auth/passkeys/{id}`
async fn remove(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    user: AuthUser,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    require_browser_session(&user)?;
    let removed: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM account_passkeys WHERE id = $1 AND account_id = $2 RETURNING name, rp_id",
    )
    .bind(id)
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?;
    let Some((name, rp_id)) = removed else {
        return Err(AppError::NotFound);
    };
    let client_ip = super::auth::extract_client_ip(&headers, peer_addr);
    audit::log_action(
        &state.db,
        Some(user.id),
        "passkey_removed",
        Some("account"),
        Some(user.id),
        Some(serde_json::json!({ "name": name, "address": rp_id })),
        Some(&client_ip),
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Not signed in: sign in with a passkey
// ---------------------------------------------------------------------------

/// `POST /api/v1/auth/passkey/start`
async fn login_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Started<RequestChallengeResponse>>, AppError> {
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    let (webauthn, rp_id) = site(&state, &headers).await?;
    let (options, authentication) = webauthn
        .start_discoverable_authentication()
        .map_err(|e| AppError::Internal(format!("passkey sign-in could not start: {e}")))?;
    let challenge_id =
        save_challenge(&state.db, "login", None, &rp_id, to_json(&authentication)?, CHALLENGE_SECS).await?;
    Ok(Json(Started { challenge_id, options }))
}

#[derive(Deserialize)]
struct LoginFinish {
    challenge_id: Uuid,
    credential: PublicKeyCredential,
}

/// `POST /api/v1/auth/passkey/finish`
async fn login_finish(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginFinish>,
) -> Result<(HeaderMap, Json<LoginResponse>), AppError> {
    super::auth_cookie::require_same_origin_browser_request(&headers)?;
    let (webauthn, rp_id) = site(&state, &headers).await?;
    let client_ip = super::auth::extract_client_ip(&headers, peer_addr);

    let saved = take_challenge(&state.db, body.challenge_id, "login", None, &rp_id).await?;
    let authentication: DiscoverableAuthentication =
        serde_json::from_value(saved).map_err(|e| AppError::Internal(e.to_string()))?;

    // The passkey names its owner; an unknown or removed one is simply refused.
    let (account_id, _) = webauthn
        .identify_discoverable_authentication(&body.credential)
        .map_err(|_| AppError::Unauthorized)?;
    let passkeys = stored_passkeys(&state.db, account_id, &rp_id).await?;
    if passkeys.is_empty() {
        return Err(AppError::Unauthorized);
    }
    let keys: Vec<DiscoverableKey> = passkeys.iter().map(|(_, p)| p.into()).collect();
    let result = match webauthn.finish_discoverable_authentication(&body.credential, authentication, &keys) {
        Ok(result) => result,
        Err(e) => {
            if matches!(e, WebauthnError::CredentialPossibleCompromise) {
                possible_clone(&state.db, account_id, Some(&client_ip)).await;
            }
            tracing::warn!(%account_id, error = %e, "passkey sign-in rejected");
            audit::log_action(
                &state.db,
                Some(account_id),
                "login_failed",
                Some("account"),
                Some(account_id),
                Some(serde_json::json!({ "method": "passkey" })),
                Some(&client_ip),
                None,
            )
            .await;
            return Err(AppError::Unauthorized);
        }
    };

    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(&state.db)
            .await?
            .ok_or(AppError::Unauthorized)?;
    // Same answer as an unknown passkey, so the status is not disclosed.
    if account.status != "active" {
        return Err(AppError::Unauthorized);
    }

    // Keep the stored copy in step (use counter, backup state) and note the
    // use; a use counter that did not move forward is refused (cloned key).
    if !record_use(&state.db, account_id, &rp_id, &result, Some(&client_ip)).await? {
        return Err(AppError::Unauthorized);
    }
    super::auth::start_session(&state, &account, &client_ip, &headers, "passkey").await
}

/// Store a verified use of a passkey: its use counter, backup state and
/// last use. The row is locked and the counter compared with the CURRENT
/// stored value (not the copy taken when the challenge started), so two
/// overlapping challenges cannot both accept the same counter and a slower
/// writer cannot move the counter back. `false`: refused — the passkey is
/// gone, or its counter did not move forward (a possible copy of the key;
/// passkeys that always send 0 keep working).
async fn record_use(
    db: &PgPool,
    account_id: Uuid,
    rp_id: &str,
    result: &AuthenticationResult,
    client_ip: Option<&str>,
) -> Result<bool, AppError> {
    let mut tx = db.begin().await?;
    let row: Option<(Uuid, serde_json::Value, i64)> = sqlx::query_as(
        "SELECT id, passkey, COALESCE((passkey->'cred'->>'counter')::bigint, 0) FROM account_passkeys \
         WHERE account_id = $1 AND rp_id = $2 AND credential_id = $3 FOR UPDATE",
    )
    .bind(account_id)
    .bind(rp_id)
    .bind(result.cred_id().as_ref())
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, stored, current)) = row else {
        return Ok(false);
    };
    let used = i64::from(result.counter());
    if (used > 0 || current > 0) && used <= current {
        tx.rollback().await?;
        possible_clone(db, account_id, client_ip).await;
        return Ok(false);
    }
    let mut passkey: Passkey = serde_json::from_value(stored)
        .map_err(|e| AppError::Internal(format!("stored passkey is unreadable: {e}")))?;
    passkey.update_credential(result);
    sqlx::query("UPDATE account_passkeys SET passkey = $2, last_used_at = NOW() WHERE id = $1")
        .bind(id)
        .bind(to_json(&passkey)?)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// A passkey answered with a use counter that did not move forward: two
/// copies of the key may exist. Noted for the owner; nothing secret logged.
async fn possible_clone(db: &PgPool, account_id: Uuid, client_ip: Option<&str>) {
    tracing::warn!(%account_id, "passkey use counter did not move forward: possible copy of the key");
    audit::log_action(
        db,
        Some(account_id),
        "passkey_possible_clone",
        Some("account"),
        Some(account_id),
        None,
        client_ip,
        None,
    )
    .await;
}

// ---------------------------------------------------------------------------
// Signed in: confirm a step with a passkey (AI Guard re-check)
// ---------------------------------------------------------------------------

/// `passkey_challenges.kind` of a started re-check.
const REAUTH_KIND: &str = "reauth";
/// A started re-check is good for two minutes.
const REAUTH_CHALLENGE_SECS: i32 = 2 * 60;

/// A passkey answer to a re-check: the `challenge_id` from
/// [`reauth_start`] and what the browser signed. Its `Debug` prints neither.
#[derive(Deserialize)]
pub struct PasskeyProof {
    pub challenge_id: Uuid,
    pub credential: PublicKeyCredential,
}

impl std::fmt::Debug for PasskeyProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyProof").finish_non_exhaustive()
    }
}

/// What is kept between start and finish of a re-check.
#[derive(Serialize, Deserialize)]
struct ReauthChallenge {
    /// The page that started it: the answer must be signed for it.
    origin: String,
    /// The panel session that started it: only that session may answer.
    session: Uuid,
    /// The one step it confirms (`approve:<id>`, `guard_off`, …): the
    /// answer confirms that step and no other.
    purpose: String,
    authentication: PasskeyAuthentication,
}

/// The panel session (`sid`) of a request's own bearer token, read after
/// the auth middleware checked that token; `None` for API keys and for
/// tokens without a session.
#[must_use]
pub fn request_session(headers: &HeaderMap, jwt_secret: &str) -> Option<Uuid> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;
    crate::services::session_policy::session_id_of(token, jwt_secret)
}

/// The cheap part of [`reauth_precheck`], before the panel's addresses are
/// looked up: a browser session with its panel session, a same-origin
/// browser request.
pub fn reauth_request_precheck(user: &AuthUser, session: Option<Uuid>, headers: &HeaderMap) -> Result<(), AppError> {
    require_browser_session(user)?;
    session.ok_or(AppError::Forbidden)?;
    browser_page(headers).map(drop)
}

/// The checks before a re-check may start, cheap and without side effects
/// (run before the start limit is counted): a browser session (not an API
/// key) with its panel session, a same-origin browser request, from one of
/// the panel's own addresses. Returns that page's origin and the session.
pub fn reauth_precheck(
    user: &AuthUser,
    session: Option<Uuid>,
    headers: &HeaderMap,
    allowed: &PanelOrigins,
) -> Result<(Url, Uuid), AppError> {
    require_browser_session(user)?;
    let session = session.ok_or(AppError::Forbidden)?;
    Ok((page_origin(headers, allowed)?, session))
}

/// Start a re-check with a passkey for the signed-in user, for one step
/// (`purpose`): only the account's own passkeys for this address are
/// offered, and the device must verify the person (fingerprint, face, PIN).
/// The challenge is stored for that account, that session, that page and
/// that step, for two minutes, and can be answered once ([`reauth_verify`]).
pub async fn reauth_start(
    db: &PgPool,
    user: &AuthUser,
    session: Option<Uuid>,
    headers: &HeaderMap,
    allowed: &PanelOrigins,
    purpose: &str,
) -> Result<Started<RequestChallengeResponse>, AppError> {
    let (origin, session) = reauth_precheck(user, session, headers, allowed)?;
    let (webauthn, rp_id) = webauthn_for(&origin, REAUTH_CHALLENGE_SECS)?;
    let keys: Vec<Passkey> = stored_passkeys(db, user.id, &rp_id)
        .await?
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    if keys.is_empty() {
        return Err(AppError::BadRequest(
            "You have no passkey for this panel address. Use your 2FA code or password.".to_owned(),
        ));
    }
    // `start_passkey_authentication` asks for user verification (required)
    // and lists only these credentials.
    let (options, authentication) = webauthn
        .start_passkey_authentication(&keys)
        .map_err(|e| AppError::Internal(format!("passkey check could not start: {e}")))?;
    let saved = ReauthChallenge { origin: origin.as_str().to_owned(), session, purpose: purpose.to_owned(), authentication };
    let challenge_id = save_challenge(
        db,
        REAUTH_KIND,
        Some(user.id),
        &rp_id,
        to_json(&saved)?,
        REAUTH_CHALLENGE_SECS,
    )
    .await?;
    Ok(Started { challenge_id, options })
}

/// Check a passkey answer to a re-check started by [`reauth_start`]: a
/// browser session (not an API key), sent by the browser from the same
/// page and the same panel session that started it, for the same step
/// (`purpose`); started by this account, not used before, not expired,
/// signed by one of this account's passkeys for that address, with the
/// person verified, and its use counter moving forward ([`record_use`], as
/// at sign-in).
pub async fn reauth_verify(
    db: &PgPool,
    user: &AuthUser,
    session: Option<Uuid>,
    headers: &HeaderMap,
    purpose: &str,
    proof: &PasskeyProof,
) -> Result<(), AppError> {
    let account_id = user.id;
    require_browser_session(user)?;
    let session = session.ok_or(AppError::Forbidden)?;
    require_passkey_browser_request(headers)?;
    let page = request_origin(headers)?;
    let refused = || AppError::Validation("The passkey was not accepted. Try again.".to_owned());
    // Taken out whatever happens next: one answer per challenge.
    let (rp_id, saved): (String, serde_json::Value) = sqlx::query_as(
        "DELETE FROM passkey_challenges \
         WHERE id = $1 AND kind = $2 AND account_id = $3 AND expires_at > NOW() \
         RETURNING rp_id, state",
    )
    .bind(proof.challenge_id)
    .bind(REAUTH_KIND)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::Validation("This passkey request has expired. Try again.".to_owned()))?;
    let saved: ReauthChallenge =
        serde_json::from_value(saved).map_err(|e| AppError::Internal(format!("stored passkey check: {e}")))?;
    let origin = Url::parse(&saved.origin).map_err(|_| refused())?;
    if page != origin {
        tracing::warn!(%account_id, "passkey re-check answered from another page");
        return Err(refused());
    }
    if saved.session != session {
        tracing::warn!(%account_id, "passkey re-check answered from another session");
        return Err(refused());
    }
    if saved.purpose != purpose {
        tracing::warn!(%account_id, "passkey re-check answered for another step");
        return Err(refused());
    }
    let (webauthn, origin_rp_id) = webauthn_for(&origin, REAUTH_CHALLENGE_SECS)?;
    if origin_rp_id != rp_id {
        return Err(refused());
    }
    // Neither the credential nor the challenge is logged.
    let result = webauthn
        .finish_passkey_authentication(&proof.credential, &saved.authentication)
        .inspect_err(|_| tracing::warn!(%account_id, "passkey re-check rejected"));
    let result = match result {
        Ok(result) => result,
        Err(WebauthnError::CredentialPossibleCompromise) => {
            possible_clone(db, account_id, None).await;
            return Err(refused());
        }
        Err(_) => return Err(refused()),
    };
    if !result.user_verified() {
        tracing::warn!(%account_id, "passkey re-check without user verification");
        return Err(refused());
    }
    if record_use(db, account_id, &rp_id, &result, None).await? { Ok(()) } else { Err(refused()) }
}

/// A software passkey for tests: registers through the real ceremony and
/// answers challenges like a browser would.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use base64::Engine as _;
    use openssl::bn::{BigNum, BigNumContext};
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private};
    use openssl::sha::sha256;
    use openssl::sign::Signer;
    use serde_json::json;

    pub const ORIGIN: &str = "https://panel.example.com";
    pub const RP_ID: &str = "panel.example.com";

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    /// The headers of a same-origin JSON request from the panel page.
    pub fn page_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("origin", axum::http::HeaderValue::from_static(ORIGIN));
        headers.insert("content-type", axum::http::HeaderValue::from_static("application/json"));
        headers.insert("sec-fetch-site", axum::http::HeaderValue::from_static("same-origin"));
        headers
    }

    /// The panel of the tests: `panel.example.com` on 443, any name on 3080.
    pub fn panel_origins() -> PanelOrigins {
        PanelOrigins::new(vec![3080], vec![RP_ID.to_owned()])
    }

    pub fn browser_user(id: Uuid) -> AuthUser {
        AuthUser {
            id,
            email: format!("{id}@example.com"),
            role: "admin".to_owned(),
            is_api_key: false,
            api_key_id: None,
            api_permissions: None,
        }
    }

    pub struct SoftKey {
        key: PKey<Private>,
        cred_id: Vec<u8>,
        counter: u32,
    }

    fn challenge_of(options: &serde_json::Value) -> String {
        options["publicKey"]["challenge"].as_str().expect("challenge").to_owned()
    }

    /// Create a passkey for `account` through the real registration
    /// ceremony and store it as `register_finish` does.
    pub async fn register(db: &PgPool, account: Uuid) -> SoftKey {
        let (webauthn, rp_id) = webauthn_for(&Url::parse(ORIGIN).unwrap(), CHALLENGE_SECS).unwrap();
        let (options, registration) =
            webauthn.start_passkey_registration(account, "owner", "owner", None).unwrap();
        let options = serde_json::to_value(&options).unwrap();
        let client_data = json!({
            "type": "webauthn.create", "challenge": challenge_of(&options), "origin": ORIGIN, "crossOrigin": false,
        })
        .to_string();

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let (mut x, mut y, mut ctx) = (BigNum::new().unwrap(), BigNum::new().unwrap(), BigNumContext::new().unwrap());
        ec.public_key().affine_coordinates_gfp(&group, &mut x, &mut y, &mut ctx).unwrap();
        let cred_id = Uuid::new_v4().as_bytes().to_vec();

        // COSE_Key {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
        cose.extend(x.to_vec_padded(32).unwrap());
        cose.extend([0x22, 0x58, 0x20]);
        cose.extend(y.to_vec_padded(32).unwrap());
        let mut auth_data = sha256(RP_ID.as_bytes()).to_vec();
        auth_data.push(0x01 | 0x04 | 0x40); // user present, user verified, credential data
        auth_data.extend(0u32.to_be_bytes());
        auth_data.extend([0u8; 16]); // AAGUID
        auth_data.extend(u16::try_from(cred_id.len()).unwrap().to_be_bytes());
        auth_data.extend(&cred_id);
        auth_data.extend(cose);
        // {"fmt": "none", "attStmt": {}, "authData": …}
        let mut attestation = vec![0xa3, 0x63];
        attestation.extend(b"fmt");
        attestation.push(0x64);
        attestation.extend(b"none");
        attestation.push(0x67);
        attestation.extend(b"attStmt");
        attestation.push(0xa0);
        attestation.push(0x68);
        attestation.extend(b"authData");
        attestation.push(0x59);
        attestation.extend(u16::try_from(auth_data.len()).unwrap().to_be_bytes());
        attestation.extend(auth_data);

        let credential: RegisterPublicKeyCredential = serde_json::from_value(json!({
            "id": b64(&cred_id), "rawId": b64(&cred_id), "type": "public-key", "extensions": {},
            "response": { "attestationObject": b64(&attestation), "clientDataJSON": b64(client_data.as_bytes()) },
        }))
        .unwrap();
        let passkey = webauthn.finish_passkey_registration(&credential, &registration).unwrap();
        sqlx::query(
            "INSERT INTO account_passkeys (id, account_id, credential_id, rp_id, name, passkey) VALUES ($1, $2, $3, $4, 'test', $5)",
        )
        .bind(Uuid::new_v4())
        .bind(account)
        .bind(passkey.cred_id().as_ref())
        .bind(&rp_id)
        .bind(to_json(&passkey).unwrap())
        .execute(db)
        .await
        .unwrap();
        SoftKey { key: PKey::from_ec_key(ec).unwrap(), cred_id, counter: 0 }
    }

    impl SoftKey {
        /// Answer a started check; `verified` = the device checked the
        /// person (fingerprint, face, PIN).
        pub fn answer(&mut self, started: &Started<RequestChallengeResponse>, verified: bool) -> PasskeyProof {
            self.counter += 1;
            self.answer_with_counter(started, verified, self.counter)
        }

        /// [`Self::answer`] with a given use counter (a copied key, or a
        /// passkey that always sends 0).
        pub fn answer_with_counter(&self, started: &Started<RequestChallengeResponse>, verified: bool, counter: u32) -> PasskeyProof {
            let options = serde_json::to_value(&started.options).unwrap();
            let client_data = json!({ "type": "webauthn.get", "challenge": challenge_of(&options), "origin": ORIGIN, "crossOrigin": false }).to_string();
            let mut auth_data = sha256(RP_ID.as_bytes()).to_vec();
            auth_data.push(if verified { 0x01 | 0x04 } else { 0x01 });
            auth_data.extend(counter.to_be_bytes());
            let mut signer = Signer::new(MessageDigest::sha256(), &self.key).unwrap();
            signer.update(&auth_data).unwrap();
            signer.update(&sha256(client_data.as_bytes())).unwrap();
            let signature = signer.sign_to_vec().unwrap();
            let credential: PublicKeyCredential = serde_json::from_value(json!({
                "id": b64(&self.cred_id), "rawId": b64(&self.cred_id), "type": "public-key", "extensions": {},
                "response": {
                    "authenticatorData": b64(&auth_data), "clientDataJSON": b64(client_data.as_bytes()),
                    "signature": b64(&signature), "userHandle": null,
                },
            }))
            .unwrap();
            PasskeyProof { challenge_id: started.challenge_id, credential }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn origin(value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("origin", HeaderValue::from_static(value));
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers
    }

    fn rp_id_of(value: &'static str) -> Result<String, AppError> {
        let origin = page_origin(&origin(value), &test_support::panel_origins())?;
        webauthn_for(&origin, CHALLENGE_SECS).map(|(_, rp_id)| rp_id)
    }

    #[test]
    fn passkeys_belong_to_the_host_name_of_the_page() {
        assert_eq!(rp_id_of("https://Panel.Example.com:3080").unwrap(), "panel.example.com");
        assert_eq!(rp_id_of("https://panel.example.com").unwrap(), "panel.example.com");
        assert_eq!(rp_id_of("https://panel.example.com:443").unwrap(), "panel.example.com");
        // The panel port serves only the panel, under any name.
        assert_eq!(rp_id_of("https://other.example.net:3080").unwrap(), "other.example.net");
        assert_eq!(rp_id_of("http://localhost:5173").is_ok(), cfg!(debug_assertions));
    }

    #[test]
    fn only_the_panels_own_addresses_may_use_passkeys() {
        for bad in [
            // Same host name, another port (the code editor, a hosted app).
            "https://panel.example.com:11000",
            "https://panel.example.com:8443",
            // Port 443 under a name that is not the panel's.
            "https://shop.example.com",
            "https://203.0.113.9:3080",
            "https://[2001:db8::1]",
            "http://panel.example.com",
            "http://panel.example.com:3080",
            "null",
        ] {
            assert!(rp_id_of(bad).is_err(), "{bad}");
        }
        let empty = PanelOrigins::new(vec![], vec![]);
        assert!(page_origin(&origin("https://panel.example.com"), &empty).is_err());
        assert!(page_origin(&HeaderMap::new(), &test_support::panel_origins()).is_err());
    }

    #[test]
    fn the_browser_must_send_the_request_from_the_page_itself() {
        let panel = test_support::panel_origins();
        let mut no_fetch_metadata = origin("https://panel.example.com");
        no_fetch_metadata.remove("sec-fetch-site");
        assert!(matches!(page_origin(&no_fetch_metadata, &panel), Err(AppError::Forbidden)));
        let mut cross_site = origin("https://panel.example.com");
        cross_site.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(matches!(page_origin(&cross_site, &panel), Err(AppError::Forbidden)));
        let mut two = origin("https://panel.example.com");
        two.append("origin", HeaderValue::from_static("https://panel.example.com:11000"));
        assert!(page_origin(&two, &panel).is_err());
        // 443 is never an "any name" port.
        let ports = PanelOrigins::new(vec![3080, 443], vec![]);
        assert!(!ports.allows(&Url::parse("https://panel.example.com").unwrap()));
    }

    #[test]
    fn api_keys_cannot_manage_passkeys() {
        let mut user = AuthUser {
            id: Uuid::new_v4(),
            email: "a@example.com".to_owned(),
            role: "admin".to_owned(),
            is_api_key: true,
            api_key_id: Some(Uuid::new_v4()),
            api_permissions: None,
        };
        assert!(require_browser_session(&user).is_err());
        user.is_api_key = false;
        assert!(require_browser_session(&user).is_ok());
    }
}
