//! Cloudflare Access: put a sign-in in front of a hostname (or a path) at
//! Cloudflare's edge — the panel, webmail, a site's admin area — with
//! allowed emails / email domains / one-time PIN / the identity providers
//! already configured in the Zero Trust account. Port of amira-api's
//! services::cloudflare_access for Amira Solo (Roundcube webmail has its own
//! login and no panel API; the machine paths are the same).
//!
//! - **Apps** are `self_hosted` Access applications with one reusable
//!   `allow` policy each. The panel records what it created
//!   (`cf_access_apps`) and only ever removes those.
//! - **Machine paths.** Protecting a panel hostname would lock out what
//!   cannot sign in through a browser: MCP clients, deploy webhooks, OAuth
//!   discovery/registration/token, e-mail campaign tracking links, health
//!   checks and Let's Encrypt. With "keep machine paths reachable" (default)
//!   the panel adds a `bypass` app covering exactly those paths
//!   ([`MACHINE_PATHS`]; sites get only the ACME path). Everything there
//!   still has its own authentication (bearer tokens, webhook secrets).
//! - **Defence in depth.** The Amira login still applies behind Access.
//!   Optionally ([`EnforceState`], `cf_access_enforce`) amira-solo itself
//!   rejects requests without a valid `Cf-Access-Jwt-Assertion` for the
//!   panel's app (RS256, keys from `https://<team>/cdn-cgi/access/certs`,
//!   audience = the app's AUD tag, issuer = the team domain), so a request
//!   that reaches the origin directly cannot skip Access. It can only be
//!   switched on from a request that itself carries a valid token (proof
//!   that Access works), and the machine paths stay exempt. Recovery:
//!   `UPDATE panel_settings SET value = 'false' WHERE key = 'cf_access_enforce'`
//!   (picked up within a minute).

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::error::AppError;
use crate::services::cloudflare_zt::{self as zt, AdminToken, CfError, Feature};
use crate::services::real_ip;

/// `panel_settings` key: `"true"` = amira-solo requires a valid Access token.
pub const SETTING_ENFORCE: &str = "cf_access_enforce";
/// `panel_settings` key: the Zero Trust team domain (`<team>.cloudflareaccess.com`).
pub const SETTING_TEAM: &str = "cf_access_team_domain";
/// Turns origin-side enforcement off from a shell on the server (the panel
/// picks it up within a minute; no restart).
pub const RECOVERY_COMMAND: &str =
    "sudo -u postgres psql amira_solo -c \"UPDATE panel_settings SET value = 'false' WHERE key = 'cf_access_enforce'\"";
/// Header Cloudflare Access adds to every request it lets through.
pub const JWT_HEADER: &str = "cf-access-jwt-assertion";

/// Paths of the panel that machines call (no browser sign-in possible).
pub const MACHINE_PATHS: &[&str] = &[
    "/api/v1/mcp",
    "/api/v1/webhooks",
    "/api/v1/agent-upload",
    "/api/v1/track",
    "/api/v1/unsubscribe",
    "/api/v1/health",
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-protected-resource",
    "/.well-known/acme-challenge",
    "/register",
    "/token",
];

/// Paths of any site that must stay reachable (certificate renewals).
pub const SITE_MACHINE_PATHS: &[&str] = &["/.well-known/acme-challenge"];

/// Whether `path` is one of the panel's machine paths (exempt from
/// origin-side enforcement). Matches whole segments only.
#[must_use]
pub fn is_machine_path(path: &str) -> bool {
    MACHINE_PATHS.iter().any(|p| {
        path == *p
            || path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

// ---------------------------------------------------------------------------
// Cloudflare API
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfIdp {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub idp_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfPolicy {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub decision: String,
    #[serde(default)]
    pub include: Vec<Value>,
    #[serde(default)]
    pub precedence: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfApp {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub self_hosted_domains: Vec<String>,
    #[serde(default)]
    pub aud: String,
    #[serde(rename = "type", default)]
    pub app_type: String,
    #[serde(default)]
    pub policies: Vec<CfPolicy>,
}

fn acc(account_id: &str) -> String {
    format!("/accounts/{}", urlencoding::encode(account_id))
}

/// The team domain, or `None` when Zero Trust is not set up in the account.
pub async fn team_domain(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
) -> Result<Option<String>, CfError> {
    match zt::get::<Value>(
        http,
        token,
        &format!("{}/access/organizations", acc(account_id)),
    )
    .await
    {
        Ok(org) => Ok(org
            .get("auth_domain")
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
            .map(str::to_ascii_lowercase)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(e),
    }
}

pub async fn list_idps(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
) -> Result<Vec<CfIdp>, CfError> {
    zt::get(
        http,
        token,
        &format!("{}/access/identity_providers?per_page=100", acc(account_id)),
    )
    .await
}

pub async fn list_apps(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
) -> Result<Vec<CfApp>, CfError> {
    zt::get(
        http,
        token,
        &format!("{}/access/apps?per_page=500", acc(account_id)),
    )
    .await
}

async fn create_policy(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    body: &Value,
) -> Result<CfPolicy, CfError> {
    zt::call(
        http,
        token,
        reqwest::Method::POST,
        &format!("{}/access/policies", acc(account_id)),
        Some(body),
    )
    .await
}

async fn delete_policy(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    id: &str,
) -> Result<(), CfError> {
    match zt::call::<Value>(
        http,
        token,
        reqwest::Method::DELETE,
        &format!(
            "{}/access/policies/{}",
            acc(account_id),
            urlencoding::encode(id)
        ),
        None,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() => Ok(()),
        Err(e) => Err(e),
    }
}

async fn create_app(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    body: &Value,
) -> Result<CfApp, CfError> {
    zt::call(
        http,
        token,
        reqwest::Method::POST,
        &format!("{}/access/apps", acc(account_id)),
        Some(body),
    )
    .await
}

async fn delete_app(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    id: &str,
) -> Result<(), CfError> {
    match zt::call::<Value>(
        http,
        token,
        reqwest::Method::DELETE,
        &format!(
            "{}/access/apps/{}",
            acc(account_id),
            urlencoding::encode(id)
        ),
        None,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() => Ok(()),
        Err(e) => Err(e),
    }
}

async fn ensure_otp_idp(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    idps: &[CfIdp],
) -> Result<String, CfError> {
    if let Some(i) = idps.iter().find(|i| i.idp_type == "onetimepin") {
        return Ok(i.id.clone());
    }
    let created: CfIdp = zt::call(
        http,
        token,
        reqwest::Method::POST,
        &format!("{}/access/identity_providers", acc(account_id)),
        Some(&json!({ "name": "One-time PIN", "type": "onetimepin", "config": {} })),
    )
    .await?;
    Ok(created.id)
}

// ---------------------------------------------------------------------------
// Requests, previews, policy bodies
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct AccessRequest {
    pub hostname: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub email_domains: Vec<String>,
    #[serde(default)]
    pub one_time_pin: bool,
    #[serde(default)]
    pub idp_ids: Vec<String>,
    #[serde(default = "default_session")]
    pub session_duration: String,
    #[serde(default = "yes")]
    pub bypass_machine_paths: bool,
}

fn default_session() -> String {
    "24h".to_owned()
}

const fn yes() -> bool {
    true
}

/// A validated request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Normalized {
    pub hostname: String,
    pub path: String,
    pub emails: Vec<String>,
    pub email_domains: Vec<String>,
    pub one_time_pin: bool,
    pub idp_ids: Vec<String>,
    pub session_duration: String,
    pub bypass: bool,
}

pub fn normalize(req: &AccessRequest) -> Result<Normalized, AppError> {
    let hostname = zt::normalize_hostname(&req.hostname)?;
    let path = req
        .path
        .as_deref()
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_owned();
    if !path.is_empty()
        && (!path.starts_with('/')
            || path.len() > 200
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.~*".contains(&b)))
    {
        return Err(AppError::Validation(
            "Path: starts with '/', letters, digits and - _ . ~ * only (example: /wp-admin)"
                .to_owned(),
        ));
    }
    let mut emails = Vec::new();
    for e in &req.emails {
        let e = e.trim().to_ascii_lowercase();
        if e.is_empty() {
            continue;
        }
        let ok = e.len() <= 254
            && e.split_once('@').is_some_and(|(l, d)| {
                !l.is_empty()
                    && zt::normalize_hostname(d).is_ok()
                    && !l.contains(char::is_whitespace)
            });
        if !ok {
            return Err(AppError::Validation(format!(
                "'{e}' is not an email address"
            )));
        }
        if !emails.contains(&e) {
            emails.push(e);
        }
    }
    let mut domains = Vec::new();
    for d in &req.email_domains {
        let d = d.trim().trim_start_matches('@');
        if d.is_empty() {
            continue;
        }
        let d = zt::normalize_hostname(d)?;
        if !domains.contains(&d) {
            domains.push(d);
        }
    }
    let idp_ids: Vec<String> = req
        .idp_ids
        .iter()
        .map(|i| i.trim().to_owned())
        .filter(|i| !i.is_empty())
        .collect();
    if idp_ids
        .iter()
        .any(|i| i.len() > 64 || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return Err(AppError::Validation(
            "Unknown identity provider id".to_owned(),
        ));
    }
    if emails.is_empty() && domains.is_empty() && idp_ids.is_empty() {
        return Err(AppError::Validation(
            "Say who may sign in: at least one email address, email domain or identity provider."
                .to_owned(),
        ));
    }
    if req.one_time_pin && emails.is_empty() && domains.is_empty() {
        return Err(AppError::Validation(
            "A one-time PIN is sent to an email address: list the allowed emails or email domains too.".to_owned(),
        ));
    }
    let s = req.session_duration.trim();
    let session_ok = s.len() <= 8
        && (s.ends_with('h') || s.ends_with('m'))
        && s[..s.len() - 1]
            .parse::<u32>()
            .is_ok_and(|n| n > 0 && n <= 8760);
    if !session_ok {
        return Err(AppError::Validation(
            "Session duration like 30m, 24h or 720h".to_owned(),
        ));
    }
    Ok(Normalized {
        hostname,
        path,
        emails,
        email_domains: domains,
        one_time_pin: req.one_time_pin,
        idp_ids,
        session_duration: s.to_owned(),
        bypass: req.bypass_machine_paths,
    })
}

/// The `include` rules of the allow policy.
#[must_use]
pub fn include_rules(n: &Normalized) -> Vec<Value> {
    let mut include: Vec<Value> = n
        .emails
        .iter()
        .map(|e| json!({ "email": { "email": e } }))
        .collect();
    include.extend(
        n.email_domains
            .iter()
            .map(|d| json!({ "email_domain": { "domain": d } })),
    );
    if include.is_empty() {
        // Anyone who signs in with one of these providers.
        include.extend(
            n.idp_ids
                .iter()
                .map(|id| json!({ "login_method": { "id": id } })),
        );
    }
    include
}

/// Human summary of `include` rules ("emails: a@x; email domain: y").
#[must_use]
pub fn summarize_include(include: &[Value], idps: &[CfIdp]) -> String {
    let mut emails = Vec::new();
    let mut domains = Vec::new();
    let mut other = Vec::new();
    for r in include {
        if let Some(e) = r.pointer("/email/email").and_then(Value::as_str) {
            emails.push(e.to_owned());
        } else if let Some(d) = r.pointer("/email_domain/domain").and_then(Value::as_str) {
            domains.push(d.to_owned());
        } else if let Some(id) = r.pointer("/login_method/id").and_then(Value::as_str) {
            other.push(format!(
                "login: {}",
                idps.iter()
                    .find(|i| i.id == id)
                    .map_or(id, |i| i.name.as_str())
            ));
        } else if r.get("everyone").is_some() {
            other.push("everyone".to_owned());
        } else if let Some(k) = r.as_object().and_then(|o| o.keys().next()) {
            other.push(k.replace('_', " "));
        }
    }
    let mut parts = Vec::new();
    if !emails.is_empty() {
        parts.push(format!("emails: {}", emails.join(", ")));
    }
    if !domains.is_empty() {
        parts.push(format!("email domain: {}", domains.join(", ")));
    }
    parts.extend(other);
    parts.join("; ")
}

/// Domain (host + path) of an app.
#[must_use]
pub fn app_domain(hostname: &str, path: &str) -> String {
    format!("{hostname}{path}")
}

/// The bypass destinations under a hostname.
#[must_use]
pub fn bypass_domains(hostname: &str, panel_host: bool) -> Vec<String> {
    let paths = if panel_host {
        MACHINE_PATHS
    } else {
        SITE_MACHINE_PATHS
    };
    paths.iter().map(|p| app_domain(hostname, p)).collect()
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct AccessPreview {
    pub actions: Vec<String>,
    pub warnings: Vec<String>,
    pub blocked: bool,
}

/// Which of this server's hostnames `host` is.
async fn host_kind(db: &PgPool, host: &str) -> Option<&'static str> {
    let known = crate::services::cloudflare_tunnel::known_hostnames(db)
        .await
        .ok()?;
    known
        .iter()
        .find(|k| k.hostname == host)
        .map(|k| k.kind.as_str())
}

pub async fn preview(
    db: &PgPool,
    http: &reqwest::Client,
    tok: &AdminToken,
    account_id: &str,
    req: &AccessRequest,
) -> Result<AccessPreview, AppError> {
    let n = normalize(req)?;
    let mut p = AccessPreview::default();
    let team = team_domain(http, &tok.token, account_id)
        .await
        .map_err(|e| e.into_app("read the Zero Trust organization", Feature::Access))?;
    let Some(team) = team else {
        p.blocked = true;
        p.actions.push("Zero Trust is not set up in this Cloudflare account yet: open one.dash.cloudflare.com once, choose a team name (the free plan is enough), then come back.".to_owned());
        return Ok(p);
    };
    let domain = app_domain(&n.hostname, &n.path);
    let apps = list_apps(http, &tok.token, account_id)
        .await
        .map_err(|e| e.into_app("list Access applications", Feature::Access))?;
    if let Some(a) = apps.iter().find(|a| {
        a.domain.eq_ignore_ascii_case(&domain)
            || a.self_hosted_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&domain))
    }) {
        p.blocked = true;
        p.actions.push(format!("{domain} is already protected by the Access application \"{}\"; change it in the Zero Trust dashboard or remove it first.", a.name));
        return Ok(p);
    }
    let kind = host_kind(db, &n.hostname).await;
    p.actions.push(format!(
        "Create the Access application \"Amira: {domain}\" (team {team}); visitors sign in at Cloudflare before reaching {domain}."
    ));
    let idps = list_idps(http, &tok.token, account_id)
        .await
        .unwrap_or_default();
    p.actions.push(format!(
        "Allow: {}.",
        summarize_include(&include_rules(&n), &idps)
    ));
    if n.one_time_pin {
        p.actions.push(if idps.iter().any(|i| i.idp_type == "onetimepin") {
            "Sign-in with a one-time PIN sent by email.".to_owned()
        } else {
            "Turn on the One-time PIN login method in the account (sign-in with a code sent by email).".to_owned()
        });
    }
    if !n.idp_ids.is_empty() {
        let names: Vec<String> = n
            .idp_ids
            .iter()
            .map(|id| {
                idps.iter()
                    .find(|i| &i.id == id)
                    .map_or_else(|| id.clone(), |i| i.name.clone())
            })
            .collect();
        p.actions.push(format!(
            "Login methods offered: {}{}.",
            names.join(", "),
            if n.one_time_pin { ", One-time PIN" } else { "" }
        ));
    }
    p.actions
        .push(format!("Sessions last {}.", n.session_duration));
    let panel_like = matches!(kind, Some("panel" | "webmail"));
    if n.bypass && n.path.is_empty() {
        let list = if kind == Some("panel") {
            MACHINE_PATHS
        } else {
            SITE_MACHINE_PATHS
        };
        p.actions.push(format!(
            "Keep reachable without Access (bypass): {}.",
            list.join(", ")
        ));
    }
    if kind == Some("panel") {
        p.warnings
            .push("The Amira login still applies behind Cloudflare Access (two locks).".to_owned());
        if !n.bypass {
            p.warnings.push("Without the bypass, MCP clients (Claude, IDEs), deploy webhooks and Let's Encrypt renewals for this host stop working.".to_owned());
        }
        p.warnings.push("Scripts that call the panel's REST API with an API key need a Cloudflare service token (CF-Access-Client-Id/Secret headers) or another, unprotected hostname.".to_owned());
        p.warnings.push(
            "Cloudflare's free plan limits uploads through its proxy to 100 MB per request."
                .to_owned(),
        );
    } else if panel_like && !n.bypass {
        p.warnings.push(
            "Without the bypass, Let's Encrypt renewals for this host stop working.".to_owned(),
        );
    }
    if kind.is_none() {
        p.warnings.push(format!(
            "{} is not one of this server's hostnames; the application is created anyway.",
            n.hostname
        ));
    }
    Ok(p)
}

#[derive(Debug, Clone, Serialize)]
pub struct AppView {
    pub id: String,
    pub name: String,
    pub domain: String,
    pub aud: String,
    #[serde(rename = "type")]
    pub app_type: String,
    pub policies: Vec<Value>,
    pub managed: bool,
    pub matches: Option<&'static str>,
    pub bypass_paths: Vec<String>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct ManagedApp {
    id: Uuid,
    cf_account_id: String,
    cf_app_id: String,
    hostname: String,
    path: String,
    cf_policy_id: Option<String>,
    role: String,
    parent_id: Option<Uuid>,
}

async fn managed_apps(db: &PgPool) -> Result<Vec<ManagedApp>, AppError> {
    Ok(sqlx::query_as::<_, ManagedApp>(
        "SELECT id, cf_account_id, cf_app_id, hostname, path, cf_policy_id, role, parent_id FROM cf_access_apps ORDER BY created_at",
    )
    .fetch_all(db)
    .await?)
}




/// Create the protection (and its bypass app).
pub async fn protect(
    db: &PgPool,
    http: &reqwest::Client,
    tok: &AdminToken,
    account_id: &str,
    admin_id: Uuid,
    req: &AccessRequest,
) -> Result<(AppView, Vec<String>), AppError> {
    let pre = preview(db, http, tok, account_id, req).await?;
    if pre.blocked {
        return Err(AppError::Validation(pre.actions.join(" ")));
    }
    let n = normalize(req)?;
    let kind = host_kind(db, &n.hostname).await;
    let domain = app_domain(&n.hostname, &n.path);
    let mut notes = Vec::new();
    let idps = list_idps(http, &tok.token, account_id)
        .await
        .map_err(|e| e.into_app("list identity providers", Feature::Access))?;
    let mut allowed: Vec<String> = n.idp_ids.clone();
    if n.one_time_pin {
        let otp = ensure_otp_idp(http, &tok.token, account_id, &idps)
            .await
            .map_err(|e| e.into_app("turn on the one-time PIN login", Feature::Access))?;
        if !allowed.contains(&otp) {
            allowed.push(otp);
        }
    }

    // 1. The allow policy, then the app that uses it.
    let policy = create_policy(
        http,
        &tok.token,
        account_id,
        &json!({
            "name": format!("Amira: {domain}"),
            "decision": "allow",
            "include": include_rules(&n),
            "exclude": [],
            "require": [],
        }),
    )
    .await
    .map_err(|e| e.into_app("create the Access policy", Feature::Access))?;
    let policy_id = policy.id.clone().unwrap_or_default();
    let mut body = json!({
        "name": format!("Amira: {domain}"),
        "domain": domain,
        "type": "self_hosted",
        "session_duration": n.session_duration,
        "app_launcher_visible": false,
        "policies": [{ "id": policy_id, "precedence": 1 }],
    });
    if !allowed.is_empty() {
        body["allowed_idps"] = json!(allowed);
        body["auto_redirect_to_identity"] = json!(allowed.len() == 1);
    }
    let app = match create_app(http, &tok.token, account_id, &body).await {
        Ok(a) => a,
        Err(e) => {
            let _ = delete_policy(http, &tok.token, account_id, &policy_id).await;
            return Err(e.into_app("create the Access application", Feature::Access));
        }
    };
    let row_id: Uuid = sqlx::query_scalar(
        "INSERT INTO cf_access_apps (cf_account_id, cf_app_id, hostname, path, aud, cf_policy_id, role, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, 'protect', $7) RETURNING id",
    )
    .bind(account_id)
    .bind(&app.id)
    .bind(&n.hostname)
    .bind(&n.path)
    .bind(&app.aud)
    .bind(&policy_id)
    .bind(admin_id)
    .fetch_one(db)
    .await?;
    notes.push(format!(
        "Access application \"{}\" created for {domain}",
        app.name
    ));

    // 2. Machine paths.
    let mut bypass_paths = Vec::new();
    if n.bypass && n.path.is_empty() {
        let domains = bypass_domains(&n.hostname, kind == Some("panel"));
        match create_bypass(http, &tok.token, account_id, &n.hostname, &domains).await {
            Ok((bapp, bpol)) => {
                sqlx::query(
                    "INSERT INTO cf_access_apps (cf_account_id, cf_app_id, hostname, path, aud, cf_policy_id, role, parent_id, created_by) \
                     VALUES ($1, $2, $3, '/*machine*', $4, $5, 'bypass', $6, $7)",
                )
                .bind(account_id)
                .bind(&bapp.id)
                .bind(&n.hostname)
                .bind(&bapp.aud)
                .bind(&bpol)
                .bind(row_id)
                .bind(admin_id)
                .execute(db)
                .await?;
                bypass_paths = domains.iter().map(|d| d.trim_start_matches(n.hostname.as_str()).to_owned()).collect();
                notes.push(format!("Kept reachable without Access: {}", bypass_paths.join(", ")));
            }
            Err(e) => notes.push(format!(
                "The bypass for machine paths could not be created ({e}): MCP, webhooks and Let's Encrypt for {} need it — remove and protect again, or add a Bypass app in the Zero Trust dashboard",
                n.hostname
            )),
        }
    }
    if kind == Some("panel") {
        let _ = real_ip::put_setting(
            db,
            SETTING_TEAM,
            &team_domain(http, &tok.token, account_id)
                .await
                .ok()
                .flatten()
                .unwrap_or_default(),
        )
        .await;
        invalidate_enforce();
    }
    let view = AppView {
        id: app.id.clone(),
        name: app.name.clone(),
        domain: app.domain.clone(),
        aud: app.aud.clone(),
        app_type: app.app_type.clone(),
        policies: vec![
            json!({ "id": policy.id, "name": policy.name, "decision": "allow", "include": summarize_include(&include_rules(&n), &idps) }),
        ],
        managed: true,
        matches: kind,
        bypass_paths,
    };
    Ok((view, notes))
}

async fn create_bypass(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    hostname: &str,
    domains: &[String],
) -> Result<(CfApp, String), CfError> {
    let policy = create_policy(
        http,
        token,
        account_id,
        &json!({ "name": format!("Amira: {hostname} machine paths (bypass)"), "decision": "bypass", "include": [{ "everyone": {} }], "exclude": [], "require": [] }),
    )
    .await?;
    let pid = policy.id.unwrap_or_default();
    let body = json!({
        "name": format!("Amira: {hostname} machine paths"),
        "domain": domains.first().cloned().unwrap_or_default(),
        "self_hosted_domains": domains,
        "type": "self_hosted",
        "app_launcher_visible": false,
        "policies": [{ "id": pid, "precedence": 1 }],
    });
    match create_app(http, token, account_id, &body).await {
        Ok(a) => Ok((a, pid)),
        Err(e) => {
            let _ = delete_policy(http, token, account_id, &pid).await;
            Err(e)
        }
    }
}

/// Remove a managed app (with its bypass app and policies).
pub async fn unprotect(
    db: &PgPool,
    http: &reqwest::Client,
    tok: &AdminToken,
    cf_app_id: &str,
) -> Result<Vec<String>, AppError> {
    let all = managed_apps(db).await?;
    let Some(main) = all
        .iter()
        .find(|a| a.cf_app_id == cf_app_id && a.role == "protect")
    else {
        return Err(AppError::Validation(
            "Only Access applications created by this panel can be removed here.".to_owned(),
        ));
    };
    let mut notes = Vec::new();
    let enforce_on = enforce_setting(db).await;
    if enforce_on && host_kind(db, &main.hostname).await == Some("panel") && main.path.is_empty() {
        return Err(AppError::Validation(
            "\"Require Cloudflare Access for the panel\" is on: turn it off first, or the panel rejects every request once this application is gone."
                .to_owned(),
        ));
    }
    for a in all
        .iter()
        .filter(|a| a.parent_id == Some(main.id) || a.id == main.id)
    {
        delete_app(http, &tok.token, &a.cf_account_id, &a.cf_app_id)
            .await
            .map_err(|e| e.into_app("delete the Access application", Feature::Access))?;
        if let Some(p) = a.cf_policy_id.as_deref().filter(|p| !p.is_empty()) {
            if let Err(e) = delete_policy(http, &tok.token, &a.cf_account_id, p).await {
                notes.push(format!("The policy {p} could not be deleted ({e}); delete it in the Zero Trust dashboard"));
            }
        }
        notes.push(if a.role == "bypass" {
            format!("Bypass for machine paths of {} removed", a.hostname)
        } else {
            format!("Access application for {}{} removed", a.hostname, a.path)
        });
    }
    sqlx::query("DELETE FROM cf_access_apps WHERE id = $1 OR parent_id = $1")
        .bind(main.id)
        .execute(db)
        .await?;
    invalidate_enforce();
    Ok(notes)
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct AccessView {
    pub team_domain: Option<String>,
    pub identity_providers: Vec<CfIdp>,
    pub apps: Vec<AppView>,
    pub enforce_panel: bool,
    pub enforce_available: bool,
    pub request_has_access_jwt: bool,
    pub machine_paths: Vec<&'static str>,
}

pub async fn overview(
    db: &PgPool,
    http: &reqwest::Client,
    tok: &AdminToken,
    account_id: &str,
    headers: &HeaderMap,
) -> Result<AccessView, AppError> {
    let team = team_domain(http, &tok.token, account_id)
        .await
        .map_err(|e| e.into_app("read the Zero Trust organization", Feature::Access))?;
    let (idps, apps) = if team.is_some() {
        (
            list_idps(http, &tok.token, account_id)
                .await
                .map_err(|e| e.into_app("list identity providers", Feature::Access))?,
            list_apps(http, &tok.token, account_id)
                .await
                .map_err(|e| e.into_app("list Access applications", Feature::Access))?,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    if let Some(t) = &team {
        let _ = real_ip::put_setting(db, SETTING_TEAM, t).await;
    }
    let managed = managed_apps(db).await?;
    let known = crate::services::cloudflare_tunnel::known_hostnames(db)
        .await
        .unwrap_or_default();
    let host_of = |d: &str| d.split('/').next().unwrap_or("").to_ascii_lowercase();
    let mut views = Vec::new();
    for a in &apps {
        let host = host_of(&a.domain);
        let matches = known
            .iter()
            .find(|k| {
                k.hostname == host
                    && !matches!(
                        k.kind,
                        crate::services::cloudflare_tunnel::RouteKind::CodeEditor
                    )
            })
            .map(|k| k.kind.as_str());
        let m = managed.iter().find(|m| m.cf_app_id == a.id);
        if m.is_some_and(|m| m.role == "bypass") {
            continue; // shown under its protect app
        }
        let bypass_paths: Vec<String> = m
            .map(|m| {
                managed
                    .iter()
                    .filter(|b| b.parent_id == Some(m.id))
                    .filter_map(|b| apps.iter().find(|x| x.id == b.cf_app_id))
                    .flat_map(|x| {
                        x.self_hosted_domains
                            .iter()
                            .map(|d| d.trim_start_matches(host.as_str()).to_owned())
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Show apps for this server's hostnames, and every managed one.
        if matches.is_none() && m.is_none() {
            continue;
        }
        views.push(AppView {
            id: a.id.clone(),
            name: a.name.clone(),
            domain: a.domain.clone(),
            aud: a.aud.clone(),
            app_type: a.app_type.clone(),
            policies: a
                .policies
                .iter()
                .map(|p| json!({ "id": p.id, "name": p.name, "decision": p.decision, "include": summarize_include(&p.include, &idps) }))
                .collect(),
            managed: m.is_some(),
            matches,
            bypass_paths,
        });
    }
    let enforce = load_enforce(db).await;
    let has_jwt = match (&team, enforce.panel_auds.is_empty()) {
        (Some(t), false) => verify_request(http, headers, t, &enforce.panel_auds)
            .await
            .is_ok(),
        _ => false,
    };
    Ok(AccessView {
        team_domain: team,
        identity_providers: idps,
        apps: views,
        enforce_panel: enforce.enforce,
        enforce_available: !enforce.panel_auds.is_empty(),
        request_has_access_jwt: has_jwt,
        machine_paths: MACHINE_PATHS.to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Origin-side enforcement (middleware::access_jwt)
// ---------------------------------------------------------------------------

/// What the enforcement middleware needs, refreshed from the database.
#[derive(Debug, Clone, Default)]
pub struct EnforceState {
    /// The admin switched enforcement on. Stays on when the panel host's
    /// app or the team domain is missing (a hostname change, an app deleted
    /// at Cloudflare): every request is then refused, never let through
    /// without the protection the admin asked for.
    pub enforce: bool,
    pub team: Option<String>,
    /// AUD tags of the panel host's managed protect apps (whole host).
    pub panel_auds: Vec<String>,
    /// The panel host's app has the machine-path bypass: only then are the
    /// machine paths exempt here (without it Cloudflare protects them too).
    pub machine_bypass: bool,
}

struct Cached {
    state: EnforceState,
    at: Option<Instant>,
}

static ENFORCE: LazyLock<RwLock<Cached>> = LazyLock::new(|| {
    RwLock::new(Cached {
        state: EnforceState::default(),
        at: None,
    })
});

async fn enforce_setting(db: &PgPool) -> bool {
    sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = $1")
        .bind(SETTING_ENFORCE)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .as_deref()
        == Some("true")
}

async fn load_enforce(db: &PgPool) -> EnforceState {
    let panel = crate::services::settings::get_panel_hostname(db)
        .await
        .to_ascii_lowercase();
    let auds: Vec<String> = sqlx::query_scalar(
        "SELECT aud FROM cf_access_apps WHERE role = 'protect' AND path = '' AND hostname = $1",
    )
    .bind(&panel)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let team: Option<String> =
        sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
            .bind(SETTING_TEAM)
            .fetch_optional(db)
            .await
            .ok()
            .flatten()
            .filter(|t: &String| !t.is_empty());
    let machine_bypass: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM cf_access_apps b JOIN cf_access_apps p ON p.id = b.parent_id \
           WHERE b.role = 'bypass' AND p.role = 'protect' AND p.path = '' AND p.hostname = $1)",
    )
    .bind(&panel)
    .fetch_one(db)
    .await
    .unwrap_or(true);
    EnforceState {
        enforce: enforce_setting(db).await,
        team,
        panel_auds: auds,
        machine_bypass,
    }
}

/// Drop the cache (after a change in this process).
pub fn invalidate_enforce() {
    if let Ok(mut g) = ENFORCE.try_write() {
        g.at = None;
    }
}

/// The current enforcement state (cached for a minute).
pub async fn enforce_state(db: &PgPool) -> EnforceState {
    {
        let g = ENFORCE.read().await;
        if g.at.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
            return g.state.clone();
        }
    }
    let s = load_enforce(db).await;
    let mut g = ENFORCE.write().await;
    g.state = s.clone();
    g.at = Some(Instant::now());
    s
}

/// Switch enforcement. Turning it on needs a valid token on THIS request.
pub async fn set_enforce(
    db: &PgPool,
    http: &reqwest::Client,
    headers: &HeaderMap,
    enabled: bool,
) -> Result<(), AppError> {
    if enabled {
        let s = load_enforce(db).await;
        let team = s.team.clone().ok_or_else(|| {
            AppError::Validation("Zero Trust is not set up (no team domain known yet).".to_owned())
        })?;
        if s.panel_auds.is_empty() {
            return Err(AppError::Validation(
                "Protect the panel hostname with Cloudflare Access first.".to_owned(),
            ));
        }
        verify_request(http, headers, &team, &s.panel_auds).await.map_err(|e| {
            AppError::Validation(format!(
                "This request did not come through Cloudflare Access ({e}). Open the panel at its protected hostname, sign in at Cloudflare, then turn this on."
            ))
        })?;
    }
    real_ip::put_setting(db, SETTING_ENFORCE, if enabled { "true" } else { "false" }).await?;
    invalidate_enforce();
    Ok(())
}

/// Claims Access puts in its token (only what is checked or logged).
#[derive(Debug, Clone, Deserialize)]
pub struct AccessClaims {
    #[serde(default)]
    pub email: Option<String>,
}

struct Keys {
    set: JwkSet,
    at: Instant,
}

static KEYS: LazyLock<RwLock<HashMap<String, Keys>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

async fn fetch_keys(http: &reqwest::Client, team: &str) -> Result<JwkSet, String> {
    let url = format!("https://{team}/cdn-cgi/access/certs");
    let resp = http
        .get(&url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("{url}: HTTP {}", resp.status()));
    }
    resp.json::<JwkSet>()
        .await
        .map_err(|e| format!("{url}: {e}"))
}

/// The team's signing keys: cached for an hour, refetched (at most every
/// 30 s) when a token names an unknown key.
async fn keys_for(http: &reqwest::Client, team: &str, kid: Option<&str>) -> Result<JwkSet, String> {
    {
        let g = KEYS.read().await;
        if let Some(k) = g.get(team) {
            let known = kid.is_none_or(|kid| k.set.find(kid).is_some());
            if k.at.elapsed() < Duration::from_secs(3600)
                && (known || k.at.elapsed() < Duration::from_secs(30))
            {
                return Ok(k.set.clone());
            }
        }
    }
    let set = fetch_keys(http, team).await?;
    KEYS.write().await.insert(
        team.to_owned(),
        Keys {
            set: set.clone(),
            at: Instant::now(),
        },
    );
    Ok(set)
}

/// Verify a token against a key set (pure; used by [`verify_request`]).
pub fn verify_token(
    token: &str,
    keys: &JwkSet,
    team: &str,
    auds: &[String],
) -> Result<AccessClaims, String> {
    let header = decode_header(token).map_err(|e| format!("not a Cloudflare Access token: {e}"))?;
    if header.alg != Algorithm::RS256 {
        return Err(format!("unexpected signing algorithm {:?}", header.alg));
    }
    let jwk = match header.kid.as_deref() {
        Some(kid) => keys.find(kid).ok_or("signed with an unknown key")?,
        None => return Err("the token names no key".to_owned()),
    };
    let key = DecodingKey::from_jwk(jwk).map_err(|e| format!("unusable signing key: {e}"))?;
    let mut v = Validation::new(Algorithm::RS256);
    v.set_audience(auds);
    v.set_issuer(&[format!("https://{team}")]);
    v.leeway = 30;
    decode::<AccessClaims>(token, &key, &v)
        .map(|d| d.claims)
        .map_err(|e| format!("invalid Access token: {e}"))
}

/// Verify the request's `Cf-Access-Jwt-Assertion`.
pub async fn verify_request(
    http: &reqwest::Client,
    headers: &HeaderMap,
    team: &str,
    auds: &[String],
) -> Result<AccessClaims, String> {
    let token = headers
        .get(JWT_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or("no Cf-Access-Jwt-Assertion header")?;
    if token.len() > 8192 {
        return Err("token too long".to_owned());
    }
    let kid = decode_header(token).ok().and_then(|h| h.kid);
    let keys = keys_for(http, team, kid.as_deref()).await?;
    verify_token(token, &keys, team, auds)
}

#[cfg(test)]
mod tests {

    use super::*;

    fn req() -> AccessRequest {
        AccessRequest {
            hostname: "Panel.Example.com".into(),
            path: None,
            emails: vec![" Admin@Example.com ".into(), "admin@example.com".into()],
            email_domains: vec!["@example.org".into()],
            one_time_pin: true,
            idp_ids: vec![],
            session_duration: "24h".into(),
            bypass_machine_paths: true,
        }
    }

    #[test]
    fn requests_are_normalized() {
        let n = normalize(&req()).unwrap();
        assert_eq!(n.hostname, "panel.example.com");
        assert_eq!(n.emails, vec!["admin@example.com"]);
        assert_eq!(n.email_domains, vec!["example.org"]);
        assert_eq!(n.path, "");
        let mut r = req();
        r.emails.clear();
        r.email_domains.clear();
        assert!(normalize(&r).is_err(), "nobody allowed");
        r.idp_ids = vec!["0b6e3c9e-1111-2222-3333-444455556666".into()];
        assert!(normalize(&r).is_err(), "OTP without emails");
        r.one_time_pin = false;
        assert!(normalize(&r).is_ok(), "IdP-only");
        let mut r = req();
        r.path = Some("/wp-admin/".into());
        assert_eq!(normalize(&r).unwrap().path, "/wp-admin");
        r.path = Some("wp-admin".into());
        assert!(normalize(&r).is_err());
        r.path = Some("/a b".into());
        assert!(normalize(&r).is_err());
        let mut r = req();
        r.session_duration = "2d".into();
        assert!(normalize(&r).is_err());
        r.session_duration = "30m".into();
        assert!(normalize(&r).is_ok());
        let mut r = req();
        r.emails = vec!["not-an-email".into()];
        assert!(normalize(&r).is_err());
    }

    #[test]
    fn include_rules_and_summary() {
        let n = normalize(&req()).unwrap();
        let inc = include_rules(&n);
        assert_eq!(inc[0], json!({"email": {"email": "admin@example.com"}}));
        assert_eq!(inc[1], json!({"email_domain": {"domain": "example.org"}}));
        assert_eq!(
            summarize_include(&inc, &[]),
            "emails: admin@example.com; email domain: example.org"
        );
        let idps = vec![CfIdp {
            id: "g1".into(),
            name: "GitHub".into(),
            idp_type: "github".into(),
        }];
        let only_idp = Normalized {
            emails: vec![],
            email_domains: vec![],
            idp_ids: vec!["g1".into()],
            ..n
        };
        let inc = include_rules(&only_idp);
        assert_eq!(inc, vec![json!({"login_method": {"id": "g1"}})]);
        assert_eq!(summarize_include(&inc, &idps), "login: GitHub");
        assert_eq!(
            summarize_include(&[json!({"everyone": {}})], &[]),
            "everyone"
        );
    }

    #[test]
    fn machine_paths() {
        assert!(is_machine_path("/api/v1/mcp"));
        assert!(is_machine_path("/api/v1/webhooks/deploy/abc/def"));
        assert!(is_machine_path("/.well-known/acme-challenge/token123"));
        assert!(is_machine_path("/token"));
        assert!(!is_machine_path("/tokens"));
        assert!(!is_machine_path("/api/v1/mcpx"));
        assert!(!is_machine_path("/api/v1/admin/accounts"));
        assert!(!is_machine_path("/api/v1/guard/fleetx"));
        assert!(!is_machine_path("/api/v1/auth/login"));
        assert_eq!(
            bypass_domains("panel.example.com", false),
            vec!["panel.example.com/.well-known/acme-challenge"]
        );
        assert!(bypass_domains("panel.example.com", true)
            .contains(&"panel.example.com/api/v1/mcp".to_owned()));
    }

    #[test]
    fn access_api_fixtures_parse() {
        let apps: Vec<CfApp> = zt::parse_envelope(200, r#"{"success":true,"errors":[],"messages":[],"result":[
          {"id":"023e105f4ecef8ad9ca31a8372d0c353","aud":"737646a56ab1df6ec9bddc7e5ca84eaf3b0768850f3ffb5d74f1534911fe3893",
           "name":"Admin Site","domain":"panel.example.com","type":"self_hosted","self_hosted_domains":["panel.example.com"],
           "session_duration":"24h","policies":[{"id":"f174e90a-fafe-4643-bbbc-4a0ed4fc8415","name":"Allow devs","decision":"allow",
           "precedence":1,"include":[{"email":{"email":"test@example.com"}},{"email_domain":{"domain":"example.com"}}]}]}]}"#).unwrap();
        assert_eq!(apps[0].policies[0].include.len(), 2);
        assert_eq!(
            summarize_include(&apps[0].policies[0].include, &[]),
            "emails: test@example.com; email domain: example.com"
        );
        let org: Value = zt::parse_envelope(200, r#"{"success":true,"errors":[],"result":{"auth_domain":"acme.cloudflareaccess.com","name":"acme"}}"#).unwrap();
        assert_eq!(org["auth_domain"], "acme.cloudflareaccess.com");
        let idps: Vec<CfIdp> = zt::parse_envelope(200, r#"{"success":true,"errors":[],"result":[{"id":"x1","name":"One-time PIN","type":"onetimepin","config":{}}]}"#).unwrap();
        assert_eq!(idps[0].idp_type, "onetimepin");
    }

    // Throwaway RSA key generated for these tests only (never used anywhere
    // else); the JWKS is its public half, as Cloudflare publishes keys.
    const TEST_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDf6yFPczUlF/J+\nCK3WdszArh52tdn1yKF1dEw/yIsuBe9PnK7Nw1s29ta5KSyUq6ARBUYeqaNU//sL\ntLWvul8g5eoTrqbmQlwL/ZiMV1UkpLdAgwqQjQaVb/goIIE/VCJ9gtvQYUoLIGJc\nmUcODZOTGHskybAHLSmKHJWhmBIuJQH+XDoAhI5F02ddyqhg7O8NXfZzZh0HRMnf\nLunginhFOIE6TDi3RlAQKRFRRDm4Nkoxdo2WSKbn5hjT3+o4eZHFlrNq6CfL9ZmG\nEOGjacpqFqLR0rxN7GC3Ij9s7pxFrSGkwnvuKS6jLBNCzbtl1dIlBmXKBkvcM1Fz\n0D/1wczxAgMBAAECggEAARDJgmsoDzaBVgn0yNLdJ9QUS0iTglTLdueAJuQNjIEk\n+cYjO1GxDQ6I6E3qu0TjUL1rj2ELiM+kilJYdH8AraOGdQRFYU5iyYBSEeXm/vMF\nN7p/6f7vz3V+UvOPpeVguiPtp5zU6T9k1G+6y7VzFLW+vUaz7p7PhiubZy7V9FAA\nvm+UAtQbIKQ1STmZBfSdubNLqA9j8DC3XZBhAeNpK0l8g4YIAosRwQB0gRZ2NYkb\nJ07Kq1QsmwguDhapGk3It6ttoSWxPvKTwGu2MHgyYnyEW38Zytiotht44V7BePe9\nNQMZ89uFCWsrT7Fgl3nK2YFMfUYI9uu4sLfViVi7wQKBgQDwjPyzpTU5VIrBw5d7\nBTd4WUKqXLO5Ghj3p9zwz2DARa8VXkgVlp3VQMUOiCEbrd/cdspUB+p0npgjfRr4\niqRk1nbbozoaPjkBq8frpn9fakvzDJ6SfIJ5Ftsip5iosbRDmN068wq+aAamfVti\nbVZv15oGtC18yy6KWi0FmROxUQKBgQDuTK8WY2wY66w7xMYb+Wa4NrS095GpHmW/\nT9jxW4QrXoYy58deEHvpDWXaUvbA4IYWYVk8bsqZ9Bzxu45NvsC9Vm5LqXR5/r9n\nu4iWnyAY+EeVLzqyvJ/uLe1yEAXyKc6n3rOE8HiCi5/ztS7OD63NYiFfIOiEZ/pS\ny6M5ZJB5oQKBgG7oEfqhyRBNskvz6fuGRDTwspPpedN1/NzyQCOm+WystDSd645I\niyyvWCuDCADDAdubyV1E6Qwrsulp3O2KvpDfcJ2DfF5tIctrcBluAnvzfmDpCJNx\nZJZ/uzkXHINqqzofWKC9Pc7cF3Tbhy6ySo/2T8WXfQF0jFitiuRx12qBAoGAMnkJ\niKtsROb95vbpoxkzGYd0xPO+5Vwr3taRs6VXnDv8HqIbByBkrlsJHLH/06B6phje\nZr9sqCkdTFIWdP8XIcNBv0LYCdLcRaNh7c0sZj2II+AKBbuQAEm4BjXAnKcgP0wb\nJ+grDjN2oI7aqAiIHn1PZi+5L/o5+flpzAkx1KECgYA3FyXo7faKfnl3ClBkbmNP\nSNhn3KIQ9BEheLny/5EZegV5jOQwLs/+IIbuy/AZ+qKdUVLCkasDV1y+dsg1BPWl\nw9CfxUdrW9+j1XzcJlX6EyWeuR4U5vdeAhmFQXDX6xBkPcYr2LpIZSxHQYyxAGww\nx2sdR3BbBmuV6DS0jFXFOg==\n-----END PRIVATE KEY-----";
    const TEST_JWKS: &str = r#"{"keys": [{"kty": "RSA", "kid": "test-kid", "alg": "RS256", "use": "sig", "n": "3-shT3M1JRfyfgit1nbMwK4edrXZ9cihdXRMP8iLLgXvT5yuzcNbNvbWuSkslKugEQVGHqmjVP_7C7S1r7pfIOXqE66m5kJcC_2YjFdVJKS3QIMKkI0GlW_4KCCBP1QifYLb0GFKCyBiXJlHDg2Tkxh7JMmwBy0pihyVoZgSLiUB_lw6AISORdNnXcqoYOzvDV32c2YdB0TJ3y7p4Ip4RTiBOkw4t0ZQECkRUUQ5uDZKMXaNlkim5-YY09_qOHmRxZazaugny_WZhhDho2nKahai0dK8TexgtyI_bO6cRa0hpMJ77ikuoywTQs27ZdXSJQZlygZL3DNRc9A_9cHM8Q", "e": "AQAB"}]}"#;

    fn token(aud: &str, iss: &str, exp_offset: i64, kid: &str) -> String {
        let mut h = jsonwebtoken::Header::new(Algorithm::RS256);
        h.kid = Some(kid.to_owned());
        let now = chrono::Utc::now().timestamp();
        let claims = json!({ "aud": [aud], "iss": iss, "exp": now + exp_offset, "iat": now, "email": "admin@example.com", "sub": "u1" });
        jsonwebtoken::encode(
            &h,
            &claims,
            &jsonwebtoken::EncodingKey::from_rsa_pem(TEST_PRIVATE_PEM.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn jwt_validation() {
        let keys: JwkSet = serde_json::from_str(TEST_JWKS).unwrap();
        let team = "acme.cloudflareaccess.com";
        let aud = "aud-panel".to_owned();
        let good = token(&aud, "https://acme.cloudflareaccess.com", 600, "test-kid");
        let claims = verify_token(&good, &keys, team, &[aud.clone()]).unwrap();
        assert_eq!(claims.email.as_deref(), Some("admin@example.com"));
        assert!(
            verify_token(&good, &keys, team, &["other-aud".to_owned()]).is_err(),
            "wrong audience"
        );
        assert!(
            verify_token(&good, &keys, "evil.cloudflareaccess.com", &[aud.clone()]).is_err(),
            "wrong issuer"
        );
        let expired = token(&aud, "https://acme.cloudflareaccess.com", -3600, "test-kid");
        assert!(
            verify_token(&expired, &keys, team, &[aud.clone()]).is_err(),
            "expired"
        );
        let unknown_kid = token(&aud, "https://acme.cloudflareaccess.com", 600, "nope");
        assert!(verify_token(&unknown_kid, &keys, team, &[aud.clone()]).is_err());
        let hs = jsonwebtoken::encode(&jsonwebtoken::Header::default(), &json!({"aud":[aud.clone()],"iss":"https://acme.cloudflareaccess.com","exp":9_999_999_999i64}), &jsonwebtoken::EncodingKey::from_secret(b"x")).unwrap();
        assert!(
            verify_token(&hs, &keys, team, &[aud.clone()]).is_err(),
            "HS256 refused"
        );
        assert!(verify_token("garbage", &keys, team, &[aud]).is_err());
    }
}
