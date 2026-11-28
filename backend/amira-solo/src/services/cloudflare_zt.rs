//! Cloudflare Zero Trust plumbing shared by [`super::cloudflare_tunnel`] and
//! [`super::cloudflare_access`]: the server's API token, account-scoped API
//! calls with errors an admin can act on, and the token permission probe.
//! Port of amira-api's services::cloudflare_zt.
//!
//! The token is Solo's single global Cloudflare token (Admin → Settings,
//! `global_cf_config`, encrypted with `backups.encryption_key`). Tunnel and
//! Access are server-level features: only admins reach this module.
//!
//! # Permissions
//!
//! What each feature needs comes from services::cloudflare_token
//! (`required_permissions`, the Cloudflare page's token check), plus the
//! reads this module makes besides (account settings for the account list;
//! Access organizations and identity providers). The status view reports
//! `cloudflare_token::check`; [`probe_permissions`] (read-only calls, a 403 =
//! missing) is the fallback when that check cannot run. Edit rights cannot
//! be probed without writing; an edit that fails later still surfaces
//! Cloudflare's own message.

use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;

use crate::error::AppError;
use crate::services::cloudflare_token::{self, CfFeature};
use crate::services::crypto;

pub const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const TIMEOUT: Duration = Duration::from_secs(30);

/// A Zero Trust feature, for [`required_permissions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    Tunnel,
    Access,
    Dns,
}

// Labels as the Cloudflare page's token check names them.
const ZONE_READ: &str = cloudflare_token::ZONE_READ.label;
const DNS_EDIT: &str = cloudflare_token::DNS_EDIT.label;
const TUNNEL_EDIT: &str = cloudflare_token::TUNNEL_EDIT.label;
const ACCESS_EDIT: &str = cloudflare_token::ACCESS_EDIT.label;
const ACCOUNT_SETTINGS_READ: &str = "Account → Account Settings → Read";
const ACCESS_ORG_READ: &str =
    "Account → Access: Organizations, Identity Providers, and Groups → Read";

const fn cf_feature(feature: Feature) -> CfFeature {
    match feature {
        Feature::Tunnel => CfFeature::Tunnel,
        Feature::Access => CfFeature::Access,
        Feature::Dns => CfFeature::Dns,
    }
}

/// What the token needs for `feature`, as Cloudflare's token editor names it.
#[must_use]
pub fn required_permissions(feature: Feature) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = cloudflare_token::required_permissions(cf_feature(feature))
        .iter()
        .map(|p| p.label)
        .collect();
    match feature {
        Feature::Tunnel => out.push(ACCOUNT_SETTINGS_READ),
        Feature::Access => out.push(ACCESS_ORG_READ),
        Feature::Dns => {}
    }
    out
}

/// The Cloudflare page's token check, as the per-feature states the Zero
/// Trust tabs show. Read-only access to an account-level feature whose Edit
/// grant cannot be confirmed counts as usable (Cloudflare's own message
/// surfaces if an edit is refused later).
pub async fn permissions_from_check(
    http: &reqwest::Client,
    token: &str,
) -> Result<Permissions, AppError> {
    let report = cloudflare_token::check(
        http,
        token,
        &[CfFeature::Tunnel, CfFeature::Access, CfFeature::Dns],
    )
    .await?;
    let state = |f: CfFeature| -> PermissionState {
        let Some(fr) = report.features.iter().find(|r| r.feature == f) else {
            return PermissionState {
                ok: false,
                missing: Vec::new(),
                detail: Some("not checked".to_owned()),
            };
        };
        let mut detail: Vec<String> = report.messages.clone();
        if !fr.unknown.is_empty() {
            detail.push(format!(
                "Not confirmed (the token can read, but Edit is only visible when it also has User → API Tokens → Read): {}",
                fr.unknown.join(", ")
            ));
        }
        PermissionState {
            ok: fr.ok != Some(false) && !report.ip_blocked && report.valid,
            missing: fr.missing.iter().map(|m| (*m).to_owned()).collect(),
            detail: (!detail.is_empty()).then(|| detail.join(" ")),
        }
    };
    Ok(Permissions {
        tunnel: state(CfFeature::Tunnel),
        access: state(CfFeature::Access),
        dns: state(CfFeature::Dns),
    })
}

/// The server's Cloudflare token and where it came from.
#[derive(Clone)]
pub struct AdminToken {
    pub token: String,
    /// Always `server` on Solo (the global token); kept for the shared
    /// status JSON (`token.source`: `account` | `server`).
    pub source: &'static str,
    /// Cloudflare account id recorded with the token, if any.
    pub cf_account_id: Option<String>,
}

impl std::fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminToken")
            .field("source", &self.source)
            .field("cf_account_id", &self.cf_account_id)
            .finish_non_exhaustive()
    }
}

/// An upstream (Cloudflare, cloudflared, the root helper) could not be
/// reached. Solo's [`AppError`] has no 503 variant; the message is what
/// the admin needs, so it travels as a 400 with the text intact.
#[must_use]
pub fn unavailable(msg: String) -> AppError {
    AppError::BadRequest(msg)
}

/// The encryption key the Cloudflare token is stored with.
pub fn encryption_key(config: &crate::config::Config) -> Result<[u8; 32], AppError> {
    let enc = config
        .backups
        .as_ref()
        .and_then(|b| b.encryption_key.as_ref())
        .ok_or_else(|| AppError::Internal("backups.encryption_key not configured".to_owned()))?;
    crypto::parse_encryption_key(enc)
}

/// The global Cloudflare token (Admin → Settings), when one is set and on.
pub async fn admin_token(db: &PgPool, key: &[u8; 32]) -> Result<Option<AdminToken>, AppError> {
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT cf_api_token_encrypted, cf_account_id FROM global_cf_config \
         WHERE enabled = true AND cf_api_token_encrypted <> '' LIMIT 1",
    )
    .fetch_optional(db)
    .await?;
    match row {
        Some((enc, account)) => {
            let token = crypto::decrypt_password(&enc, key)?;
            Ok(Some(AdminToken {
                token,
                source: "server",
                cf_account_id: account.filter(|a| !a.trim().is_empty()),
            }))
        }
        None => Ok(None),
    }
}

/// [`admin_token`], or an error telling the admin where to add one.
pub async fn require_admin_token(db: &PgPool, key: &[u8; 32]) -> Result<AdminToken, AppError> {
    admin_token(db, key).await?.ok_or_else(|| {
        AppError::Validation(
            "No Cloudflare API token is set up. Add one in Admin → Settings → Global Cloudflare Token \
             (it needs the Cloudflare Tunnel, Access and DNS permissions listed on the Cloudflare Zero Trust page)."
                .to_owned(),
        )
    })
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/// A failed Cloudflare call.
#[derive(Debug, Clone)]
pub struct CfError {
    pub status: u16,
    /// Cloudflare's error codes (`errors[].code`).
    pub codes: Vec<i64>,
    /// Cloudflare's messages, joined.
    pub message: String,
}

impl CfError {
    /// The token lacks a permission (or is restricted to other zones/IPs).
    #[must_use]
    pub fn is_permission(&self) -> bool {
        self.status == 403 || self.codes.iter().any(|c| matches!(c, 10000 | 9109 | 10001))
    }

    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        self.status == 404
    }

    /// As an [`AppError`] for the admin, naming the permission `feature`
    /// needs when that is the cause.
    #[must_use]
    pub fn into_app(self, what: &str, feature: Feature) -> AppError {
        if self.is_permission() {
            return AppError::Validation(format!(
                "Cloudflare refused to {what}: the API token lacks a permission. It needs: {}. Cloudflare said: {}",
                required_permissions(feature).join(", "),
                self.message
            ));
        }
        if self.status >= 500 || self.status == 0 {
            return unavailable(format!(
                "Cloudflare could not {what} right now ({}): {}",
                self.status, self.message
            ));
        }
        AppError::Validation(format!(
            "Cloudflare could not {what} ({}): {}",
            self.status, self.message
        ))
    }
}

impl std::fmt::Display for CfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.status, self.message)
    }
}

/// The `{success, errors, result, result_info}` envelope.
#[derive(Debug, Deserialize)]
struct Envelope<T> {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    errors: Vec<ApiMessage>,
    result: Option<T>,
}

#[derive(Debug, Deserialize)]
struct ApiMessage {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

/// Parse a Cloudflare response body (`status` = HTTP status).
pub fn parse_envelope<T: DeserializeOwned>(status: u16, body: &str) -> Result<T, CfError> {
    let env: Result<Envelope<T>, _> = serde_json::from_str(body);
    match env {
        Ok(e) if e.success && (200..300).contains(&status) => e.result.ok_or_else(|| CfError {
            status,
            codes: Vec::new(),
            message: "Cloudflare returned no result".to_owned(),
        }),
        Ok(e) => Err(CfError {
            status,
            codes: e.errors.iter().map(|m| m.code).collect(),
            message: if e.errors.is_empty() {
                format!("HTTP {status}")
            } else {
                e.errors
                    .iter()
                    .map(|m| format!("{} ({})", m.message, m.code))
                    .collect::<Vec<_>>()
                    .join("; ")
            },
        }),
        Err(err) => {
            let snippet: String = body.chars().take(300).collect();
            Err(CfError {
                status,
                codes: Vec::new(),
                message: format!("unreadable response ({err}): {snippet}"),
            })
        }
    }
}

/// One API call. `path` starts with `/`.
pub async fn call<T: DeserializeOwned>(
    http: &reqwest::Client,
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<&Value>,
) -> Result<T, CfError> {
    let mut req = http
        .request(method, format!("{CF_API_BASE}{path}"))
        .bearer_auth(token)
        .timeout(TIMEOUT);
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = req.send().await.map_err(|e| CfError {
        status: 0,
        codes: Vec::new(),
        message: format!("request failed: {e}"),
    })?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    parse_envelope(status, &text)
}

pub async fn get<T: DeserializeOwned>(
    http: &reqwest::Client,
    token: &str,
    path: &str,
) -> Result<T, CfError> {
    call(http, token, reqwest::Method::GET, path, None).await
}

// ---------------------------------------------------------------------------
// Accounts and the permission probe
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfAccount {
    pub id: String,
    #[serde(default)]
    pub name: String,
}

/// Cloudflare accounts the token can see (`Account Settings: Read`); falls
/// back to the accounts of its zones.
pub async fn list_accounts(http: &reqwest::Client, token: &str) -> Result<Vec<CfAccount>, CfError> {
    match get::<Vec<CfAccount>>(http, token, "/accounts?per_page=50").await {
        Ok(a) if !a.is_empty() => Ok(a),
        first => {
            #[derive(Deserialize)]
            struct Z {
                account: CfAccount,
            }
            let zones: Vec<Z> = match get(http, token, "/zones?per_page=50").await {
                Ok(z) => z,
                Err(e) => return first.and(Err(e)),
            };
            let mut out: Vec<CfAccount> = Vec::new();
            for z in zones {
                if !out.iter().any(|a| a.id == z.account.id) {
                    out.push(z.account);
                }
            }
            Ok(out)
        }
    }
}

/// One feature's probe result.
#[derive(Debug, Clone, Serialize, Default)]
pub struct PermissionState {
    pub ok: bool,
    pub missing: Vec<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Permissions {
    pub tunnel: PermissionState,
    pub access: PermissionState,
    pub dns: PermissionState,
}

/// Probe each permission with a read-only call.
pub async fn probe_permissions(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
) -> Permissions {
    async fn probe(http: &reqwest::Client, token: &str, path: &str) -> Result<(), CfError> {
        get::<Value>(http, token, path).await.map(|_| ())
    }
    fn state(results: Vec<(&'static str, Result<(), CfError>)>) -> PermissionState {
        let mut s = PermissionState {
            ok: true,
            ..PermissionState::default()
        };
        for (perm, r) in results {
            if let Err(e) = r {
                s.ok = false;
                if e.is_permission() && !s.missing.iter().any(|m| m == perm) {
                    s.missing.push(perm.to_owned());
                }
                if s.detail.is_none() {
                    s.detail = Some(e.to_string());
                }
            }
        }
        s
    }
    let acc = urlencoding::encode(account_id);
    let tunnel = state(vec![
        (
            TUNNEL_EDIT,
            probe(
                http,
                token,
                &format!("/accounts/{acc}/cfd_tunnel?per_page=1&is_deleted=false"),
            )
            .await,
        ),
        (
            ACCOUNT_SETTINGS_READ,
            probe(http, token, &format!("/accounts/{acc}")).await,
        ),
    ]);
    let access = state(vec![
        (
            ACCESS_EDIT,
            probe(
                http,
                token,
                &format!("/accounts/{acc}/access/apps?per_page=1"),
            )
            .await,
        ),
        (
            ACCESS_ORG_READ,
            probe(
                http,
                token,
                &format!("/accounts/{acc}/access/identity_providers"),
            )
            .await,
        ),
    ]);
    let zones = get::<Vec<Value>>(http, token, "/zones?per_page=1").await;
    let dns = match zones {
        Ok(z) => match z.first().and_then(|z| z.get("id")).and_then(Value::as_str) {
            Some(zid) => state(vec![(
                DNS_EDIT,
                probe(http, token, &format!("/zones/{}/dns_records?per_page=1", urlencoding::encode(zid))).await,
            )]),
            None => PermissionState {
                ok: false,
                missing: vec![ZONE_READ.to_owned()],
                detail: Some(
                    "The token sees no zones: give it Zone: Read and DNS: Edit for the zones the panel's sites use."
                        .to_owned(),
                ),
            },
        },
        Err(e) => state(vec![(ZONE_READ, Err(e))]),
    };
    Permissions {
        tunnel,
        access,
        dns,
    }
}

/// Which zone of the token's account holds `hostname` (longest suffix).
pub async fn zone_for_hostname(
    http: &reqwest::Client,
    token: &str,
    hostname: &str,
) -> Result<Option<(String, String)>, CfError> {
    #[derive(Deserialize)]
    struct Z {
        id: String,
        name: String,
    }
    let labels: Vec<&str> = hostname.split('.').collect();
    for start in 0..labels.len().saturating_sub(1) {
        let candidate = labels[start..].join(".");
        let zones: Vec<Z> = get(
            http,
            token,
            &format!(
                "/zones?name={}&status=active",
                urlencoding::encode(&candidate)
            ),
        )
        .await?;
        if let Some(z) = zones.into_iter().next() {
            return Ok(Some((z.id, z.name)));
        }
    }
    Ok(None)
}

/// A hostname as typed by an admin: lowercase, no scheme/port/path/dot at
/// the end, DNS-name characters only, at least two labels.
pub fn normalize_hostname(input: &str) -> Result<String, AppError> {
    let h = input.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.contains('.')
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(h)
    } else {
        Err(AppError::Validation(format!(
            "'{}' is not a host name (example: shop.example.com)",
            input.trim()
        )))
    }
}

// ---------------------------------------------------------------------------
// The overview shared by the Zero Trust page and MCP
// ---------------------------------------------------------------------------

/// The Cloudflare account Zero Trust works in: the tunnel's, else the one
/// recorded with the token, else the first the token can see.
pub async fn work_account(
    db: &PgPool,
    http: &reqwest::Client,
    tok: &AdminToken,
) -> Result<String, AppError> {
    if let Some(row) = crate::services::cloudflare_tunnel::tunnel_row(db).await? {
        return Ok(row.cf_account_id);
    }
    if let Some(id) = tok.cf_account_id.clone().filter(|s| !s.is_empty()) {
        return Ok(id);
    }
    list_accounts(http, &tok.token)
        .await
        .map_err(|e| e.into_app("list the accounts", Feature::Tunnel))?
        .into_iter()
        .next()
        .map(|a| a.id)
        .ok_or_else(|| {
            AppError::Validation(
                "The Cloudflare token sees no account. It needs Account → Account Settings: Read."
                    .to_owned(),
            )
        })
}

/// `GET /admin/cloudflare/zt/status` (and the MCP status tool). Same JSON as
/// amira-api's (frontends/*/src/lib/api/cloudflare-zero-trust.ts `ZtStatus`).
pub async fn status_view(
    db: &PgPool,
    http: &reqwest::Client,
    config: &crate::config::Config,
) -> Result<Value, AppError> {
    use crate::services::{cloudflare_tunnel as tunnel, real_ip};
    let key = encryption_key(config)?;
    let tok = admin_token(db, &key).await?;
    let tunnel_row = tunnel::tunnel_row(db).await?;
    let (accounts, permissions) = match &tok {
        Some(t) => {
            let accounts = list_accounts(http, &t.token).await.unwrap_or_default();
            let acc = match &tunnel_row {
                Some(r) => Some(r.cf_account_id.clone()),
                None => t
                    .cf_account_id
                    .clone()
                    .or_else(|| accounts.first().map(|a| a.id.clone())),
            };
            let perms = match permissions_from_check(http, &t.token).await {
                Ok(p) => Some(p),
                Err(e) => {
                    tracing::warn!(error = %e, "Cloudflare token check failed; probing instead");
                    match acc {
                        Some(a) => Some(probe_permissions(http, &t.token, &a).await),
                        None => None,
                    }
                }
            };
            (accounts, perms)
        }
        None => (Vec::new(), None),
    };
    let tunnel = match &tunnel_row {
        Some(row) => {
            Some(tunnel::tunnel_status(http, tok.as_ref().map(|t| t.token.as_str()), row).await)
        }
        None => None,
    };
    let trust = real_ip::current();
    let (v4, v6) = trust.count();
    Ok(serde_json::json!({
        "token": {
            "configured": tok.is_some(),
            "source": tok.as_ref().map(|t| t.source),
            "hint": if tok.is_none() { Some("Add a Cloudflare API token in Admin → Settings → Global Cloudflare Token.") } else { None },
        },
        "accounts": accounts,
        "permissions": permissions,
        "cloudflared": tunnel::cloudflared_state().await,
        "tunnel": tunnel,
        "real_ip": {
            "enabled": trust.enabled,
            "ranges_v4": v4,
            "ranges_v6": v6,
            "fetched_at": trust.fetched_at,
            "source": trust.source,
            "web_server_applied": tunnel::real_ip_applied().await,
            "trusts_tunnel": trust.tunnel,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_success_and_errors() {
        let ok: Vec<CfAccount> = parse_envelope(
            200,
            r#"{"success":true,"errors":[],"result":[{"id":"a1","name":"Acme"}]}"#,
        )
        .unwrap();
        assert_eq!(ok[0].id, "a1");
        let e = parse_envelope::<Value>(
            403,
            r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"result":null}"#,
        )
        .unwrap_err();
        assert!(e.is_permission());
        assert_eq!(e.codes, vec![10000]);
        assert!(e.message.contains("Authentication error"));
        let e = parse_envelope::<Value>(502, "<html>bad gateway</html>").unwrap_err();
        assert!(!e.is_permission());
        assert!(
            matches!(e.into_app("list tunnels", Feature::Tunnel), AppError::BadRequest(m) if m.contains("right now"))
        );
        let e = parse_envelope::<Value>(
            403,
            r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#,
        )
        .unwrap_err();
        match e.into_app("create the tunnel", Feature::Tunnel) {
            AppError::Validation(m) => assert!(m.contains("Cloudflare Tunnel → Edit"), "{m}"),
            other => panic!("{other:?}"),
        }
        let e = parse_envelope::<Value>(
            400,
            r#"{"success":false,"errors":[{"code":1003,"message":"bad name"}]}"#,
        )
        .unwrap_err();
        assert!(
            matches!(e.into_app("x", Feature::Dns), AppError::Validation(m) if m.contains("bad name"))
        );
    }

    #[test]
    fn hostnames_are_normalized() {
        assert_eq!(
            normalize_hostname(" Shop.Example.COM. ").unwrap(),
            "shop.example.com"
        );
        for bad in [
            "",
            "localhost",
            "https://x.com",
            "x.com/path",
            "x.com:443",
            "-a.com",
            "a..com",
            "a b.com",
            "*.example.com",
        ] {
            assert!(normalize_hostname(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn permission_names_cover_each_feature() {
        assert!(required_permissions(Feature::Tunnel)
            .iter()
            .any(|p| p.contains("Cloudflare Tunnel")));
        assert!(required_permissions(Feature::Tunnel).contains(&ACCOUNT_SETTINGS_READ));
        assert!(required_permissions(Feature::Access)
            .iter()
            .any(|p| p.contains("Apps and Policies")));
        assert!(required_permissions(Feature::Access).contains(&ACCESS_ORG_READ));
        assert!(required_permissions(Feature::Dns)
            .iter()
            .any(|p| p.contains("DNS → Edit")));
    }
}
