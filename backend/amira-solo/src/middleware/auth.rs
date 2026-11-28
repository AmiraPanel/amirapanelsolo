use axum::body::Body;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{header, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use jsonwebtoken::{decode, DecodingKey, Validation};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::{AuthUser, Claims};
use crate::services::api_keys::{permissions_allow, ApiScope};
use crate::state::AppState;

/// Marker installed only on route groups where OAuth access tokens are
/// accepted. This prevents an MCP consent token from becoming a general panel
/// session token.
#[derive(Clone, Copy)]
pub struct OAuthTokensAllowed;

/// Build a 401 response with the RFC 9728 `WWW-Authenticate` header so that
/// MCP clients (e.g. Claude.ai) can discover the protected resource metadata.
fn unauthorized_response(host: &str, body: serde_json::Value) -> Response {
    let resource_metadata_url = format!("https://{host}/.well-known/oauth-protected-resource");
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            format!("Bearer resource_metadata=\"{resource_metadata_url}\""),
        )],
        axum::Json(body),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Middleware layer — runs before every protected route
// ---------------------------------------------------------------------------

/// Axum middleware that validates the `Authorization: Bearer <token>` header.
///
/// If the token starts with `amira_key_`, it is treated as an API key and
/// validated against the `api_keys` table. Otherwise it is decoded as a JWT.
///
/// On success an [`AuthUser`] is injected into the request extensions.
pub async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    // Extract host for WWW-Authenticate header on 401 responses.
    // Validated against the DB-stored hostname to prevent Host header injection.
    let host = crate::services::settings::get_validated_host(
        req.headers(),
        &state.cached_hostname,
        &state.db,
    )
    .await;

    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| v.to_owned())
        .ok_or_else(|| {
            unauthorized_response(
                &host,
                json!({ "error": "missing or malformed authorization header" }),
            )
        })?;

    // Check if this is an API key or JWT.
    if token.starts_with("amira_key_") {
        return handle_api_key_auth(&state, &token, &host, req, next).await;
    }

    // --- JWT authentication (existing path) ---

    let decoding_key = DecodingKey::from_secret(state.config.jwt.secret.as_bytes());
    let validation = Validation::default();

    let token_data = decode::<Claims>(&token, &decoding_key, &validation).map_err(|e| {
        tracing::debug!(error = %e, "JWT validation failed");
        unauthorized_response(&host, json!({ "error": "invalid or expired token" }))
    })?;

    match token_data.claims.token_use.as_deref() {
        None => {}
        Some("oauth") => {
            if req.extensions().get::<OAuthTokensAllowed>().is_none()
                || token_data
                    .claims
                    .client_id
                    .as_deref()
                    .unwrap_or_default()
                    .is_empty()
                || token_data.claims.scope.as_deref() != Some("mcp")
            {
                return Err(unauthorized_response(
                    &host,
                    json!({ "error": "OAuth access tokens are only valid for the MCP scope at the MCP endpoint" }),
                ));
            }
        }
        Some(_) => {
            return Err(unauthorized_response(
                &host,
                json!({ "error": "invalid token audience" }),
            ));
        }
    }

    let account_id: Uuid =
        token_data.claims.sub.parse().map_err(|_| {
            unauthorized_response(&host, json!({ "error": "invalid token subject" }))
        })?;

    // Verify the account still exists and is active.
    let row = sqlx::query_as::<_, (String, String, String, Option<chrono::DateTime<chrono::Utc>>)>(
        "SELECT email, role, status, password_changed_at FROM accounts WHERE id = $1",
    )
    .bind(account_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "database error in auth middleware");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({ "error": "internal server error" })),
        )
            .into_response()
    })?
    .ok_or_else(|| unauthorized_response(&host, json!({ "error": "account not found" })))?;

    let (email, role, status, password_changed_at) = row;

    // A token minted before the last password / email change is over, even
    // if it has not expired yet (refresh tokens are deleted at the change;
    // the session that made it simply refreshes).
    if issued_before_password_change(token_data.claims.iat, password_changed_at) {
        return Err(unauthorized_response(
            &host,
            json!({ "error": "the password was changed; sign in again" }),
        ));
    }

    if status != "active" {
        return Err((
            StatusCode::FORBIDDEN,
            axum::Json(json!({ "error": "account is suspended" })),
        )
            .into_response());
    }

    // Admin IP allowlist: the administrator's sessions on EVERY route (not
    // only /admin/*); OAuth (MCP connector) tokens only when the opt-in
    // setting covers them.
    if role == "admin" {
        let ip = crate::middleware::rate_limit::extract_display_ip(&req);
        let via_oauth = token_data.claims.token_use.as_deref() == Some("oauth");
        if !crate::middleware::admin_ip_allowlist::admin_request_allowed(&state.db, &ip, via_oauth).await {
            return Err(crate::middleware::admin_ip_allowlist::denied_response());
        }
    }

    // Settings → Security: idle session timeout and enforced 2FA (browser
    // sessions only; OAuth tokens are skipped inside).
    let (method, path) = crate::services::session_policy::method_and_path(&req);
    crate::services::session_policy::enforce(
        &state,
        &token,
        &token_data.claims,
        account_id,
        &role,
        &method,
        &path,
    )
    .await?;

    req.extensions_mut().insert(AuthUser {
        id: account_id,
        email,
        role,
        is_api_key: false,
        api_key_id: None,
        api_permissions: None,
    });

    Ok(next.run(req).await)
}

/// Whether an access token issued at `iat` (seconds) predates the account's
/// last password / sign-in email change. Same-second tokens are kept, so the
/// token the changing session receives right afterwards is valid.
#[must_use]
pub fn issued_before_password_change(iat: usize, changed: Option<chrono::DateTime<chrono::Utc>>) -> bool {
    match changed {
        None => false,
        Some(changed) => i64::try_from(iat).map_or(true, |iat| iat < changed.timestamp()),
    }
}

// ---------------------------------------------------------------------------
// API key authentication
// ---------------------------------------------------------------------------

/// Validate an API key token, look up the owning account, and inject an
/// [`AuthUser`] with the key's permission scopes.
async fn handle_api_key_auth(
    state: &Arc<AppState>,
    raw_key: &str,
    host: &str,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    let key_hash = format!("{:x}", Sha256::digest(raw_key.as_bytes()));

    // Extract client IP for session/audit logging. Uses the proxy-aware
    // helper that trusts X-Real-IP/X-Forwarded-For only from localhost peers
    // (i.e. behind OLS reverse proxy) so logs show the real client address.
    let client_ip = Some(crate::middleware::rate_limit::extract_display_ip(&req));

    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            Uuid,
            serde_json::Value,
            Option<chrono::DateTime<chrono::Utc>>,
        ),
    >(
        "SELECT ak.id, ak.account_id, ak.permissions, ak.expires_at \
         FROM api_keys ak \
         WHERE ak.key_hash = $1 AND ak.is_revoked = FALSE",
    )
    .bind(&key_hash)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "database error in API key auth");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({ "error": "internal server error" })),
        )
            .into_response()
    })?
    .ok_or_else(|| unauthorized_response(host, json!({ "error": "invalid API key" })))?;

    let (key_id, account_id, permissions, expires_at) = row;

    // Check expiry.
    if let Some(exp) = expires_at {
        if exp < chrono::Utc::now() {
            return Err(unauthorized_response(
                host,
                json!({ "error": "API key has expired" }),
            ));
        }
    }

    // Get account info.
    let account_row = sqlx::query_as::<_, (String, String, String)>(
        "SELECT email, role, status FROM accounts WHERE id = $1",
    )
    .bind(account_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "database error fetching API key account");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({ "error": "internal server error" })),
        )
            .into_response()
    })?
    .ok_or_else(|| unauthorized_response(host, json!({ "error": "account not found" })))?;

    let (email, role, status) = account_row;

    if status != "active" {
        return Err((
            StatusCode::FORBIDDEN,
            axum::Json(json!({ "error": "account is suspended" })),
        )
            .into_response());
    }

    // Admin IP allowlist for the admin account's keys (any scope: checked on
    // the account role, before a key without `admin` scope is downgraded).
    // Always, like the admin's own sessions: only AI connectors (OAuth) are
    // left to the `admin_ip_allowlist_api` switch.
    if role == "admin" {
        let ip = client_ip.clone().unwrap_or_default();
        if !crate::middleware::admin_ip_allowlist::admin_request_allowed(&state.db, &ip, false).await {
            return Err(crate::middleware::admin_ip_allowlist::denied_response());
        }
    }

    // Update last_used_at and last_used_ip (fire and forget).
    let db = state.db.clone();
    let ip_clone = client_ip.clone();
    tokio::spawn(async move {
        let _ = sqlx::query(
            "UPDATE api_keys SET last_used_at = NOW(), last_used_ip = $2 WHERE id = $1",
        )
        .bind(key_id)
        .bind(ip_clone.as_deref())
        .execute(&db)
        .await;
    });

    // Enforce the key's permission scopes for this request. JWT sessions never
    // reach this branch and are therefore unaffected.
    let path = request_path(&req);
    let required = required_scope_for(req.method(), &path);
    if !permissions_allow(Some(&permissions), required) {
        tracing::warn!(
            api_key_id = %key_id,
            method = %req.method(),
            path = %path,
            required_scope = required.as_str(),
            "API key denied: missing permission scope"
        );
        return Err((
            StatusCode::FORBIDDEN,
            axum::Json(json!({
                "error": format!(
                    "API key is missing the '{}' permission scope",
                    required.as_str()
                )
            })),
        )
            .into_response());
    }

    // An administrator's key without the `admin` scope is an ordinary
    // account key: it keeps the admin's own sites, but RequireAdmin and every
    // `role == "admin"` branch (other accounts' sites, server settings) stay
    // closed to it on REST exactly as on MCP (`mcp::tools::acts_as_admin`).
    // Before, `["manage"]` on the admin account still had role "admin" here.
    let role = effective_api_key_role(role, &permissions);

    req.extensions_mut().insert(AuthUser {
        id: account_id,
        email,
        role,
        is_api_key: true,
        api_key_id: Some(key_id),
        api_permissions: Some(permissions),
    });

    Ok(next.run(req).await)
}

/// The role an API key acts with: the account's role, except that an
/// `admin` account's key acts as `user` unless it carries the `admin` scope
/// (or `*`).
#[must_use]
pub fn effective_api_key_role(role: String, permissions: &serde_json::Value) -> String {
    if role == "admin" && !permissions_allow(Some(permissions), ApiScope::Admin) {
        "user".to_owned()
    } else {
        role
    }
}

// ---------------------------------------------------------------------------
// REST scope derivation (API-key authentication only)
// ---------------------------------------------------------------------------

/// Path prefixes (relative to `/api/v1`) that form the admin surface. Anything
/// under one of these requires the `admin` scope (or `*`) regardless of method.
/// `terminal` (shells) and `oauth` (consent mints OAuth MCP credentials) are
/// also refused to API keys in their handlers; listing them here makes a
/// non-admin key fail at the middleware already.
const ADMIN_PREFIXES: &[&str] = &["admin", "accounts", "setup", "api-keys", "terminal", "oauth"];

/// Path segments that mark a route group as deployment-oriented. A mutation
/// under one of these is satisfied by the `deploy` scope; every other mutation
/// needs `manage`.
const DEPLOY_SEGMENTS: &[&str] = &[
    "apps",
    "deploy",
    "deploys",
    "docker",
    "git",
    "git-deploy",
    "laravel",
    "wordpress",
];

/// Return the request path as the client sent it.
///
/// `Router::nest` rewrites the inner request URI, so middleware installed on a
/// nested router sees a prefix-stripped path. Axum stashes the untouched URI in
/// the `OriginalUri` extension; prefer it and fall back to the visible path.
fn request_path(req: &Request<Body>) -> String {
    req.extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| req.uri().path().to_owned(), |uri| uri.path().to_owned())
}

/// Derive the API-key scope a request requires from its method and path.
///
/// Rules (first match wins):
/// 1. `/api/v1/mcp` — [`ApiScope::Read`]. The real check is per-tool, in
///    `mcp::tools::dispatch_tool`; a blanket `manage` here would lock read-only
///    keys out of every MCP tool.
/// 2. Admin surface (`/admin/**`, `/accounts/**`, `/setup/**`, `/api-keys/**`)
///    and any credential mutation under `/auth/**` — [`ApiScope::Admin`].
/// 3. Any other non-`GET`/`HEAD`/`OPTIONS` request — [`ApiScope::Deploy`] when
///    the path names a deploy-oriented group, else [`ApiScope::Manage`].
/// 4. Everything else (reads) — [`ApiScope::Read`].
#[must_use]
pub fn required_scope_for(method: &axum::http::Method, path: &str) -> ApiScope {
    // Work on the path below the API version prefix, if present.
    let rest = path
        .strip_prefix("/api/v1")
        .unwrap_or(path)
        .trim_start_matches('/');
    let segments: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    let first = segments.first().copied().unwrap_or_default();

    let is_read_method = matches!(
        *method,
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    );

    // 1. MCP: scope enforcement is per tool, not per HTTP request.
    if first == "mcp" {
        return ApiScope::Read;
    }

    // 2. Admin surface — including credential changes on the caller's own
    //    account (`PUT /auth/me`, TOTP setup/verify/disable), which are account
    //    takeover primitives and must never be reachable by a `manage` key.
    if ADMIN_PREFIXES.contains(&first) || (first == "auth" && !is_read_method) {
        return ApiScope::Admin;
    }

    // 3. Mutations.
    if !is_read_method {
        if segments.iter().any(|s| DEPLOY_SEGMENTS.contains(s)) {
            return ApiScope::Deploy;
        }
        return ApiScope::Manage;
    }

    // 4. Reads.
    ApiScope::Read
}

// ---------------------------------------------------------------------------
// Extractors
// ---------------------------------------------------------------------------

/// Extractor that retrieves the [`AuthUser`] injected by [`auth_middleware`].
///
/// Usage in a handler:
/// ```ignore
/// async fn me(user: AuthUser) -> impl IntoResponse { ... }
/// ```
impl<S: Send + Sync> FromRequestParts<S> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<AuthUser>()
            .cloned()
            .ok_or(AppError::Unauthorized)
    }
}

/// Extractor that ensures the authenticated user has the `admin` role.
///
/// Rejects with `403 Forbidden` if the role is not `admin`.
///
/// Usage:
/// ```ignore
/// async fn admin_endpoint(_admin: RequireAdmin) -> impl IntoResponse { ... }
/// ```
pub struct RequireAdmin(pub AuthUser);

impl<S: Send + Sync> FromRequestParts<S> for RequireAdmin {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let user = parts
            .extensions
            .get::<AuthUser>()
            .cloned()
            .ok_or(AppError::Unauthorized)?;

        if user.role != "admin" {
            return Err(AppError::Forbidden);
        }

        Ok(Self(user))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;

    #[test]
    fn admin_key_without_admin_scope_acts_as_user() {
        let r = |role: &str, p: serde_json::Value| effective_api_key_role(role.to_owned(), &p);
        assert_eq!(r("admin", json!(["read"])), "user");
        assert_eq!(r("admin", json!(["read", "deploy", "manage"])), "user");
        assert_eq!(r("admin", json!("garbage")), "user");
        assert_eq!(r("admin", json!(["admin"])), "admin");
        assert_eq!(r("admin", json!(["*"])), "admin");
        assert_eq!(r("user", json!(["*"])), "user");
    }

    fn scope(method: Method, path: &str) -> ApiScope {
        required_scope_for(&method, path)
    }

    #[test]
    fn tokens_older_than_a_password_change_are_refused() {
        let changed = chrono::DateTime::from_timestamp(1_800_000_000, 500_000_000).unwrap();
        assert!(!issued_before_password_change(1_700_000_000, None));
        assert!(issued_before_password_change(1_799_999_999, Some(changed)));
        assert!(!issued_before_password_change(1_800_000_000, Some(changed)));
        assert!(!issued_before_password_change(1_800_000_100, Some(changed)));
    }

    #[test]
    fn admin_surface_always_requires_admin() {
        for path in [
            "/api/v1/admin/settings",
            "/api/v1/admin/accounts/9f1b/files",
            "/api/v1/accounts",
            "/api/v1/setup/steps/mcp",
            "/api/v1/api-keys",
            "/api/v1/api-keys/9f1b/revoke",
            "/api/v1/terminal/sessions",
            "/api/v1/terminal/codeserver/ensure",
            "/api/v1/oauth/approve",
            "/api/v1/oauth/client",
        ] {
            assert_eq!(scope(Method::GET, path), ApiScope::Admin, "GET {path}");
            assert_eq!(scope(Method::POST, path), ApiScope::Admin, "POST {path}");
            assert_eq!(
                scope(Method::DELETE, path),
                ApiScope::Admin,
                "DELETE {path}"
            );
        }
    }

    #[test]
    fn credential_mutations_require_admin_but_reads_do_not() {
        assert_eq!(scope(Method::GET, "/api/v1/auth/me"), ApiScope::Read);
        assert_eq!(scope(Method::PUT, "/api/v1/auth/me"), ApiScope::Admin);
        assert_eq!(
            scope(Method::POST, "/api/v1/auth/totp/setup"),
            ApiScope::Admin
        );
        assert_eq!(scope(Method::DELETE, "/api/v1/auth/totp"), ApiScope::Admin);
    }

    #[test]
    fn reads_require_only_read() {
        for path in [
            "/api/v1/domains",
            "/api/v1/files/list",
            "/api/v1/docker",
            "/api/v1/backups",
            "/api/v1/health",
        ] {
            assert_eq!(scope(Method::GET, path), ApiScope::Read, "GET {path}");
            assert_eq!(scope(Method::HEAD, path), ApiScope::Read, "HEAD {path}");
        }
    }

    #[test]
    fn deploy_group_mutations_require_deploy() {
        for path in [
            "/api/v1/docker",
            "/api/v1/docker/9f1b/restart",
            "/api/v1/domains/9f1b/apps",
            "/api/v1/apps/9f1b/deploy",
            "/api/v1/apps/9f1b/git",
            "/api/v1/wordpress/9f1b/plugins",
            "/api/v1/laravel/9f1b/migrate",
        ] {
            assert_eq!(scope(Method::POST, path), ApiScope::Deploy, "POST {path}");
        }
    }

    #[test]
    fn other_mutations_require_manage() {
        for path in [
            "/api/v1/domains",
            "/api/v1/domains/9f1b/dns",
            "/api/v1/databases",
            "/api/v1/email-marketing/lists",
            "/api/v1/ssh-keys",
            "/api/v1/git-credentials",
            "/api/v1/backups",
        ] {
            assert_eq!(scope(Method::POST, path), ApiScope::Manage, "POST {path}");
            assert_eq!(
                scope(Method::DELETE, path),
                ApiScope::Manage,
                "DELETE {path}"
            );
        }
    }

    #[test]
    fn mcp_defers_to_per_tool_checks() {
        assert_eq!(scope(Method::POST, "/api/v1/mcp"), ApiScope::Read);
        assert_eq!(scope(Method::DELETE, "/api/v1/mcp"), ApiScope::Read);
    }

    #[test]
    fn nested_router_paths_without_the_api_prefix_still_classify() {
        // `Router::nest` strips the prefix; the fallback path must behave the
        // same way as the OriginalUri form.
        assert_eq!(scope(Method::POST, "/accounts"), ApiScope::Admin);
        assert_eq!(scope(Method::POST, "/docker/9f1b/start"), ApiScope::Deploy);
        assert_eq!(scope(Method::GET, "/domains"), ApiScope::Read);
        assert_eq!(scope(Method::POST, "/domains"), ApiScope::Manage);
        assert_eq!(scope(Method::GET, "/"), ApiScope::Read);
        assert_eq!(scope(Method::POST, "/"), ApiScope::Manage);
    }
}
