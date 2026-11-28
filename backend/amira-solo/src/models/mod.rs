pub mod account;
pub mod analytics;
pub mod api_key;
pub mod app;
pub mod backup;
pub mod cache;
pub mod cloudflare;
pub mod cron;
pub mod database;
pub mod deploy;
pub mod directory_privacy;
pub mod disk_usage;
pub mod dns;
pub mod docker;
pub mod domain;
pub mod drupal;
pub mod email;
pub mod error_page;
pub mod file;
pub mod ftp;
pub mod git_credential;
pub mod hotlink;
pub mod laravel;
pub mod load_balancer;
pub mod monitoring;
pub mod php;
pub mod plan;
pub mod redirect;
pub mod security;
pub mod ssh_key;
pub mod ssl;
pub mod terminal;
pub mod wordpress;

// Re-export key types for convenience.
pub use account::*;
pub use domain::*;
pub use file::*;
pub use plan::*;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Tri-state PATCH fields
// ---------------------------------------------------------------------------

/// Deserialize a field that must distinguish *absent* from *null*.
///
/// `Option<T>` collapses both to `None`, which is why every `COALESCE($n, col)`
/// update in the panel can set a nullable column but never clear it. Declare
/// the field as `Option<Option<T>>` with this helper and the three cases
/// separate cleanly:
///
/// | JSON body            | Rust value          | Meaning        |
/// |----------------------|---------------------|----------------|
/// | key omitted          | `None`              | leave unchanged |
/// | `"key": null`        | `Some(None)`        | clear to NULL   |
/// | `"key": <value>`     | `Some(Some(value))` | set             |
///
/// ```ignore
/// #[serde(default, deserialize_with = "crate::models::deserialize_optional_field")]
/// pub api_key: Option<Option<String>>,
/// ```
///
/// `#[serde(default)]` is required: without it serde errors on an absent key
/// instead of producing `None`.
#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub fn deserialize_optional_field<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    // Reached only when the key is present, so an explicit `null` becomes
    // `Some(None)` while `#[serde(default)]` supplies `None` for absence.
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

// ---------------------------------------------------------------------------
// Refresh tokens (auth infrastructure)
// ---------------------------------------------------------------------------

/// A stored refresh token (hashed).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RefreshToken {
    pub id: Uuid,
    pub account_id: Uuid,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    /// User-Agent header captured at login/refresh (added by migration 0066).
    pub user_agent: Option<String>,
    /// Client IP address captured at login/refresh (added by migration 0066).
    pub ip_address: Option<String>,
    /// Last time this session was active (updated on token refresh and,
    /// throttled, on every API request — services::session_policy).
    pub last_active_at: Option<DateTime<Utc>>,
    /// The login this token belongs to; rotated tokens inherit it
    /// (migration 20261031000010).
    pub session_id: Uuid,
}

// ---------------------------------------------------------------------------
// JWT claims
// ---------------------------------------------------------------------------

/// JWT payload carried inside every access token.
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    /// Subject — the account UUID as a string.
    pub sub: String,
    /// Account role (`admin` | `user`).
    pub role: String,
    /// Expiration (Unix timestamp).
    pub exp: usize,
    /// Issued-at (Unix timestamp).
    pub iat: usize,
    /// Token audience marker. OAuth access tokens carry `oauth` and are only
    /// accepted by the MCP route group; panel session tokens leave this unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_use: Option<String>,
    /// OAuth client that received this token (`None` for panel sessions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Space-separated OAuth scopes (`None` for panel sessions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

// ---------------------------------------------------------------------------
// Auth request / response types
// ---------------------------------------------------------------------------

/// Body of `POST /api/v1/auth/login`.
/// Accepts either email or username in the `login` field (falls back to `email` for compat).
#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    /// Username or email — checked in order: if it contains '@' treat as email, otherwise username.
    /// Also accepts the legacy `email` field for backwards compatibility.
    #[serde(alias = "email")]
    pub login: String,
    pub password: String,
    /// Optional TOTP code — required only when the account has TOTP enabled.
    pub totp_code: Option<String>,
}

/// Successful login response.
///
/// When `requires_totp` is `true`, the token fields are `None` — the client
/// must re-submit with a TOTP code to receive tokens.
#[derive(Debug, Serialize)]
pub struct LoginResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Retained as an omitted compatibility field. Browser refresh sessions
    /// are delivered only through an HttpOnly cookie.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// If `true` and no `totp_code` was supplied, the client must prompt for
    /// a TOTP code and re-submit.
    pub requires_totp: bool,
}

/// Body of `POST /api/v1/auth/totp/setup`.
///
/// Both fields are optional so that first-time enrolment (when the account has
/// no TOTP yet) works with an empty body, exactly as before. Once TOTP is
/// **enabled**, both become mandatory: re-enrolling is a credential change and
/// must not be reachable with a stolen access token alone.
#[derive(Debug, Default, Deserialize)]
pub struct TotpSetupRequest {
    /// The account's current password. Required when TOTP is already enabled.
    pub current_password: Option<String>,
    /// A six-digit code from the *currently enrolled* authenticator. Required
    /// when TOTP is already enabled.
    pub code: Option<String>,
}

/// Returned when a user initiates TOTP setup.
#[derive(Debug, Serialize)]
pub struct TotpSetupResponse {
    /// Base-32 encoded shared secret.
    pub secret: String,
    /// `otpauth://` URI suitable for QR code generation.
    pub qr_uri: String,
}

/// Body of `POST /api/v1/auth/totp/verify`.
#[derive(Debug, Deserialize)]
pub struct TotpVerifyRequest {
    /// The six-digit TOTP code from the authenticator app.
    pub code: String,
}

// ---------------------------------------------------------------------------
// Authenticated user (injected by middleware)
// ---------------------------------------------------------------------------

/// Lightweight identity extracted from a validated JWT or API key and attached
/// to the request extensions by the auth middleware.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: Uuid,
    pub email: String,
    pub role: String,
    /// `true` when the request was authenticated via an API key rather than JWT.
    pub is_api_key: bool,
    /// The API key used for authentication (`None` for JWT sessions).
    pub api_key_id: Option<Uuid>,
    /// Permission scopes attached to the API key (e.g. `["*"]`). `None` for
    /// JWT-based sessions.
    pub api_permissions: Option<serde_json::Value>,
}
