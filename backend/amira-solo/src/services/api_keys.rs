//! API key management — generation, validation, and CRUD.
//!
//! # Scope vocabulary
//!
//! An API key's `permissions` column stores a JSON **array of strings** drawn
//! from exactly one vocabulary, defined here by [`ApiScope`]:
//!
//! | Scope    | Grants                                                          |
//! |----------|-----------------------------------------------------------------|
//! | `read`   | `GET`/`HEAD` on user routes, read-only MCP tools                 |
//! | `deploy` | everything `read` grants + app/deploy mutations + deploy MCP tools |
//! | `manage` | everything `deploy` grants + all other non-admin mutations       |
//! | `admin`  | everything `manage` grants + admin/account/setup/api-key routes  |
//! | `*`      | everything (unrestricted)                                        |
//!
//! The scopes are strictly ordered, so a key holding a broader scope satisfies
//! a narrower requirement (see [`ApiScope::satisfies`]). Enforcement happens in
//! two places, both agreeing on this vocabulary:
//!
//! * REST — [`crate::middleware::auth::required_scope_for`] derives the scope a
//!   request needs from its method + path; the API-key branch of the auth
//!   middleware rejects keys that do not hold it.
//! * MCP — `crate::mcp::tools::tool_permission_scope` classifies each tool into
//!   `read`/`deploy`/`manage` and `check_api_permission` applies the same rule.
//!
//! JWT sessions carry no `permissions` value and are unaffected.

use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::api_key::{ApiKey, ApiKeyCreated, CreateApiKeyRequest, UpdateApiKeyRequest};

/// The one permission scope vocabulary shared by REST and MCP enforcement.
///
/// Variants are declared narrowest → broadest; the derived `Ord` is the
/// privilege ordering used by [`ApiScope::satisfies`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApiScope {
    /// Read-only access (`GET`/`HEAD` on user routes, read MCP tools).
    Read,
    /// Application/deployment mutations (apps, docker, git, laravel, wordpress).
    Deploy,
    /// All other non-admin mutations (domains, DNS, email, databases, …).
    Manage,
    /// Admin surface: `/admin`, `/accounts`, `/setup`, `/api-keys`, credential changes.
    Admin,
    /// Unrestricted.
    All,
}

/// Every accepted scope string, in privilege order. This is the canonical list
/// used by validation and by the UI.
pub const API_SCOPE_VOCABULARY: &[&str] = &["read", "deploy", "manage", "admin", "*"];

impl ApiScope {
    /// Canonical string form as persisted in `api_keys.permissions`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Deploy => "deploy",
            Self::Manage => "manage",
            Self::Admin => "admin",
            Self::All => "*",
        }
    }

    /// Parse a stored/requested scope string.
    ///
    /// Accepts the canonical vocabulary plus the legacy alias `all` for `*`
    /// (rows written before the vocabulary was pinned down).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "deploy" => Some(Self::Deploy),
            "manage" => Some(Self::Manage),
            "admin" => Some(Self::Admin),
            "*" | "all" => Some(Self::All),
            _ => None,
        }
    }

    /// `true` when holding `self` is enough to perform an action that requires
    /// `required` — i.e. `self` is at least as broad.
    #[must_use]
    pub fn satisfies(self, required: Self) -> bool {
        self >= required
    }
}

/// Parse the `permissions` JSON of a key into the scopes it grants.
///
/// Returns `Err` when the value is not an array of known scope strings; callers
/// treat that as "grants nothing" rather than "grants everything".
pub fn parse_scopes(perms: &serde_json::Value) -> Result<Vec<ApiScope>, AppError> {
    let arr = perms.as_array().ok_or_else(|| {
        AppError::Validation("permissions must be a JSON array of scope strings".to_owned())
    })?;
    if arr.is_empty() {
        return Err(AppError::Validation(
            "permissions must list at least one scope".to_owned(),
        ));
    }
    let mut scopes = Vec::with_capacity(arr.len());
    for item in arr {
        let raw = item
            .as_str()
            .ok_or_else(|| AppError::Validation("each permission must be a string".to_owned()))?;
        let scope = ApiScope::parse(raw).ok_or_else(|| {
            AppError::Validation(format!(
                "unknown permission scope '{raw}'; allowed: {}",
                API_SCOPE_VOCABULARY.join(", ")
            ))
        })?;
        scopes.push(scope);
    }
    Ok(scopes)
}

/// Does a request authenticated with `perms` hold `required`?
///
/// `None` means the request was **not** authenticated with an API key (a JWT
/// session), which is unaffected by scope enforcement. Malformed permissions
/// deny rather than allow — the pre-fix behaviour granted full access to any
/// shape the code did not understand.
#[must_use]
pub fn permissions_allow(perms: Option<&serde_json::Value>, required: ApiScope) -> bool {
    let Some(perms) = perms else {
        return true;
    };
    match parse_scopes(perms) {
        Ok(scopes) => scopes.iter().any(|s| s.satisfies(required)),
        Err(_) => {
            tracing::warn!("API key has malformed permissions; denying request");
            false
        }
    }
}

/// Validate that permissions is a JSON array of known scope strings.
fn validate_permissions(perms: &serde_json::Value) -> Result<(), AppError> {
    parse_scopes(perms).map(|_| ())
}

/// Refuse to mint or widen a key beyond the authority of whoever is asking.
///
/// `grantor` is `None` for panel (JWT) sessions, which have full authority.
/// When the caller is itself an API key, every requested scope must be one the
/// caller already holds — this is what stops a `manage` key from minting a `*`
/// or `admin` key.
pub fn ensure_grantable(
    grantor: Option<&serde_json::Value>,
    requested: &serde_json::Value,
) -> Result<(), AppError> {
    let Some(grantor) = grantor else {
        return Ok(());
    };
    let held = parse_scopes(grantor).map_err(|_| AppError::Forbidden)?;
    let wanted = parse_scopes(requested)?;
    for scope in wanted {
        if !held.iter().any(|h| h.satisfies(scope)) {
            return Err(AppError::Validation(format!(
                "cannot grant scope '{}': the calling API key does not hold it",
                scope.as_str()
            )));
        }
    }
    Ok(())
}

/// Generate a new API key string: `amira_key_` + 32 random hex chars.
fn generate_raw_key() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes);
    format!("amira_key_{}", hex::encode(bytes))
}

/// Create a new API key — returns the raw key exactly once.
///
/// Equivalent to [`create_api_key_granted`] with full authority. Use this only
/// from paths where the caller is a panel (JWT) session.
pub async fn create_api_key(
    db: &PgPool,
    account_id: Uuid,
    req: CreateApiKeyRequest,
) -> Result<ApiKeyCreated, AppError> {
    create_api_key_granted(db, account_id, req, None).await
}

/// Create a new API key on behalf of a caller with limited authority.
///
/// `grantor` is the calling API key's `permissions` value (`None` for a JWT
/// session). The new key may not hold scopes the grantor lacks.
pub async fn create_api_key_granted(
    db: &PgPool,
    account_id: Uuid,
    req: CreateApiKeyRequest,
    grantor: Option<&serde_json::Value>,
) -> Result<ApiKeyCreated, AppError> {
    let name = req.name.trim().to_owned();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::Validation(
            "API key name must be 1-100 characters".to_owned(),
        ));
    }

    // Validate permissions is a known-scope string array, and that the caller
    // is actually allowed to grant every scope it asks for.
    // A missing value must never mean "everything": the create form once sent
    // nothing when Full Access was off and every key came out full access.
    let permissions = req.permissions.as_ref().ok_or_else(|| {
        AppError::Validation(
            "permissions is required: choose the key's scopes (read, deploy, manage, admin or *)"
                .to_owned(),
        )
    })?;
    validate_permissions(permissions)?;
    ensure_grantable(grantor, permissions)?;

    let raw_key = generate_raw_key();
    let key_hash = format!("{:x}", Sha256::digest(raw_key.as_bytes()));
    let key_prefix = &raw_key[..14]; // "amira_key_XXXX"

    let key = sqlx::query_as::<_, ApiKey>(
        r#"INSERT INTO api_keys (account_id, name, key_hash, key_prefix, permissions, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING *"#,
    )
    .bind(account_id)
    .bind(&name)
    .bind(&key_hash)
    .bind(key_prefix)
    .bind(permissions)
    .bind(req.expires_at)
    .fetch_one(db)
    .await?;

    Ok(ApiKeyCreated { key, raw_key })
}

/// List all API keys for an account.
pub async fn list_api_keys(db: &PgPool, account_id: Uuid) -> Result<Vec<ApiKey>, AppError> {
    let keys = sqlx::query_as::<_, ApiKey>(
        "SELECT * FROM api_keys WHERE account_id = $1 ORDER BY created_at DESC",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(keys)
}

/// Get a single API key (with ownership check).
pub async fn get_api_key(db: &PgPool, id: Uuid, account_id: Uuid) -> Result<ApiKey, AppError> {
    sqlx::query_as::<_, ApiKey>("SELECT * FROM api_keys WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Update an API key's name, permissions, or expiry.
///
/// `grantor` is the calling API key's `permissions` value (`None` for a JWT
/// session, which has full authority); scopes may not be widened past what the
/// grantor holds.
pub async fn update_api_key(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    req: UpdateApiKeyRequest,
    grantor: Option<&serde_json::Value>,
) -> Result<ApiKey, AppError> {
    let existing = get_api_key(db, id, account_id).await?;

    let name = req.name.as_deref().unwrap_or(&existing.name);
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::Validation(
            "API key name must be 1-100 characters".to_owned(),
        ));
    }

    let permissions = req.permissions.as_ref().unwrap_or(&existing.permissions);
    if let Some(ref perms) = req.permissions {
        validate_permissions(perms)?;
        ensure_grantable(grantor, perms)?;
    }
    let expires_at = if req.expires_at.is_some() {
        req.expires_at
    } else {
        existing.expires_at
    };

    let key = sqlx::query_as::<_, ApiKey>(
        "UPDATE api_keys SET name = $3, permissions = $4, expires_at = $5, updated_at = NOW() \
         WHERE id = $1 AND account_id = $2 RETURNING *",
    )
    .bind(id)
    .bind(account_id)
    .bind(name)
    .bind(permissions)
    .bind(expires_at)
    .fetch_one(db)
    .await?;

    Ok(key)
}

/// Revoke an API key (soft delete — keeps history).
pub async fn revoke_api_key(db: &PgPool, id: Uuid, account_id: Uuid) -> Result<ApiKey, AppError> {
    sqlx::query_as::<_, ApiKey>(
        "UPDATE api_keys SET is_revoked = TRUE, updated_at = NOW() \
         WHERE id = $1 AND account_id = $2 RETURNING *",
    )
    .bind(id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Permanently delete an API key.
pub async fn delete_api_key(db: &PgPool, id: Uuid, account_id: Uuid) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM api_keys WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scope_strings_round_trip() {
        for name in API_SCOPE_VOCABULARY {
            let scope = ApiScope::parse(name).expect("vocabulary entry must parse");
            assert_eq!(scope.as_str(), *name);
        }
        assert_eq!(ApiScope::parse("ALL"), Some(ApiScope::All));
        assert_eq!(ApiScope::parse(" Read "), Some(ApiScope::Read));
        assert_eq!(ApiScope::parse("mcp"), None);
        assert_eq!(ApiScope::parse(""), None);
    }

    #[test]
    fn broader_scopes_satisfy_narrower_ones() {
        assert!(ApiScope::All.satisfies(ApiScope::Admin));
        assert!(ApiScope::Admin.satisfies(ApiScope::Manage));
        assert!(ApiScope::Manage.satisfies(ApiScope::Deploy));
        assert!(ApiScope::Deploy.satisfies(ApiScope::Read));
        assert!(ApiScope::Read.satisfies(ApiScope::Read));

        assert!(!ApiScope::Read.satisfies(ApiScope::Deploy));
        assert!(!ApiScope::Deploy.satisfies(ApiScope::Manage));
        assert!(!ApiScope::Manage.satisfies(ApiScope::Admin));
        assert!(!ApiScope::Admin.satisfies(ApiScope::All));
    }

    #[test]
    fn permissions_allow_handles_jwt_and_malformed_values() {
        // JWT sessions carry no permissions at all.
        assert!(permissions_allow(None, ApiScope::Admin));

        let read = json!(["read"]);
        assert!(permissions_allow(Some(&read), ApiScope::Read));
        assert!(!permissions_allow(Some(&read), ApiScope::Manage));

        let star = json!(["*"]);
        assert!(permissions_allow(Some(&star), ApiScope::Admin));

        // The pre-fix object shape can never satisfy anything now.
        let legacy_object = json!({ "mcp": true, "scopes": ["*"] });
        assert!(!permissions_allow(Some(&legacy_object), ApiScope::Read));
        assert!(!permissions_allow(Some(&json!([])), ApiScope::Read));
        assert!(!permissions_allow(Some(&json!(["bogus"])), ApiScope::Read));
    }

    #[test]
    fn validate_permissions_pins_the_vocabulary() {
        assert!(validate_permissions(&json!(["read", "deploy"])).is_ok());
        assert!(validate_permissions(&json!(["*"])).is_ok());
        assert!(validate_permissions(&json!({ "mcp": true })).is_err());
        assert!(validate_permissions(&json!(["read", 7])).is_err());
        assert!(validate_permissions(&json!(["superuser"])).is_err());
        assert!(validate_permissions(&json!([])).is_err());
    }

    #[test]
    fn a_key_cannot_mint_a_broader_key() {
        let manage = json!(["manage"]);
        // Narrower or equal is fine.
        assert!(ensure_grantable(Some(&manage), &json!(["read"])).is_ok());
        assert!(ensure_grantable(Some(&manage), &json!(["manage", "deploy"])).is_ok());
        // Broader is refused.
        assert!(ensure_grantable(Some(&manage), &json!(["*"])).is_err());
        assert!(ensure_grantable(Some(&manage), &json!(["admin"])).is_err());
        assert!(ensure_grantable(Some(&json!(["read"])), &json!(["deploy"])).is_err());
        // JWT sessions have full authority.
        assert!(ensure_grantable(None, &json!(["*"])).is_ok());
        // A grantor with unreadable permissions grants nothing.
        assert!(ensure_grantable(Some(&json!({ "scopes": ["*"] })), &json!(["read"])).is_err());
    }

    #[test]
    fn a_create_request_without_permissions_carries_none() {
        // The old serde default turned a missing field into ["*"].
        let req: CreateApiKeyRequest =
            serde_json::from_value(json!({ "name": "ci" })).expect("parses");
        assert!(req.permissions.is_none());
        let req: CreateApiKeyRequest =
            serde_json::from_value(json!({ "name": "ci", "permissions": ["read"] }))
                .expect("parses");
        assert_eq!(req.permissions, Some(json!(["read"])));
    }

    #[tokio::test]
    async fn creating_a_key_without_permissions_is_refused() {
        // Refused before the database is touched, so a lazy pool never connects.
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .expect("lazy pool");
        let req = CreateApiKeyRequest {
            name: "limited".to_owned(),
            permissions: None,
            expires_at: None,
        };
        let err = create_api_key_granted(&db, Uuid::nil(), req, None)
            .await
            .expect_err("a key without scopes must not be created");
        assert!(matches!(err, AppError::Validation(ref m) if m.contains("permissions")), "{err:?}");
    }

    #[test]
    fn each_form_level_grants_exactly_its_scope() {
        // What the create dialog sends with Full Access off.
        let read = json!(["read"]);
        let deploy = json!(["deploy"]);
        let manage = json!(["manage"]);
        assert!(permissions_allow(Some(&read), ApiScope::Read));
        assert!(!permissions_allow(Some(&read), ApiScope::Deploy));
        assert!(permissions_allow(Some(&deploy), ApiScope::Deploy));
        assert!(!permissions_allow(Some(&deploy), ApiScope::Manage));
        assert!(permissions_allow(Some(&manage), ApiScope::Manage));
        assert!(!permissions_allow(Some(&manage), ApiScope::Admin));
    }
}
