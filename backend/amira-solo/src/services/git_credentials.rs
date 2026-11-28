//! CRUD and test logic for git credentials (encrypted PAT storage).
//!
//! Follows the same encryption pattern as `backup_destinations`.

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::git_credential::{
    CreateGitCredentialRequest, GitCredential, GitCredentialView, UpdateGitCredentialRequest,
};
use crate::services::crypto;

/// Valid git providers.
const VALID_PROVIDERS: &[&str] = &["github", "gitlab", "other"];

/// Maximum credentials per account.
const MAX_CREDENTIALS_PER_ACCOUNT: i64 = 10;

/// Create a new git credential.
pub async fn create_credential(
    db: &PgPool,
    account_id: Uuid,
    req: CreateGitCredentialRequest,
    encryption_key: &[u8; 32],
) -> Result<GitCredentialView, AppError> {
    // Validate provider.
    if !VALID_PROVIDERS.contains(&req.provider.as_str()) {
        return Err(AppError::Validation(format!(
            "provider must be one of: {}",
            VALID_PROVIDERS.join(", ")
        )));
    }

    // Validate name.
    let name = req.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::Validation(
            "name must be 1-100 characters".to_owned(),
        ));
    }

    // Validate token.
    if req.token.is_empty() || req.token.len() > 500 {
        return Err(AppError::Validation(
            "token must be 1-500 characters".to_owned(),
        ));
    }

    // Every credential names its host when it is saved. "Bound at first
    // use" let the first deploy (a deploy-scoped API key, an MCP token)
    // choose where an unused token went.
    let host = match req.host.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
        Some(h) => Some(normalize_host(h)?),
        None => default_host(&req.provider).map(str::to_owned),
    };
    if host.is_none() {
        return Err(AppError::Validation(
            "host is required for this provider: the Git server the token is for (e.g. git.example.com)".to_owned(),
        ));
    }

    // Rate limit per account.
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM git_credentials WHERE account_id = $1")
            .bind(account_id)
            .fetch_one(db)
            .await?;

    if count >= MAX_CREDENTIALS_PER_ACCOUNT {
        return Err(AppError::BadRequest(format!(
            "Maximum of {MAX_CREDENTIALS_PER_ACCOUNT} git credentials per account"
        )));
    }

    // Encrypt token.
    let token_encrypted = crypto::encrypt_password(&req.token, encryption_key)?;

    let cred = sqlx::query_as::<_, GitCredential>(
        r#"INSERT INTO git_credentials (account_id, name, provider, username, token_encrypted, host)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING *"#,
    )
    .bind(account_id)
    .bind(name)
    .bind(&req.provider)
    .bind(&req.username)
    .bind(&token_encrypted)
    .bind(&host)
    .fetch_one(db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) if dbe.constraint() == Some("idx_git_credentials_name") => {
            AppError::Conflict(format!("A credential named '{name}' already exists"))
        }
        _ => AppError::Database(e),
    })?;

    Ok(cred.into())
}

/// The public host of a provider's repositories.
fn default_host(provider: &str) -> Option<&'static str> {
    match provider {
        "github" => Some("github.com"),
        "gitlab" => Some("gitlab.com"),
        _ => None,
    }
}

/// A host name as stored in `git_credentials.host`.
fn normalize_host(h: &str) -> Result<String, AppError> {
    let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(h)
    } else {
        Err(AppError::Validation("host must be a host name such as git.example.com".to_owned()))
    }
}

/// The host of an HTTPS repository URL, as [`normalize_host`] stores it.
/// `None` for anything but `https://` (a token never goes out in clear text).
#[must_use]
pub fn repo_host(repo_url: &str) -> Option<String> {
    reqwest::Url::parse(repo_url.trim())
        .ok()
        .filter(|u| u.scheme() == "https")
        .and_then(|u| u.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()))
}

/// Whether a credential bound to `bound` may be sent to `host`. A
/// credential without a host is never sent anywhere.
fn host_allowed(bound: Option<&str>, host: &str) -> bool {
    bound.is_some_and(|b| b.eq_ignore_ascii_case(host))
}

/// A credential with its decrypted token for cloning `repo_url`, only when
/// the repository is on the credential's host. A
/// credential not bound yet (saved before hosts were recorded, provider
/// "other") is bound to this repository's host now. Use this, not
/// [`get_credential_decrypted`], wherever the token leaves the panel for a
/// repository URL.
pub async fn get_credential_for_repo(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    encryption_key: &[u8; 32],
    repo_url: &str,
) -> Result<(GitCredential, String), AppError> {
    let host = repo_host(repo_url).ok_or_else(|| {
        AppError::Validation("A Git credential is used only with an https:// repository URL".to_owned())
    })?;
    let (cred, token) = get_credential_decrypted(db, id, account_id, encryption_key).await?;
    if cred.host.is_none() {
        return Err(AppError::Validation(format!(
            "The Git credential '{}' has no Git host: delete it and add it again with its host",
            cred.name
        )));
    }
    if !host_allowed(cred.host.as_deref(), &host) {
        return Err(AppError::Validation(format!(
            "The Git credential '{}' is for {}, not {host}: add a credential for {host}",
            cred.name,
            cred.host.as_deref().unwrap_or("another host")
        )));
    }
    Ok((cred, token))
}

/// List all credentials for an account (no token exposed).
pub async fn list_credentials(
    db: &PgPool,
    account_id: Uuid,
) -> Result<Vec<GitCredentialView>, AppError> {
    let creds = sqlx::query_as::<_, GitCredential>(
        "SELECT * FROM git_credentials WHERE account_id = $1 ORDER BY created_at DESC",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;

    Ok(creds.into_iter().map(Into::into).collect())
}

/// Get a single credential view (no token).
pub async fn get_credential(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
) -> Result<GitCredentialView, AppError> {
    let cred = sqlx::query_as::<_, GitCredential>(
        "SELECT * FROM git_credentials WHERE id = $1 AND account_id = $2",
    )
    .bind(id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(cred.into())
}

/// Get a credential with decrypted token (internal use only -- for git clone).
pub async fn get_credential_decrypted(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    encryption_key: &[u8; 32],
) -> Result<(GitCredential, String), AppError> {
    let cred = sqlx::query_as::<_, GitCredential>(
        "SELECT * FROM git_credentials WHERE id = $1 AND account_id = $2",
    )
    .bind(id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let token = crypto::decrypt_password(&cred.token_encrypted, encryption_key)?;
    Ok((cred, token))
}

/// Update a credential's name and/or token.
pub async fn update_credential(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    req: UpdateGitCredentialRequest,
    encryption_key: &[u8; 32],
) -> Result<GitCredentialView, AppError> {
    let existing = sqlx::query_as::<_, GitCredential>(
        "SELECT * FROM git_credentials WHERE id = $1 AND account_id = $2",
    )
    .bind(id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let name = req.name.as_deref().map(str::trim).unwrap_or(&existing.name);
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::Validation(
            "name must be 1-100 characters".to_owned(),
        ));
    }

    // If username was explicitly provided (even as empty string), use it (empty = clear).
    // If not provided (None), keep existing value.
    let username = if req.username.is_some() {
        req.username.as_deref().filter(|s| !s.is_empty())
    } else {
        existing.username.as_deref()
    };

    let token_encrypted = if let Some(ref token) = req.token {
        if token.is_empty() || token.len() > 500 {
            return Err(AppError::Validation(
                "token must be 1-500 characters".to_owned(),
            ));
        }
        crypto::encrypt_password(token, encryption_key)?
    } else {
        existing.token_encrypted.clone()
    };

    let updated = sqlx::query_as::<_, GitCredential>(
        r#"UPDATE git_credentials
           SET name = $3, username = $4, token_encrypted = $5,
               is_verified = CASE WHEN $6 THEN FALSE ELSE is_verified END,
               updated_at = NOW()
           WHERE id = $1 AND account_id = $2
           RETURNING *"#,
    )
    .bind(id)
    .bind(account_id)
    .bind(name)
    .bind(username)
    .bind(&token_encrypted)
    .bind(req.token.is_some()) // reset verified if token changed
    .fetch_one(db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref dbe) if dbe.constraint() == Some("idx_git_credentials_name") => {
            AppError::Conflict(format!("A credential named '{name}' already exists"))
        }
        _ => AppError::Database(e),
    })?;

    Ok(updated.into())
}

/// Delete a credential (hard DELETE -- FK SET NULL on containers).
pub async fn delete_credential(db: &PgPool, id: Uuid, account_id: Uuid) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM git_credentials WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Test a credential by calling the provider's API.
pub async fn test_credential(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    encryption_key: &[u8; 32],
) -> Result<GitCredentialView, AppError> {
    let (cred, token) = get_credential_decrypted(db, id, account_id, encryption_key).await?;

    let test_result = match cred.provider.as_str() {
        "github" => test_github_token(&token).await,
        "gitlab" => test_gitlab_token(&token).await,
        _ => test_generic_token(&token).await,
    };

    let (is_verified, error) = match test_result {
        Ok(username) => {
            // Update username if we got one from the API.
            if let Some(ref u) = username {
                if let Err(e) = sqlx::query(
                    "UPDATE git_credentials SET username = $2 WHERE id = $1 AND account_id = $3",
                )
                .bind(id)
                .bind(u)
                .bind(account_id)
                .execute(db)
                .await
                {
                    tracing::error!(id = %id, error = %e, "Failed to update credential username");
                }
            }
            (true, None)
        }
        Err(e) => (false, Some(e)),
    };

    let updated = sqlx::query_as::<_, GitCredential>(
        r#"UPDATE git_credentials
           SET is_verified = $2, last_test_at = NOW(), last_test_error = $3, updated_at = NOW()
           WHERE id = $1
           RETURNING *"#,
    )
    .bind(id)
    .bind(is_verified)
    .bind(&error)
    .fetch_one(db)
    .await?;

    Ok(updated.into())
}

/// Shared HTTP client for credential tests (avoids creating a new client per test).
static TEST_CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("AmiraPanel/1.0")
        .build()
        .expect("Failed to build HTTP client")
});

/// Test a GitHub PAT by calling `GET /user`.
async fn test_github_token(token: &str) -> Result<Option<String>, String> {
    let resp = TEST_CLIENT
        .get("https://api.github.com/user")
        .header("Authorization", format!("token {token}"))
        .header("Accept", "application/vnd.github.v3+json")
        .send()
        .await
        .map_err(|e| format!("GitHub API request failed: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("GitHub API returned {status}: {body}"));
    }

    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse GitHub response: {e}"))?;

    let username = json.get("login").and_then(|v| v.as_str()).map(String::from);
    Ok(username)
}

/// Test a GitLab PAT by calling `GET /api/v4/user`.
async fn test_gitlab_token(token: &str) -> Result<Option<String>, String> {
    let resp = TEST_CLIENT
        .get("https://gitlab.com/api/v4/user")
        .header("PRIVATE-TOKEN", token)
        .send()
        .await
        .map_err(|e| format!("GitLab API request failed: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("GitLab API returned {status}: {body}"));
    }

    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse GitLab response: {e}"))?;

    let username = json
        .get("username")
        .and_then(|v| v.as_str())
        .map(String::from);
    Ok(username)
}

/// Generic token test -- can't validate against unknown providers.
async fn test_generic_token(_token: &str) -> Result<Option<String>, String> {
    Err("Cannot test credentials for 'other' provider. Only GitHub and GitLab tokens can be verified automatically.".to_owned())
}

#[cfg(test)]
mod host_binding_tests {
    use super::*;

    #[test]
    fn credential_goes_only_to_its_host() {
        assert_eq!(repo_host("https://GitHub.com/you/site.git").as_deref(), Some("github.com"));
        assert!(host_allowed(Some("github.com"), "github.com"));
        assert!(!host_allowed(Some("github.com"), "evil.example"));
        // No trust-on-first-use, no clear-text http.
        assert!(!host_allowed(None, "git.example.com"));
        assert_eq!(repo_host("http://github.com/you/site.git"), None);
        assert_eq!(repo_host("git@github.com:you/site.git"), None);
        assert_eq!(normalize_host("Git.Example.com.").unwrap(), "git.example.com");
        assert!(normalize_host("git.example.com/path").is_err());
        assert!(normalize_host("user@host").is_err());
        assert_eq!(default_host("github"), Some("github.com"));
        assert_eq!(default_host("other"), None);
    }
}
