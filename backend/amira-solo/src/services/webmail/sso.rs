//! One-click webmail login from the panel ("Open webmail", like cPanel).
//!
//! The panel endpoint issues a random token (32 bytes, base64url), stores
//! only its SHA-256 (`webmail_sso_tokens`, migration 20261021000010) and returns
//! `https://webmail.<zone>/webmail/sso#<token>`: the token rides in the URL
//! fragment, so it never reaches server logs or a Referer. The webmail page
//! posts it to `POST /api/v1/webmail/auth/sso`, which marks it used in one
//! statement (single use, [`TOKEN_TTL_SECS`] lifetime) and opens a normal
//! webmail session flagged with the panel account that opened it.

use sqlx::PgPool;
use uuid::Uuid;

use super::session;

/// Lifetime of an SSO token.
pub const TOKEN_TTL_SECS: i64 = 60;

/// Who may open a mailbox from the panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Allowed,
    /// API keys, OAuth / MCP tokens: browser sessions only.
    NotABrowserSession,
    /// Not the owner, the owner's reseller, or an admin.
    NotYours,
}

/// Access rule: admin; the account owning the mailbox's domain; the
/// reseller that account belongs to (`parent_id`). API keys never.
#[must_use]
pub fn access(user_id: Uuid, user_role: &str, is_api_key: bool, owner_id: Uuid, owner_parent: Option<Uuid>) -> Access {
    if is_api_key {
        return Access::NotABrowserSession;
    }
    if user_role == "admin" || user_id == owner_id || (user_role == "reseller" && owner_parent == Some(user_id)) {
        Access::Allowed
    } else {
        Access::NotYours
    }
}

/// Store a new token for `mailbox`; returns the token (for the URL).
pub async fn issue(db: &PgPool, mailbox: &str, created_by: Uuid, impersonated_by: Option<Uuid>) -> Result<String, sqlx::Error> {
    let token = session::new_token();
    sqlx::query(
        "INSERT INTO webmail_sso_tokens (id_hash, mailbox, created_by, impersonated_by, expires_at) \
         VALUES ($1, $2, $3, $4, NOW() + make_interval(secs => $5))",
    )
    .bind(session::hash_token(&token))
    .bind(mailbox.trim().to_lowercase())
    .bind(created_by)
    .bind(impersonated_by)
    .bind(TOKEN_TTL_SECS as f64)
    .execute(db)
    .await?;
    Ok(token)
}

/// A redeemed token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redeemed {
    pub mailbox: String,
    /// The real person: the impersonating admin/reseller, else the caller.
    pub actor_email: String,
    pub actor_role: String,
    pub created_by: Uuid,
    pub impersonated_by: Option<Uuid>,
}

/// Mark `token` used and return what it opens. `None` when it is unknown,
/// already used or expired (one UPDATE, so two redeems cannot both win).
pub async fn redeem(db: &PgPool, token: &str) -> Result<Option<Redeemed>, sqlx::Error> {
    if !valid_token(token) {
        return Ok(None);
    }
    let row: Option<(String, Uuid, Option<Uuid>)> = sqlx::query_as(
        "UPDATE webmail_sso_tokens SET used_at = NOW() \
         WHERE id_hash = $1 AND used_at IS NULL AND expires_at > NOW() \
         RETURNING mailbox, created_by, impersonated_by",
    )
    .bind(session::hash_token(token))
    .fetch_optional(db)
    .await?;
    let Some((mailbox, created_by, impersonated_by)) = row else { return Ok(None) };
    let actor: Option<(String, String)> = sqlx::query_as("SELECT email, role FROM accounts WHERE id = $1")
        .bind(impersonated_by.unwrap_or(created_by))
        .fetch_optional(db)
        .await?;
    let Some((actor_email, actor_role)) = actor else { return Ok(None) };
    Ok(Some(Redeemed { mailbox, actor_email, actor_role, created_by, impersonated_by }))
}

/// Tokens are 43 base64url characters (32 bytes).
#[must_use]
pub fn valid_token(t: &str) -> bool {
    t.len() == 43 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Remove expired tokens (used or not).
pub async fn purge(db: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM webmail_sso_tokens WHERE expires_at < NOW() - INTERVAL '10 minutes'")
        .execute(db)
        .await?
        .rows_affected())
}

/// The URL the panel opens: `<webmail base>/webmail/sso#<token>`.
#[must_use]
pub fn sso_url(webmail_base: &str, token: &str) -> String {
    let base = webmail_base.trim().trim_end_matches('/');
    let base = base.strip_suffix("/webmail").unwrap_or(base);
    format!("{base}/webmail/sso#{token}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_open_a_mailbox() {
        let owner = Uuid::new_v4();
        let reseller = Uuid::new_v4();
        let other = Uuid::new_v4();
        let admin = Uuid::new_v4();
        assert_eq!(access(owner, "user", false, owner, Some(reseller)), Access::Allowed, "owner");
        assert_eq!(access(reseller, "reseller", false, owner, Some(reseller)), Access::Allowed, "its reseller");
        assert_eq!(access(admin, "admin", false, owner, None), Access::Allowed, "admin");
        assert_eq!(access(other, "user", false, owner, Some(reseller)), Access::NotYours, "another customer");
        assert_eq!(access(other, "reseller", false, owner, Some(reseller)), Access::NotYours, "another reseller");
        assert_eq!(access(other, "reseller", false, owner, None), Access::NotYours, "reseller, customer without one");
        assert_eq!(access(owner, "user", true, owner, None), Access::NotABrowserSession, "API key of the owner");
        assert_eq!(access(admin, "admin", true, owner, None), Access::NotABrowserSession, "admin API key");
    }

    #[test]
    fn urls_and_tokens() {
        let t = session::new_token();
        assert!(valid_token(&t));
        assert!(!valid_token("short"));
        assert!(!valid_token(&format!("{}!", &t[..42])));
        assert_eq!(sso_url("https://webmail.example.com", &t), format!("https://webmail.example.com/webmail/sso#{t}"));
        assert_eq!(sso_url("https://webmail.example.com/", "x"), "https://webmail.example.com/webmail/sso#x");
        assert_eq!(sso_url("https://mail.example.com/webmail", "x"), "https://mail.example.com/webmail/sso#x");
    }
}

/// Database check of single use and expiry (ignored by default): needs
/// `WM_LIVE_DB` (migrations through 20261021000010) and `WM_LIVE_ACCOUNT_ID` (an
/// existing panel account).
#[cfg(test)]
mod live {
    use super::*;

    #[tokio::test]
    #[ignore = "needs a PostgreSQL with migration 20261021000010 (WM_LIVE_DB, WM_LIVE_ACCOUNT_ID)"]
    async fn tokens_are_single_use_and_expire() {
        let db = sqlx::postgres::PgPoolOptions::new().connect(&std::env::var("WM_LIVE_DB").unwrap()).await.unwrap();
        let account: Uuid = std::env::var("WM_LIVE_ACCOUNT_ID").unwrap().parse().unwrap();
        let t = issue(&db, "Box@Example.com", account, None).await.unwrap();
        let r = redeem(&db, &t).await.unwrap().expect("first redeem");
        assert_eq!(r.mailbox, "box@example.com");
        assert!(redeem(&db, &t).await.unwrap().is_none(), "second redeem refused");
        let t2 = issue(&db, "box@example.com", account, None).await.unwrap();
        sqlx::query("UPDATE webmail_sso_tokens SET expires_at = NOW() - INTERVAL '1 second' WHERE id_hash = $1")
            .bind(session::hash_token(&t2))
            .execute(&db)
            .await
            .unwrap();
        assert!(redeem(&db, &t2).await.unwrap().is_none(), "expired token refused");
        assert!(redeem(&db, &session::new_token()).await.unwrap().is_none(), "unknown token");
    }
}
