//! `amira-solo reset-2fa [<email or username>]` — turn off two-factor sign-in
//! for an account whose owner lost their authenticator app. Port of Pro's
//! `amira-cli reset-2fa`; on Solo it matters more, since the owner is the
//! only admin and nobody else can reset it from the panel.
//!
//! Clears the TOTP secret (including a half-finished setup), removes the
//! account's passkeys, signs the account's browser sessions out and writes an audit log entry. MCP
//! connector (OAuth) tokens and API keys are left alone: they are not
//! sign-ins. The owner then logs in with their password alone; if
//! Settings → Security → "Enforce 2FA" is on, they are sent to set it up
//! again.
//!
//! With no account given, the panel's only admin is used (refused when there
//! is more than one).

use sqlx::PgPool;
use uuid::Uuid;

/// Parsed `reset-2fa` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reset2faArgs {
    /// Email or username; `None` = the only admin.
    pub account: Option<String>,
}

/// Parse the arguments after `reset-2fa`.
pub fn parse_args(args: &[String]) -> Result<Reset2faArgs, String> {
    let mut account: Option<String> = None;
    for a in args {
        let a = a.trim();
        if a.starts_with('-') {
            return Err(format!("unknown option '{a}' for reset-2fa"));
        }
        if a.is_empty() {
            return Err("the account (email or username) cannot be empty".to_owned());
        }
        if account.is_some() {
            return Err("reset-2fa takes one account (email or username)".to_owned());
        }
        if a.len() > 255 {
            return Err("the account (email or username) is too long".to_owned());
        }
        account = Some(a.to_owned());
    }
    Ok(Reset2faArgs { account })
}

/// What a reset did, for the message printed to the operator.
#[derive(Debug)]
pub struct ResetOutcome {
    pub username: String,
    pub email: String,
    pub was_enabled: bool,
    pub sessions_signed_out: u64,
}

/// Find the account and reset its second factor.
pub async fn run(pool: &PgPool, args: &Reset2faArgs) -> Result<ResetOutcome, String> {
    let rows: Vec<(Uuid, String, String, bool)> = match &args.account {
        Some(account) => sqlx::query_as(
            "SELECT id, username, email, totp_enabled FROM accounts \
             WHERE lower(email) = lower($1) OR username = $1",
        )
        .bind(account)
        .fetch_all(pool)
        .await,
        None => sqlx::query_as(
            "SELECT id, username, email, totp_enabled FROM accounts WHERE role = 'admin'",
        )
        .fetch_all(pool)
        .await,
    }
    .map_err(|e| format!("failed to query the account: {e}"))?;

    let (id, username, email, was_enabled) = match (rows.as_slice(), &args.account) {
        ([], Some(account)) => return Err(format!("no account found with email or username: {account}")),
        ([], None) => return Err("this panel has no admin account yet".to_owned()),
        ([row], _) => row.clone(),
        (_, Some(account)) => {
            return Err(format!(
                "'{account}' matches more than one account (one's username, another's email); \
                 use the other identifier"
            ))
        }
        (_, None) => {
            return Err(
                "this panel has more than one admin; name the account: amira-solo reset-2fa <email>"
                    .to_owned(),
            )
        }
    };

    let mut tx = pool.begin().await.map_err(|e| format!("database error: {e}"))?;
    sqlx::query(
        "UPDATE accounts SET totp_enabled = FALSE, totp_secret = NULL, \
         totp_pending_secret = NULL, updated_at = NOW() WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("failed to reset two-factor sign-in: {e}"))?;
    let signed_out = sqlx::query(
        "DELETE FROM refresh_tokens WHERE account_id = $1 AND token_kind = 'session'",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("failed to sign the account out: {e}"))?
    .rows_affected();
    // A lost phone usually held the passkeys as well.
    sqlx::query("DELETE FROM account_passkeys WHERE account_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("failed to remove the account's passkeys: {e}"))?;
    tx.commit().await.map_err(|e| format!("database error: {e}"))?;

    crate::services::audit::log_action(
        pool,
        None,
        "two_factor_reset",
        Some("account"),
        Some(id),
        Some(serde_json::json!({ "username": username, "via": "amira-solo reset-2fa" })),
        None,
        None,
    )
    .await;

    Ok(ResetOutcome {
        username,
        email,
        was_enabled,
        sessions_signed_out: signed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn no_account_means_the_only_admin() {
        assert_eq!(parse_args(&[]), Ok(Reset2faArgs { account: None }));
    }

    #[test]
    fn one_account_by_email_or_username() {
        assert_eq!(
            parse_args(&args(&["owner@example.com"])),
            Ok(Reset2faArgs { account: Some("owner@example.com".to_owned()) })
        );
        assert_eq!(
            parse_args(&args(&["  admin "])),
            Ok(Reset2faArgs { account: Some("admin".to_owned()) })
        );
    }

    #[test]
    fn options_extra_and_empty_arguments_are_refused() {
        assert!(parse_args(&args(&["--all"])).is_err());
        assert!(parse_args(&args(&["a@b.c", "d@e.f"])).is_err());
        assert!(parse_args(&args(&["  "])).is_err());
        assert!(parse_args(&[ "x".repeat(300) ]).is_err());
    }
}
