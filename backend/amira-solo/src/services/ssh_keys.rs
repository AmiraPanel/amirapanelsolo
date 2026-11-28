//! SSH key management service.

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::ssh_key::{CreateSshKeyRequest, SshKey};

/// List SSH keys for an account.
pub async fn list_ssh_keys(db: &PgPool, account_id: Uuid) -> Result<Vec<SshKey>, AppError> {
    let keys = sqlx::query_as::<_, SshKey>(
        "SELECT * FROM ssh_keys WHERE account_id = $1 ORDER BY created_at DESC",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(keys)
}

/// Get an SSH key by ID.
pub async fn get_ssh_key(db: &PgPool, id: Uuid) -> Result<SshKey, AppError> {
    sqlx::query_as::<_, SshKey>("SELECT * FROM ssh_keys WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Add an SSH key.
pub async fn add_ssh_key(
    db: &PgPool,
    account_id: Uuid,
    req: &CreateSshKeyRequest,
) -> Result<SshKey, AppError> {
    let name = req.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::Validation(
            "Key name must be 1-100 characters".to_owned(),
        ));
    }

    let public_key = req.public_key.trim();
    if public_key.is_empty() {
        return Err(AppError::Validation("Public key is required".to_owned()));
    }

    // Validate and parse the public key
    let (key_type, fingerprint) = validate_public_key(public_key).await?;

    let key = sqlx::query_as::<_, SshKey>(
        r#"INSERT INTO ssh_keys (account_id, name, public_key, fingerprint, key_type)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING *"#,
    )
    .bind(account_id)
    .bind(name)
    .bind(public_key)
    .bind(&fingerprint)
    .bind(&key_type)
    .fetch_one(db)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(dbe) if dbe.constraint() == Some("idx_ssh_keys_fingerprint") => {
            AppError::Conflict("This SSH key is already added".to_owned())
        }
        _ => AppError::Database(e),
    })?;

    Ok(key)
}

/// Delete an SSH key.
pub async fn delete_ssh_key(db: &PgPool, id: Uuid, account_id: Uuid) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM ssh_keys WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .execute(db)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Reject anything that is not a single-line public key.
///
/// `ssh-keygen -l` inspects only the first line, so a submission like
/// `<valid key>\n<second key>` passed validation and both lines were appended
/// to `authorized_keys` — the second one never fingerprinted, never shown in
/// the panel, and not removed when the visible key is deleted. Options
/// (`command=`, `environment=`) smuggled ahead of a key are blocked the same
/// way. This is self-scoped (a tenant adding keys to their own account), but
/// it makes the panel's key list untrustworthy, so hidden keys are refused.
fn assert_single_line_key(public_key: &str) -> Result<(), AppError> {
    // A trailing newline from a copy-paste is fine; a line *break* is not.
    let trimmed = public_key.trim();
    if trimmed.is_empty() {
        return Err(AppError::Validation("Public key is empty".to_owned()));
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(AppError::Validation(
            "Public key must be a single key on one line".to_owned(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(AppError::Validation(
            "Public key contains invalid characters".to_owned(),
        ));
    }
    // `<type> <base64> [comment]` — a bare comment may contain spaces, but the
    // first field must look like a key type rather than an option list.
    let key_type = trimmed.split_whitespace().next().unwrap_or_default();
    if !key_type
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '@' || c == '.')
    {
        return Err(AppError::Validation(
            "Public key must start with a key type (options are not allowed)".to_owned(),
        ));
    }
    Ok(())
}

/// Validate a public key and extract its type and fingerprint using ssh-keygen.
async fn validate_public_key(public_key: &str) -> Result<(String, String), AppError> {
    use tokio::io::AsyncWriteExt;

    assert_single_line_key(public_key)?;

    let mut child = tokio::process::Command::new("ssh-keygen")
        .args(["-l", "-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("failed to spawn ssh-keygen: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(public_key.as_bytes())
            .await
            .map_err(|e| AppError::SystemCommand(format!("failed to write to ssh-keygen: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("ssh-keygen failed: {e}")))?;

    if !output.status.success() {
        return Err(AppError::Validation(
            "Invalid SSH public key format".to_owned(),
        ));
    }

    // Output format: "2048 SHA256:xxxx user@host (RSA)"
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parts: Vec<&str> = stdout.trim().split_whitespace().collect();

    let fingerprint = parts.get(1).unwrap_or(&"unknown").to_string();

    // Extract key type from parentheses at end
    let key_type = stdout
        .trim()
        .rsplit('(')
        .next()
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or("unknown")
        .to_owned();

    Ok((key_type, fingerprint))
}

/// Validate that a system username is safe for use in file paths.
fn validate_system_username(username: &str) -> Result<(), AppError> {
    if username.is_empty() || username.len() > 32 {
        return Err(AppError::Validation("Invalid system username".to_owned()));
    }
    // Standard Linux username regex: starts with [a-z_], followed by [a-z0-9_-]
    let valid = username.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && username
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !valid {
        return Err(AppError::Validation(
            "System username contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

/// Add a key and write `authorized_keys`; the row is removed again when the
/// file cannot be written, so the panel never lists a key that is not on
/// disk (and a retry does not hit "already added").
pub async fn add_and_sync(
    db: &PgPool,
    account_id: Uuid,
    system_username: &str,
    req: &CreateSshKeyRequest,
) -> Result<SshKey, AppError> {
    let key = add_ssh_key(db, account_id, req).await?;
    if let Err(e) = sync_authorized_keys(db, account_id, system_username).await {
        let _ = sqlx::query("DELETE FROM ssh_keys WHERE id = $1 AND account_id = $2")
            .bind(key.id)
            .bind(account_id)
            .execute(db)
            .await;
        return Err(e);
    }
    Ok(key)
}

/// Delete a key and rewrite `authorized_keys`; the row comes back when the
/// file cannot be rewritten (the key would otherwise still log in while the
/// panel shows it gone).
pub async fn delete_and_sync(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    system_username: &str,
) -> Result<(), AppError> {
    let key = sqlx::query_as::<_, SshKey>("SELECT * FROM ssh_keys WHERE id = $1 AND account_id = $2")
        .bind(id)
        .bind(account_id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)?;
    delete_ssh_key(db, id, account_id).await?;
    if let Err(e) = sync_authorized_keys(db, account_id, system_username).await {
        let _ = sqlx::query(
            "INSERT INTO ssh_keys (id, account_id, name, public_key, fingerprint, key_type, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(key.id)
        .bind(key.account_id)
        .bind(&key.name)
        .bind(&key.public_key)
        .bind(&key.fingerprint)
        .bind(&key.key_type)
        .bind(key.created_at)
        .execute(db)
        .await;
        return Err(e);
    }
    Ok(())
}

/// Sync all SSH keys for an account to the authorized_keys file.
pub async fn sync_authorized_keys(
    db: &PgPool,
    account_id: Uuid,
    system_username: &str,
) -> Result<(), AppError> {
    validate_system_username(system_username)?;
    let keys = list_ssh_keys(db, account_id).await?;

    let home_dir = format!("/home/{system_username}");
    let ssh_dir = format!("{home_dir}/.ssh");
    let auth_keys_path = format!("{ssh_dir}/authorized_keys");

    // Everything below runs AS THE TENANT (`sudo -u <user>`), never as root:
    // `.ssh` lives in a tenant-writable tree, so the kernel enforces the
    // tenant's own permissions on every path, and the resulting files
    // already have the right owner — no `chown` needed.
    use crate::services::system_user::{run_as_user, write_file_as_user};

    // A clear answer when ~/.ssh (or authorized_keys) is not a real folder /
    // file: the tenant-run commands below would fail with a bare "system
    // command failed".
    if run_as_user(system_username, &["test", "-L", &ssh_dir]).await.is_ok()
        || (run_as_user(system_username, &["test", "-e", &ssh_dir]).await.is_ok()
            && run_as_user(system_username, &["test", "-d", &ssh_dir]).await.is_err())
    {
        return Err(AppError::Validation(format!(
            "{ssh_dir} is not a real folder (it is a link or a file). Rename or remove it in the File Manager or over SSH, then add the key again."
        )));
    }
    if run_as_user(system_username, &["test", "-L", &auth_keys_path]).await.is_ok() {
        return Err(AppError::Validation(format!(
            "{auth_keys_path} is a link. Remove it, then add the key again."
        )));
    }

    run_as_user(system_username, &["mkdir", "-p", "--", &ssh_dir]).await?;
    run_as_user(system_username, &["chmod", "700", "--", &ssh_dir]).await?;

    // Build authorized_keys content
    let mut content = String::from("# Managed by Amira Panel — do not edit manually\n");
    for key in &keys {
        content.push_str(&key.public_key);
        content.push('\n');
    }

    write_file_as_user(system_username, &auth_keys_path, content.as_bytes()).await?;
    run_as_user(system_username, &["chmod", "600", "--", &auth_keys_path]).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::assert_single_line_key;

    const VALID: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterial user@host";

    #[test]
    fn accepts_a_single_key() {
        assert!(assert_single_line_key(VALID).is_ok());
        // A trailing newline from a copy-paste is not a second key.
        assert!(assert_single_line_key(&format!("{VALID}\n")).is_ok());
    }

    #[test]
    fn rejects_multiple_keys() {
        assert!(assert_single_line_key(&format!("{VALID}\n{VALID}")).is_err());
        assert!(assert_single_line_key(&format!("{VALID}\r\n{VALID}")).is_err());
        // A hidden key after blank lines is still a hidden key.
        assert!(assert_single_line_key(&format!("{VALID}\n\n{VALID}")).is_err());
    }

    #[test]
    fn rejects_options_and_empty_input() {
        assert!(assert_single_line_key("").is_err());
        assert!(assert_single_line_key("   ").is_err());
        assert!(assert_single_line_key(&format!("command=\"/bin/sh\" {VALID}")).is_err());
        assert!(assert_single_line_key("ssh-rsa\0AAAA").is_err());
    }
}
