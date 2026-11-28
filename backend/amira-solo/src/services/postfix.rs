//! Postfix virtual domain/mailbox/alias hash-map management.
//!
//! Uses a "rebuild from DB" pattern: query all relevant rows, write the
//! complete hash-map file atomically (write to temp → rename), then call
//! `sudo postmap` to compile it.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::EmailConfig;
use crate::error::AppError;

/// Run a command and return its stdout on success.
async fn run_cmd(program: &str, args: &[&str]) -> Result<String, AppError> {
    let output = crate::sudo::command(program)
        .args(crate::sudo::route(program, args))
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute {program}: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(AppError::SystemCommand(format!(
            "{program} exited with {}: {stderr}",
            output.status
        )))
    }
}

/// Write content to a temp file then atomically rename, preventing
/// concurrent writes from corrupting the map file.
///
/// Uses `sudo tee` + `sudo mv` because the panel runs as the `amira` user
/// and cannot write directly to `/etc/postfix/`.
async fn atomic_write(path: &str, content: &str) -> Result<(), AppError> {
    use tokio::io::AsyncWriteExt;

    let tmp_path = format!("{}.{}.tmp", path, Uuid::new_v4());

    // Write content via sudo tee to the temp file
    let mut child = crate::sudo::Sudo::new()
        .args(["tee", "--", &tmp_path])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|e| AppError::Io(format!("failed to spawn sudo tee {tmp_path}: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(content.as_bytes())
            .await
            .map_err(|e| AppError::Io(format!("failed to write to {tmp_path}: {e}")))?;
        drop(stdin);
    }

    let status = child
        .wait()
        .await
        .map_err(|e| AppError::Io(format!("failed to wait for sudo tee {tmp_path}: {e}")))?;
    if !status.success() {
        return Err(AppError::Io(format!(
            "sudo tee {tmp_path} exited with {status}"
        )));
    }

    // Atomically move temp file to final path via sudo mv
    let mv_output = crate::sudo::Sudo::new()
        .args(["mv", "--", &tmp_path, path])
        .output()
        .await
        .map_err(|e| AppError::Io(format!("failed to spawn sudo mv {tmp_path} → {path}: {e}")))?;

    if !mv_output.status.success() {
        // Best-effort cleanup of temp file
        let tp = tmp_path.clone();
        tokio::spawn(async move {
            let _ = crate::sudo::Sudo::new()
                .args(["rm", "-f", "--", &tp])
                .output()
                .await;
        });
        let stderr = String::from_utf8_lossy(&mv_output.stderr);
        return Err(AppError::Io(format!(
            "sudo mv {tmp_path} → {path} exited with {}: {stderr}",
            mv_output.status
        )));
    }

    Ok(())
}

/// Rebuild `/etc/postfix/virtual_domains` from all domains that have email accounts.
pub async fn rebuild_virtual_domains(db: &PgPool, config: &EmailConfig) -> Result<(), AppError> {
    // Also include domains that only have forwarders (not just email accounts)
    let rows: Vec<(String,)> = sqlx::query_as(
        r#"
        SELECT DISTINCT LOWER(d.domain) as domain
        FROM domains d
        WHERE EXISTS (
            SELECT 1 FROM email_accounts ea WHERE ea.domain_id = d.id AND ea.is_active = TRUE
        )
        OR EXISTS (
            SELECT 1 FROM email_forwarders ef WHERE ef.domain_id = d.id
        )
        "#,
    )
    .fetch_all(db)
    .await?;

    let mut content = String::new();
    for (domain,) in &rows {
        // hash format: domain  anything (the value doesn't matter)
        content.push_str(&format!("{domain}  OK\n"));
    }

    let path = &config.virtual_domains_map;
    atomic_write(path, &content).await?;

    run_cmd("sudo", &["/usr/sbin/postmap", path]).await?;
    Ok(())
}

/// Rebuild `/etc/postfix/virtual_mailbox_maps` from all active email accounts.
pub async fn rebuild_virtual_mailboxes(db: &PgPool, config: &EmailConfig) -> Result<(), AppError> {
    // Lowercase email and domain
    let rows: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT LOWER(ea.email), LOWER(d.domain)
        FROM email_accounts ea
        JOIN domains d ON d.id = ea.domain_id
        WHERE ea.is_active = TRUE
        "#,
    )
    .fetch_all(db)
    .await?;

    let mut content = String::new();
    for (email, domain) in &rows {
        // Extract local part
        let local = email.split('@').next().unwrap_or(email);
        content.push_str(&format!("{email}  {domain}/{local}/Maildir/\n"));
    }

    let path = &config.virtual_mailbox_maps;
    atomic_write(path, &content).await?;

    run_cmd("sudo", &["/usr/sbin/postmap", path]).await?;
    Ok(())
}

/// Rebuild `/etc/postfix/virtual_alias_maps` from forwarders + catchall entries.
pub async fn rebuild_virtual_aliases(db: &PgPool, config: &EmailConfig) -> Result<(), AppError> {
    // Forwarders — lowercase
    let fwd_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT LOWER(source_email), LOWER(destination_email) FROM email_forwarders",
    )
    .fetch_all(db)
    .await?;

    // Catchall entries — lowercase
    let catchall_rows: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT LOWER(d.domain), LOWER(ea.email)
        FROM email_accounts ea
        JOIN domains d ON d.id = ea.domain_id
        WHERE ea.catchall = TRUE AND ea.is_active = TRUE
        "#,
    )
    .fetch_all(db)
    .await?;

    let mut content = String::new();
    for (source, dest) in &fwd_rows {
        content.push_str(&format!("{source}  {dest}\n"));
    }
    for (domain, email) in &catchall_rows {
        content.push_str(&format!("@{domain}  {email}\n"));
    }

    let path = &config.virtual_alias_maps;
    atomic_write(path, &content).await?;

    run_cmd("sudo", &["/usr/sbin/postmap", path]).await?;

    // Who may send as a forwarder address (see SENDER_LOGINS_MAP). Catch-alls
    // are left out on purpose: a catch-all mailbox receives a whole domain's
    // stray mail but must not be able to send as every address of it. Only
    // destinations that are mailboxes of the forwarder's OWN account get the
    // right: a forwarder to another account's mailbox (or outside) delivers
    // mail, it does not let that mailbox send as this account's address.
    let own_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT LOWER(f.source_email), LOWER(ea.email) FROM email_forwarders f \
           JOIN email_accounts ea ON ea.account_id = f.account_id \
          WHERE ea.is_active = TRUE \
            AND LOWER(ea.email) = ANY (string_to_array(regexp_replace(LOWER(f.destination_email), '\\s', '', 'g'), ','))",
    )
    .fetch_all(db)
    .await?;
    atomic_write(SENDER_LOGINS_MAP, &sender_logins_content(&own_rows)).await?;
    run_cmd("sudo", &["/usr/sbin/postmap", SENDER_LOGINS_MAP]).await?;
    Ok(())
}

/// Extra owners of sender addresses for `smtpd_sender_login_maps`
/// (installer/solo/lib/postfix.sh): every mailbox may send as itself (the
/// identity regexp), and the mailboxes a forwarder delivers to may also send
/// as the forwarder address. On 587/465 `reject_sender_login_mismatch`
/// refuses any other sender, so one mailbox cannot send DKIM-signed mail as
/// another mailbox or domain on this server. Webmail logs in as
/// `<mailbox>*<master>`, which Postfix sees as `<mailbox>` (checked on a live
/// server), so it needs nothing extra.
pub const SENDER_LOGINS_MAP: &str = "/etc/postfix/amira_sender_logins";

/// `forwarder  dest1,dest2` lines (sorted, one per forwarder address).
fn sender_logins_content(forwarders: &[(String, String)]) -> String {
    let mut owners: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
    for (source, dest) in forwarders {
        if source.starts_with('@') || source.chars().any(char::is_whitespace) {
            continue;
        }
        for d in dest.split(',').map(str::trim).filter(|d| !d.is_empty() && !d.contains(char::is_whitespace)) {
            let list = owners.entry(source.as_str()).or_default();
            if !list.contains(&d) {
                list.push(d);
            }
        }
    }
    let mut out = String::new();
    for (source, list) in owners {
        out.push_str(&format!("{source}  {}\n", list.join(",")));
    }
    out
}

/// Reload Postfix to pick up map changes.
pub async fn reload_postfix() -> Result<(), AppError> {
    run_cmd("sudo", &["/usr/sbin/postfix", "reload"]).await?;
    Ok(())
}

/// Rebuild all Postfix maps and reload.
pub async fn rebuild_all(db: &PgPool, config: &EmailConfig) -> Result<(), AppError> {
    rebuild_virtual_domains(db, config).await?;
    rebuild_virtual_mailboxes(db, config).await?;
    rebuild_virtual_aliases(db, config).await?;
    reload_postfix().await?;
    Ok(())
}

#[cfg(test)]
mod sender_login_tests {
    use super::sender_logins_content;

    #[test]
    fn forwarders_group_and_catchalls_are_left_out() {
        let rows = vec![
            ("sales@a.test".to_owned(), "info@a.test".to_owned()),
            ("sales@a.test".to_owned(), "bob@b.test".to_owned()),
            ("@a.test".to_owned(), "info@a.test".to_owned()),
            ("x@a.test".to_owned(), "y@a.test, z@a.test".to_owned()),
        ];
        assert_eq!(
            sender_logins_content(&rows),
            "sales@a.test  info@a.test,bob@b.test\nx@a.test  y@a.test,z@a.test\n"
        );
    }
}

#[cfg(test)]
mod recorded_shapes {
    //! The real write path runs with sudo recorded; every argv it builds
    //! must be one the root helper accepts.
    #[tokio::test]
    async fn postfix_map_write() {
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let (r, calls) = crate::sudo::record_sudo(async { super::atomic_write("/etc/postfix/virtual_alias_maps", "a@b.la c@d.la\n").await }).await;
        assert!(r.is_ok(), "{:?}", r.err().map(|e| e.to_string()));
        crate::sudo::assert_helper_accepts_all(&calls);
    }
}
