//! Dovecot passwd-file management.
//!
//! Rebuilds `/etc/dovecot/users` from the database whenever email accounts
//! change, then reloads Dovecot. Uses atomic write (temp → rename) to prevent
//! concurrent rebuilds from corrupting the passwd-file.

use std::path::Path;
use std::process::Stdio;

use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::config::EmailConfig;
use crate::error::AppError;

static DOVECOT_REBUILD_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

/// Write a root-owned file through a restrictive same-directory temporary and
/// atomically rename it into place. The temp exists as mode 0600 before any
/// password hashes are written and cannot be pre-planted by the service user.
async fn write_users_file_atomically(path: &str, content: &str) -> Result<(), AppError> {
    let target = Path::new(path);
    let parent = target
        .parent()
        .ok_or_else(|| AppError::Io("Dovecot users path has no parent directory".to_owned()))?;
    let filename = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| AppError::Io("Dovecot users path is not valid UTF-8".to_owned()))?;
    let temp = parent.join(format!(".{filename}.amira-{}.tmp", Uuid::new_v4()));
    let temp = temp
        .to_str()
        .ok_or_else(|| AppError::Io("Dovecot temp path is not valid UTF-8".to_owned()))?;

    let result: Result<(), AppError> = async {
        // One write. The root helper creates the temporary
        // file with the users file's own owner and mode (root:dovecot 0640)
        // before any byte is written, and the move keeps them.

        let mut child = crate::sudo::Sudo::new()
            .args(["tee", "--", temp])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AppError::SystemCommand(format!("failed to start sudo tee: {e}")))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| AppError::Io("failed to open sudo tee stdin".to_owned()))?;
        stdin
            .write_all(content.as_bytes())
            .await
            .map_err(|e| AppError::Io(format!("failed to write Dovecot users temp file: {e}")))?;
        drop(stdin);

        let output = child
            .wait_with_output()
            .await
            .map_err(|e| AppError::SystemCommand(format!("sudo tee failed: {e}")))?;
        if !output.status.success() {
            return Err(AppError::SystemCommand(format!(
                "sudo tee failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }

        run_cmd("sudo", &["mv", "-fT", "--", temp, path]).await?;
        Ok(())
    }
    .await;

    if result.is_err() {
        let _ = run_cmd("sudo", &["rm", "-f", "--", temp]).await;
    }
    result
}

/// Rebuild the Dovecot passwd-file from the database.
///
/// Format per line:
/// ```text
/// user@domain:$2b$...:5000:5000::/var/mail/vhosts/domain/user::userdb_quota_rule=*:storage=250M
/// ```
///
/// The final field holds userdb extra fields; it stays empty for mailboxes
/// with no quota.
async fn rebuild_users_file(db: &PgPool, config: &EmailConfig) -> Result<(), AppError> {
    let rows: Vec<(String, String, Option<i32>, Option<String>)> = sqlx::query_as(
        r#"
        SELECT LOWER(email), password_hash, quota_mb,
               CASE WHEN login_lock_until IS NULL OR login_lock_until > NOW() THEN login_lock END
        FROM email_accounts
        WHERE is_active = TRUE
        "#,
    )
    .fetch_all(db)
    .await?;
    let known = known_ips(db).await?;
    // Mailboxes locked for single shared addresses (services::mail_shared_ip);
    // a database without that table yet must not stop mail.
    let blocked = crate::services::mail_shared_ip::blocked_by_mailbox(db).await.unwrap_or_default();

    let mut content = String::new();
    for (email, hash, quota_mb, lock) in &rows {
        // Dovecot passdb uses scheme=CRYPT which auto-detects hash type from
        // the prefix ($2b$ = bcrypt, $6$ = SHA-512, $1$ = MD5). No {SCHEME}
        // prefix needed — just the raw hash.
        let dovecot_hash = hash
            .trim_start_matches("{BLF-CRYPT}")
            .trim_start_matches("{SHA512-CRYPT}")
            .trim_start_matches("{MD5-CRYPT}")
            .trim_start_matches("{CRYPT}")
            .to_owned();

        // Extract user and domain for explicit uid/gid/home fields
        let parts: Vec<&str> = email.splitn(2, '@').collect();
        let (user, domain) = if parts.len() == 2 {
            (parts[0], parts[1])
        } else {
            (email.as_str(), "unknown")
        };

        // Mailbox quota: the per-account limit reaches Dovecot here.
        // The trailing passwd-file field carries userdb extra
        // fields; `userdb_` is stripped by the userdb passwd-file driver, so
        // the same line serves both the passdb and the userdb lookup. A NULL
        // or non-positive quota keeps the mailbox unlimited.
        let quota_field = match quota_mb {
            Some(mb) if *mb > 0 => format!("userdb_quota_rule=*:storage={mb}M"),
            _ => String::new(),
        };

        // Login lock (services::mail_login_guard): a passdb extra field in
        // the same trailing field, space-separated.
        let extra = [
            login_nets_field(
                lock.as_deref(),
                known.get(email.as_str()).map_or(&[][..], Vec::as_slice),
                blocked.get(email.as_str()).map_or(&[][..], Vec::as_slice),
            ),
            quota_field,
        ]
        .into_iter()
        .filter(|f| !f.is_empty())
        .collect::<Vec<_>>()
        .join(" ");

        // Dovecot passwd-file format with explicit uid/gid/home
        content.push_str(&format!(
            "{email}:{dovecot_hash}:5000:5000::{}/{domain}/{user}::{extra}\n",
            config.mail_base_dir,
        ));
    }

    let path = &config.dovecot_users_file;
    write_users_file_atomically(path, &content).await
}

/// IPs each mailbox logged in from in the last 30 days (loopback excluded):
/// what a `known_ips` lock keeps allowing.
async fn known_ips(db: &PgPool) -> Result<std::collections::HashMap<String, Vec<String>>, AppError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT lower(l.email), l.ip FROM mail_logins l \
         JOIN email_accounts a ON lower(a.email) = lower(l.email) AND a.login_lock = 'known_ips' \
         WHERE l.last_seen > NOW() - INTERVAL '30 days' ORDER BY l.last_seen DESC",
    )
    .fetch_all(db)
    .await?;
    let mut map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for (email, ip) in rows {
        if ip.parse::<std::net::IpAddr>().is_ok_and(|a| !a.is_loopback()) {
            let list = map.entry(email).or_default();
            if list.len() < 200 && !list.contains(&ip) {
                list.push(ip);
            }
        }
    }
    Ok(map)
}

/// Dovecot `allow_real_nets` for a login lock (services::mail_login_guard).
/// It checks the connection's own address, so the panel's webmail (from
/// 127.0.0.2, passing the visitor's IP with IMAP ID) always works, and SMTP
/// AUTH through Postfix is checked against the client's address;
/// `known_ips` also allows the mailbox's recent login IPs.
fn allow_nets_field(lock: &str, known: &[String]) -> String {
    let mut nets = vec!["127.0.0.0/8".to_owned(), "::1".to_owned()];
    if lock == "known_ips" {
        nets.extend(known.iter().cloned());
    }
    format!("allow_real_nets={}", nets.join(","))
}

/// The login-network field of a mailbox: its lock (minus addresses it is
/// locked for), or — unlocked but locked for some shared addresses — every
/// network except those (services::mail_shared_ip). Empty: no limit.
fn login_nets_field(lock: Option<&str>, known: &[String], blocked: &[std::net::IpAddr]) -> String {
    match lock {
        Some(l) => {
            let known: Vec<String> = known
                .iter()
                .filter(|k| !k.parse::<std::net::IpAddr>().is_ok_and(|a| blocked.contains(&a.to_canonical())))
                .cloned()
                .collect();
            allow_nets_field(l, &known)
        }
        None if !blocked.is_empty() => {
            format!("allow_real_nets={}", crate::services::mail_shared_ip::nets_excluding(blocked).join(","))
        }
        None => String::new(),
    }
}

/// Reload Dovecot to pick up passwd-file changes.
pub async fn reload_dovecot() -> Result<(), AppError> {
    run_cmd("sudo", &["/bin/systemctl", "reload", "dovecot"]).await?;
    Ok(())
}

/// MiraMail grants (Solo Full) follow a mailbox change that committed — or
/// may have: a failed query or commit whose outcome is unknown calls this
/// too. The grants file is rewritten (or held when the database cannot be
/// read), in a task of its own, coalesced (one running, one owed): no
/// mailbox operation waits on it. Nothing
/// on a server that was never paired; a no-op in Community.
pub fn mailbox_grants_follow(db: &PgPool) {
    let _ = db;
}

/// Rebuild users file and reload.
pub async fn rebuild_and_reload(db: &PgPool, config: &EmailConfig) -> Result<(), AppError> {
    // MiraMail grants (Solo Full) of a mailbox that was deleted, suspended,
    // locked or got a new password follow, in a task of their own (outside
    // the rebuild lock: ordinary mailbox work never waits on MiraMail).
    mailbox_grants_follow(db);
    let _guard = DOVECOT_REBUILD_LOCK.lock().await;
    rebuild_users_file(db, config).await?;
    reload_dovecot().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{allow_nets_field, login_nets_field};

    #[test]
    fn lock_allows_loopback_and_known_ips() {
        assert_eq!(allow_nets_field("webmail_only", &["1.2.3.4".to_owned()]), "allow_real_nets=127.0.0.0/8,::1");
        assert_eq!(
            allow_nets_field("known_ips", &["1.2.3.4".to_owned(), "2001:db8::5".to_owned()]),
            "allow_real_nets=127.0.0.0/8,::1,1.2.3.4,2001:db8::5"
        );
    }

    #[test]
    fn address_locks_exclude_only_those_addresses() {
        let office: std::net::IpAddr = "192.0.2.64".parse().unwrap();
        assert_eq!(login_nets_field(None, &[], &[]), "");
        let f = login_nets_field(None, &[], &[office]);
        assert!(f.starts_with("allow_real_nets=0.0.0.0/1,"), "{f}");
        assert!(!f.contains("192.0.2.64/32") && f.contains("192.0.2.65/32") && f.ends_with("::/0"), "{f}");
        assert_eq!(
            login_nets_field(Some("known_ips"), &["192.0.2.64".to_owned(), "1.2.3.4".to_owned()], &[office]),
            "allow_real_nets=127.0.0.0/8,::1,1.2.3.4"
        );
        assert_eq!(login_nets_field(Some("webmail_only"), &[], &[office]), "allow_real_nets=127.0.0.0/8,::1");
    }
}

#[cfg(test)]
mod recorded_shapes {
    //! The real write path runs with sudo recorded; every argv it
    //! builds must be one the root helper accepts.
    #[tokio::test]
    async fn dovecot_users_write() {
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let (r, calls) = crate::sudo::record_sudo(async { super::write_users_file_atomically("/etc/dovecot/users", "a@b.la:{BLF-CRYPT}x:5000:5000::/var/mail/vhosts/b.la/a::\n").await }).await;
        assert!(r.is_ok(), "{:?}", r.err().map(|e| e.to_string()));
        crate::sudo::assert_helper_accepts_all(&calls);
    }
}
