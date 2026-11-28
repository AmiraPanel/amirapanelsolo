//! Email troubleshooting service.
//!
//! Runs a sequence of diagnostic checks for a given email address, covering
//! format validation, panel database records, DNS records, Postfix/Dovecot
//! configuration, maildir presence, DKIM/SPF status, and recent log entries.
//! Each check produces a [`CheckResult`] with a pass/warn/fail status; the
//! aggregate determines the [`TroubleshootResult::overall_status`].

use std::sync::LazyLock;

use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::process::Command;

use uuid::Uuid;

use crate::error::AppError;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Pre-compiled email validation regex.
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$").expect("valid email regex")
});

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

/// Incoming troubleshoot request payload.
#[derive(Debug, Deserialize)]
pub struct TroubleshootRequest {
    pub email: String,
}

/// Full result returned to the caller.
#[derive(Debug, Serialize)]
pub struct TroubleshootResult {
    pub email: String,
    pub checks: Vec<CheckResult>,
    pub overall_status: String,
}

/// A single diagnostic check outcome.
#[derive(Debug, Serialize, Clone)]
pub struct CheckResult {
    pub name: String,
    pub status: String,
    pub detail: String,
}

// ---------------------------------------------------------------------------
// Helper constructors
// ---------------------------------------------------------------------------

impl CheckResult {
    fn pass(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "pass".to_owned(),
            detail: detail.into(),
        }
    }

    fn warn(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "warn".to_owned(),
            detail: detail.into(),
        }
    }

    fn fail(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: "fail".to_owned(),
            detail: detail.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Run all diagnostic checks for the given email address.
///
/// The function validates input, then runs each check sequentially. Individual
/// command failures are caught and reported as warnings rather than aborting
/// the entire troubleshoot run.
pub async fn troubleshoot(
    db: &PgPool,
    req: &TroubleshootRequest,
) -> Result<TroubleshootResult, AppError> {
    let email = req.email.trim();

    // Basic structural validation before anything else.
    if !email.contains('@') {
        return Err(AppError::Validation(
            "Invalid email: must contain @".to_owned(),
        ));
    }

    let (local_part, domain) = email
        .rsplit_once('@')
        .ok_or_else(|| AppError::Validation("Invalid email format".to_owned()))?;

    if local_part.is_empty() || domain.is_empty() {
        return Err(AppError::Validation(
            "Invalid email: local part and domain must be non-empty".to_owned(),
        ));
    }

    // --- Check 1: full regex validation (also serves as sanitisation gate) ---
    let mut checks = Vec::with_capacity(11);
    let format_ok = EMAIL_RE.is_match(email);

    if format_ok {
        checks.push(CheckResult::pass("Email Format", "Valid email format"));
    } else {
        checks.push(CheckResult::fail(
            "Email Format",
            "Email does not match expected format",
        ));

        // Do NOT run shell commands with an email that fails the regex.
        return Ok(TroubleshootResult {
            email: email.to_owned(),
            checks,
            overall_status: "fail".to_owned(),
        });
    }

    // After this point the email is regex-validated and safe for command args.

    // --- Check 2: domain exists in panel ---
    checks.push(check_domain_in_panel(db, domain).await);

    // --- Check 3: email account exists ---
    checks.push(check_email_account(db, email).await);

    // --- Check 4: MX record ---
    checks.push(check_mx_record(domain).await);

    // --- Check 5: Postfix virtual mailbox ---
    checks.push(check_postfix_virtual_mailbox(email).await);

    // --- Check 6: Postfix virtual domains ---
    checks.push(check_postfix_virtual_domains(domain).await);

    // --- Check 7: Dovecot users ---
    checks.push(check_dovecot_users(email).await);

    // --- Check 8: maildir exists ---
    checks.push(check_maildir_exists(domain, local_part).await);

    // --- Check 9: DKIM ---
    checks.push(check_dkim(db, domain).await);

    // --- Check 10: SPF record ---
    checks.push(check_spf_record(domain).await);

    // --- Check 11: recent logs ---
    checks.push(check_recent_logs(email).await);

    // --- Aggregate overall status ---
    let overall_status = if checks.iter().any(|c| c.status == "fail") {
        "fail"
    } else if checks.iter().any(|c| c.status == "warn") {
        "warn"
    } else {
        "pass"
    };

    Ok(TroubleshootResult {
        email: email.to_owned(),
        checks,
        overall_status: overall_status.to_owned(),
    })
}

// ---------------------------------------------------------------------------
// Individual checks
// ---------------------------------------------------------------------------

/// Check 2 -- domain row in `domains` table.
async fn check_domain_in_panel(db: &PgPool, domain: &str) -> CheckResult {
    match sqlx::query_scalar::<_, Uuid>("SELECT id FROM domains WHERE domain = $1")
        .bind(domain)
        .fetch_optional(db)
        .await
    {
        Ok(Some(_)) => CheckResult::pass(
            "Domain in Panel",
            format!("Domain '{domain}' found in panel"),
        ),
        Ok(None) => CheckResult::fail(
            "Domain in Panel",
            format!("Domain '{domain}' not found in panel"),
        ),
        Err(e) => CheckResult::warn("Domain in Panel", format!("DB query failed: {e}")),
    }
}

/// Check 3 -- email account row in `email_accounts` table.
///
/// Attempts to read the `is_active` column first. If the column does not exist
/// (the query fails), falls back to a simpler existence check.
async fn check_email_account(db: &PgPool, email: &str) -> CheckResult {
    #[derive(sqlx::FromRow)]
    struct AccountRow {
        #[allow(dead_code)]
        id: Uuid,
        is_active: bool,
    }

    let result = sqlx::query_as::<_, AccountRow>(
        "SELECT id, is_active FROM email_accounts WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(db)
    .await;

    match result {
        Ok(Some(row)) => {
            if row.is_active {
                CheckResult::pass(
                    "Email Account Exists",
                    format!("Account '{email}' exists and is active"),
                )
            } else {
                CheckResult::warn(
                    "Email Account Exists",
                    format!("Account '{email}' exists but is inactive"),
                )
            }
        }
        Ok(None) => CheckResult::fail(
            "Email Account Exists",
            format!("No email account found for '{email}'"),
        ),
        Err(_) => {
            // Fallback: column might not exist yet.
            match sqlx::query_scalar::<_, Uuid>("SELECT id FROM email_accounts WHERE email = $1")
                .bind(email)
                .fetch_optional(db)
                .await
            {
                Ok(Some(_)) => {
                    CheckResult::pass("Email Account Exists", format!("Account '{email}' exists"))
                }
                Ok(None) => CheckResult::fail(
                    "Email Account Exists",
                    format!("No email account found for '{email}'"),
                ),
                Err(e) => {
                    CheckResult::warn("Email Account Exists", format!("DB query failed: {e}"))
                }
            }
        }
    }
}

/// Check 4 -- MX DNS record via `dig`.
async fn check_mx_record(domain: &str) -> CheckResult {
    match Command::new("dig")
        .args(["+short", "MX", domain])
        .output()
        .await
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if stdout.trim().is_empty() {
                CheckResult::fail("MX Record", format!("No MX records found for '{domain}'"))
            } else {
                CheckResult::pass("MX Record", format!("MX records found: {}", stdout.trim()))
            }
        }
        Err(e) => CheckResult::warn("MX Record", format!("Failed to run dig: {e}")),
    }
}

/// Check 5 -- Postfix virtual mailbox map lookup.
async fn check_postfix_virtual_mailbox(email: &str) -> CheckResult {
    // The postfix map files are world-readable, so query them directly as the
    // service user. The old `sudo postmap` was refused by the hardened sudoers
    // and every lookup false-reported as missing.
    match Command::new("postmap")
        .args(["-q", email, "/etc/postfix/virtual_mailbox_maps"])
        .output()
        .await
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stdout.trim().is_empty() && !stderr.trim().is_empty() {
                CheckResult::warn(
                    "Postfix Virtual Mailbox",
                    format!("Could not query postmap: {}", stderr.trim()),
                )
            } else if stdout.trim().is_empty() {
                CheckResult::warn(
                    "Postfix Virtual Mailbox",
                    format!("No virtual mailbox mapping found for '{email}'"),
                )
            } else {
                CheckResult::pass(
                    "Postfix Virtual Mailbox",
                    format!("Mapping found: {}", stdout.trim()),
                )
            }
        }
        Err(e) => CheckResult::warn(
            "Postfix Virtual Mailbox",
            format!("Failed to query postmap: {e}"),
        ),
    }
}

/// Check 6 -- Postfix virtual domains map lookup.
async fn check_postfix_virtual_domains(domain: &str) -> CheckResult {
    match Command::new("postmap")
        .args(["-q", domain, "/etc/postfix/virtual_domains"])
        .output()
        .await
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stdout.trim().is_empty() && !stderr.trim().is_empty() {
                CheckResult::warn(
                    "Postfix Virtual Domains",
                    format!("Could not query postmap: {}", stderr.trim()),
                )
            } else if stdout.trim().is_empty() {
                CheckResult::warn(
                    "Postfix Virtual Domains",
                    format!("Domain '{domain}' not found in virtual_domains map"),
                )
            } else {
                CheckResult::pass(
                    "Postfix Virtual Domains",
                    format!("Domain '{domain}' found in virtual_domains map"),
                )
            }
        }
        Err(e) => CheckResult::warn(
            "Postfix Virtual Domains",
            format!("Failed to query postmap: {e}"),
        ),
    }
}

/// Check 7 -- Dovecot users file entry.
async fn check_dovecot_users(email: &str) -> CheckResult {
    // root:dovecot 0640 (root daemons' files are root's), read
    // through the root helper's `cat` shape for this one file.
    let read = match crate::sudo::Sudo::new().args(["cat", "--", "/etc/dovecot/users"]).output().await {
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_owned()),
        Err(e) => Err(e.to_string()),
    };
    match read {
        Ok(content) => {
            let prefix = format!("{email}:");
            if content.lines().any(|l| l.starts_with(&prefix)) {
                CheckResult::pass(
                    "Dovecot Users",
                    format!("Entry found for '{email}' in /etc/dovecot/users"),
                )
            } else {
                CheckResult::fail(
                    "Dovecot Users",
                    format!("No entry for '{email}' in /etc/dovecot/users"),
                )
            }
        }
        Err(e) => CheckResult::warn(
            "Dovecot Users",
            format!("Could not read /etc/dovecot/users: {e}"),
        ),
    }
}

/// Check 8 -- maildir directory presence.
async fn check_maildir_exists(domain: &str, local_part: &str) -> CheckResult {
    let path = format!("/var/mail/vhosts/{domain}/{local_part}");
    // The maildir tree is vmail-owned (2700), so existence must be checked via
    // sudo — with the narrowly scoped rule `/usr/bin/test -d /var/mail/vhosts/*`
    // (exit-code only, no output). `-n` keeps a missing rule an explicit error
    // instead of a hang, and sudo refusal is reported as "cannot check", never
    // as a false "not found".
    match crate::sudo::Sudo::new()
        .args(["-n", "/usr/bin/test", "-d", &path])
        .output()
        .await
    {
        Ok(output) => {
            if output.status.success() {
                CheckResult::pass("Maildir Exists", format!("Maildir found at {path}"))
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr);
                if stderr.trim().is_empty() {
                    CheckResult::warn("Maildir Exists", format!("Maildir not found at {path}"))
                } else {
                    CheckResult::warn(
                        "Maildir Exists",
                        format!(
                            "Cannot check maildir (sudo rule '/usr/bin/test -d /var/mail/vhosts/*' missing): {}",
                            stderr.trim()
                        ),
                    )
                }
            }
        }
        Err(e) => CheckResult::warn("Maildir Exists", format!("Failed to check maildir: {e}")),
    }
}

/// Check 9 -- DKIM key in the panel database.
async fn check_dkim(db: &PgPool, domain: &str) -> CheckResult {
    let query = r"
        SELECT id FROM dkim_keys
        WHERE domain_id = (SELECT id FROM domains WHERE domain = $1)
    ";
    match sqlx::query_scalar::<_, Uuid>(query)
        .bind(domain)
        .fetch_optional(db)
        .await
    {
        Ok(Some(_)) => CheckResult::pass("DKIM Status", format!("DKIM key found for '{domain}'")),
        Ok(None) => CheckResult::warn("DKIM Status", format!("No DKIM key found for '{domain}'")),
        Err(e) => CheckResult::warn("DKIM Status", format!("DB query failed: {e}")),
    }
}

/// Check 10 -- SPF TXT record via `dig`.
async fn check_spf_record(domain: &str) -> CheckResult {
    match Command::new("dig")
        .args(["+short", "TXT", domain])
        .output()
        .await
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let has_spf = stdout.lines().any(|line| line.contains("v=spf1"));
            if has_spf {
                let spf_line = stdout
                    .lines()
                    .find(|l| l.contains("v=spf1"))
                    .unwrap_or_default();
                CheckResult::pass("SPF Record", format!("SPF record found: {spf_line}"))
            } else {
                CheckResult::warn(
                    "SPF Record",
                    format!("No SPF (v=spf1) TXT record found for '{domain}'"),
                )
            }
        }
        Err(e) => CheckResult::warn("SPF Record", format!("Failed to run dig: {e}")),
    }
}

/// Check 11 -- recent syslog entries mentioning the email.
async fn check_recent_logs(email: &str) -> CheckResult {
    // Read syslog as the service user (requires membership in the `adm`
    // group — set up by the installer). The old `sudo grep` was refused by the
    // hardened sudoers and always reported "no log entries".
    match Command::new("grep")
        .args(["-F", "-m", "1000", email, "/var/log/syslog"])
        .output()
        .await
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stdout.trim().is_empty() && !stderr.trim().is_empty() {
                CheckResult::warn(
                    "Recent Logs",
                    format!(
                        "Cannot read /var/log/syslog ({}) — ensure the amira user is in the adm group",
                        stderr.trim()
                    ),
                )
            } else if stdout.trim().is_empty() {
                CheckResult::warn(
                    "Recent Logs",
                    "No recent log entries found for this email".to_owned(),
                )
            } else {
                // Return only the last 5 lines to keep the payload manageable.
                let last_lines: Vec<&str> = stdout.lines().rev().take(5).collect();
                let detail = last_lines.into_iter().rev().collect::<Vec<_>>().join("\n");
                CheckResult::pass("Recent Logs", detail)
            }
        }
        Err(e) => CheckResult::warn("Recent Logs", format!("Failed to search syslog: {e}")),
    }
}
