//! Fail2ban management service.
//!
//! Wraps `sudo /usr/bin/fail2ban-client` commands to query jail status, list
//! banned IPs, and unban addresses.  All commands use argument arrays (never
//! shell strings) to prevent command injection.

use crate::error::AppError;
use crate::models::security::{Fail2banJail, Fail2banStatus};
use tokio::process::Command;

/// Absolute path to the fail2ban-client binary.
const F2B_BIN: &str = "/usr/bin/fail2ban-client";

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Validate a jail name.
///
/// Only ASCII letters, digits, underscores, and hyphens are permitted.
/// This prevents any shell metacharacter injection through the jail argument.
fn validate_jail_name(jail: &str) -> Result<(), AppError> {
    if jail.is_empty() {
        return Err(AppError::Validation("jail name cannot be empty".to_owned()));
    }

    if !jail
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(AppError::Validation(format!(
            "jail name '{jail}' contains invalid characters; \
             only [a-zA-Z0-9_-] are allowed"
        )));
    }

    Ok(())
}

/// Validate an IP address string using real IP address parsing.
///
/// Accepts IPv4, IPv6, and CIDR notation.  Uses `std::net::IpAddr` for
/// semantic validation rather than just character-set checks.
fn validate_ip(ip: &str) -> Result<(), AppError> {
    if ip.is_empty() {
        return Err(AppError::Validation(
            "IP address cannot be empty".to_owned(),
        ));
    }

    // Length limit to prevent abuse.
    if ip.len() > 50 {
        return Err(AppError::Validation("IP address is too long".to_owned()));
    }

    // CIDR notation: validate the IP part and the prefix length.
    if let Some((addr_part, prefix_part)) = ip.split_once('/') {
        let addr: std::net::IpAddr = addr_part.parse().map_err(|_| {
            AppError::Validation(format!("'{ip}' is not a valid IP address or CIDR range"))
        })?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| AppError::Validation(format!("'{ip}' has an invalid CIDR prefix")))?;
        let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            return Err(AppError::Validation(format!(
                "CIDR prefix /{prefix} exceeds maximum /{max_prefix}"
            )));
        }
    } else {
        let _addr: std::net::IpAddr = ip
            .parse()
            .map_err(|_| AppError::Validation(format!("'{ip}' is not a valid IP address")))?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Command runner
// ---------------------------------------------------------------------------

/// Execute `sudo /usr/bin/fail2ban-client <args>` and return stdout on success.
///
/// On failure the stderr output is wrapped in [`AppError::SystemCommand`].
async fn run_f2b(args: &[&str]) -> Result<String, AppError> {
    let output = crate::sudo::Sudo::new()
        .arg(F2B_BIN)
        .args(args)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute fail2ban-client: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(AppError::SystemCommand(format!(
            "fail2ban-client exited with {}: {stderr}",
            output.status
        )))
    }
}

/// What a jail the installers set up protects against, in plain words.
pub fn jail_description(name: &str) -> Option<&'static str> {
    Some(match name {
        "sshd" => "Password guessing on SSH logins",
        "postfix-sasl" => "Password guessing on mail logins for sending (SMTP AUTH)",
        "dovecot" => "Password guessing on mailbox logins (IMAP, POP3, ManageSieve)",
        "amira-webmail" => "Password guessing on the webmail login page",
        "proftpd" => "Password guessing on FTP logins",
        "amira-postfix-relay" => {
            "Machines that try to send spam through this server (they ask it to pass mail on to outside \
             addresses and are refused: \"Relay access denied\")"
        }
        "recidive" => "Addresses banned again and again by the other jails",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

/// Parse the jail list from `fail2ban-client status` output.
///
/// Expected format:
/// ```text
/// Status
/// |- Number of jail:      3
/// `- Jail list:   sshd, postfix, dovecot
/// ```
///
/// Returns a `Vec` of jail name strings.
fn parse_jail_list(stdout: &str) -> Vec<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();

        // The jail list line starts with "`- Jail list:" (tree-drawing prefix).
        if let Some(rest) = trimmed.strip_prefix("`- Jail list:") {
            return rest
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }

    Vec::new()
}

/// Parse a single jail's detail output from `fail2ban-client status <jail>`.
///
/// Expected format (relevant lines):
/// ```text
/// |- Currently banned: 2
/// |- Total banned:     5
/// `- Banned IP list:   1.2.3.4 5.6.7.8
/// ```
fn parse_jail_detail(name: &str, stdout: &str) -> Fail2banJail {
    let mut currently_banned: i32 = 0;
    let mut total_banned: i32 = 0;
    let mut banned_ips: Vec<String> = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim();

        if let Some(rest) = trimmed.strip_prefix("|- Currently banned:") {
            currently_banned = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = trimmed.strip_prefix("|- Total banned:") {
            total_banned = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = trimmed.strip_prefix("`- Banned IP list:") {
            banned_ips = rest.split_whitespace().map(|s| s.to_owned()).collect();
        }
    }

    Fail2banJail {
        name: name.to_owned(),
        description: jail_description(name),
        currently_banned,
        total_banned,
        banned_ips,
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Retrieve the full Fail2ban status across all configured jails.
///
/// First runs `fail2ban-client status` to discover jail names, then queries
/// each jail individually with `fail2ban-client status <jail>` to collect
/// ban counts and banned IP lists.
pub async fn get_status() -> Result<Fail2banStatus, AppError> {
    let stdout = run_f2b(&["status"]).await?;
    let jail_names = parse_jail_list(&stdout);

    let mut jails = Vec::with_capacity(jail_names.len());

    for name in &jail_names {
        // Validate jail names from parsed output as defense-in-depth.
        if let Err(e) = validate_jail_name(name) {
            tracing::warn!(
                jail = name,
                error = %e,
                "skipping jail with invalid name parsed from fail2ban output"
            );
            continue;
        }
        let detail_stdout = run_f2b(&["status", name]).await?;
        jails.push(parse_jail_detail(name, &detail_stdout));
    }

    Ok(Fail2banStatus { jails })
}

/// Ban `ip` in `jail` now (`sudo fail2ban-client set <jail> banip <ip>`):
/// services::mail_shared_ip, when a trusted shared address starts guessing
/// passwords of several mailboxes. Validated like [`unban_ip`].
pub async fn ban_ip(jail: &str, ip: &str) -> Result<(), AppError> {
    validate_jail_name(jail)?;
    validate_ip(ip)?;

    run_f2b(&["set", jail, "banip", ip]).await?;
    Ok(())
}

/// Unban an IP address from a specific Fail2ban jail.
///
/// Runs `sudo fail2ban-client set <jail> unbanip <ip>`.
///
/// Both `jail` and `ip` are validated before being passed to the command to
/// prevent injection of shell metacharacters.
pub async fn unban_ip(jail: &str, ip: &str) -> Result<(), AppError> {
    validate_jail_name(jail)?;
    validate_ip(ip)?;

    run_f2b(&["set", jail, "unbanip", ip]).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Never-ban list (services::fail2ban_whitelist)
// ---------------------------------------------------------------------------

/// Validate an address or CIDR range for the never-ban list.
pub fn check_ip(ip: &str) -> Result<(), AppError> {
    validate_ip(ip)
}

/// Names of the running jails (validated).
pub async fn jail_names() -> Result<Vec<String>, AppError> {
    let stdout = run_f2b(&["status"]).await?;
    Ok(parse_jail_list(&stdout)
        .into_iter()
        .filter(|j| validate_jail_name(j).is_ok())
        .collect())
}

/// The addresses a running jail never bans (`get <jail> ignoreip`).
pub async fn ignored_ips(jail: &str) -> Result<Vec<String>, AppError> {
    validate_jail_name(jail)?;
    let stdout = run_f2b(&["get", jail, "ignoreip"]).await?;
    Ok(parse_ignoreip_list(&stdout))
}

/// `set <jail> addignoreip <ip>` / `delignoreip` (runtime; the whitelist
/// service re-applies its list after every fail2ban restart).
pub async fn set_ignored(jail: &str, ip: &str, ignored: bool) -> Result<(), AppError> {
    validate_jail_name(jail)?;
    validate_ip(ip)?;
    let verb = if ignored { "addignoreip" } else { "delignoreip" };
    run_f2b(&["set", jail, verb, ip]).await?;
    Ok(())
}

/// Parse `fail2ban-client get <jail> ignoreip`:
/// ```text
/// These IP addresses/networks are ignored:
/// |- 127.0.0.0/8
/// `- ::1
/// ```
/// ("No IP address/network is ignored" when empty).
#[must_use]
pub fn parse_ignoreip_list(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            t.strip_prefix("|-")
                .or_else(|| t.strip_prefix("`-"))
                .map(|rest| rest.trim().to_owned())
        })
        .filter(|s| !s.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- validation ---------------------------------------------------------

    #[test]
    fn valid_jail_names_accepted() {
        assert!(validate_jail_name("sshd").is_ok());
        assert!(validate_jail_name("postfix-sasl").is_ok());
        assert!(validate_jail_name("my_jail_01").is_ok());
    }

    #[test]
    fn panel_jails_have_plain_descriptions() {
        assert!(validate_jail_name("amira-postfix-relay").is_ok());
        let d = jail_description("amira-postfix-relay").unwrap();
        assert!(d.starts_with("Machines that try to send spam through this server"));
        let jail = parse_jail_detail("amira-postfix-relay", "|- Currently banned:\t2\n");
        assert_eq!(jail.description, Some(d));
        assert_eq!(jail.currently_banned, 2);
        assert!(jail_description("custom-jail").is_none());
    }

    #[test]
    fn invalid_jail_names_rejected() {
        assert!(validate_jail_name("").is_err());
        assert!(validate_jail_name("sshd; rm -rf /").is_err());
        assert!(validate_jail_name("jail$(cmd)").is_err());
        assert!(validate_jail_name("jail name").is_err());
    }

    #[test]
    fn valid_ips_accepted() {
        assert!(validate_ip("192.168.1.1").is_ok());
        assert!(validate_ip("10.0.0.0/8").is_ok());
        assert!(validate_ip("2001:db8::1").is_ok());
        assert!(validate_ip("::1").is_ok());
    }

    #[test]
    fn invalid_ips_rejected() {
        assert!(validate_ip("").is_err());
        assert!(validate_ip("1.2.3.4; echo pwned").is_err());
        assert!(validate_ip("1.2.3.4|cat /etc/passwd").is_err());
        assert!(validate_ip("$(whoami)").is_err());
    }

    // -- parsers ------------------------------------------------------------

    #[test]
    fn parse_jail_list_typical() {
        let output = "\
Status
|- Number of jail:\t3
`- Jail list:\tsshd, postfix, dovecot
";
        let jails = parse_jail_list(output);
        assert_eq!(jails, vec!["sshd", "postfix", "dovecot"]);
    }

    #[test]
    fn parse_jail_list_single() {
        let output = "\
Status
|- Number of jail:\t1
`- Jail list:\tsshd
";
        let jails = parse_jail_list(output);
        assert_eq!(jails, vec!["sshd"]);
    }

    #[test]
    fn parse_jail_list_empty() {
        let output = "\
Status
|- Number of jail:\t0
`- Jail list:\t
";
        let jails = parse_jail_list(output);
        assert!(jails.is_empty());
    }

    #[test]
    fn parse_jail_detail_with_bans() {
        let output = "\
Status for the jail: sshd
|- Filter
|  |- Currently failed:\t0
|  |- Total failed:\t12
|  `- File list:\t/var/log/auth.log
`- Actions
   |- Currently banned:\t2
   |- Total banned:\t5
   `- Banned IP list:\t1.2.3.4 5.6.7.8
";
        let jail = parse_jail_detail("sshd", output);
        assert_eq!(jail.name, "sshd");
        assert_eq!(jail.currently_banned, 2);
        assert_eq!(jail.total_banned, 5);
        assert_eq!(jail.banned_ips, vec!["1.2.3.4", "5.6.7.8"]);
    }

    #[test]
    fn parse_jail_detail_no_bans() {
        let output = "\
Status for the jail: postfix
|- Filter
|  |- Currently failed:\t0
|  |- Total failed:\t0
|  `- File list:\t/var/log/mail.log
`- Actions
   |- Currently banned:\t0
   |- Total banned:\t0
   `- Banned IP list:\t
";
        let jail = parse_jail_detail("postfix", output);
        assert_eq!(jail.name, "postfix");
        assert_eq!(jail.currently_banned, 0);
        assert_eq!(jail.total_banned, 0);
        assert!(jail.banned_ips.is_empty());
    }
}
