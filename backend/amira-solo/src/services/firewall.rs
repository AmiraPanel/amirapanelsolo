//! UFW (Uncomplicated Firewall) management service.
//!
//! Wraps `sudo /usr/sbin/ufw` commands to query and manage firewall rules.
//! All commands use argument arrays (never shell strings) to prevent injection.

use std::sync::LazyLock;

use crate::error::AppError;
use crate::models::security::{FirewallRule, FirewallStatus};
use tokio::process::Command;

/// Absolute path to the ufw binary.
const UFW_BIN: &str = "/usr/sbin/ufw";

/// Maximum comment length.
const MAX_COMMENT_LEN: usize = 255;

// ---------------------------------------------------------------------------
// Compiled regexes (H5 — LazyLock avoids per-call compilation and unwrap panics)
// ---------------------------------------------------------------------------

static IP_RE: LazyLock<regex_lite::Regex> = LazyLock::new(|| {
    // '%' is not among the allowed characters.
    regex_lite::Regex::new(r"^[a-fA-F0-9.:/]+$").expect("IP validation regex must compile")
});

static PORT_RE: LazyLock<regex_lite::Regex> = LazyLock::new(|| {
    regex_lite::Regex::new(r"^[0-9,:]+(/(?:tcp|udp))?$")
        .expect("port validation regex must compile")
});

static RULE_RE: LazyLock<regex_lite::Regex> = LazyLock::new(|| {
    // Use (.+?) with \s{2,} boundary to capture IPv6 (v6) suffixes,
    // and support IN/OUT/FWD directions.
    regex_lite::Regex::new(
        r"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)\s+(?:IN|OUT|FWD)\s+(.+?)(?:\s+#\s*(.+))?$",
    )
    .expect("UFW rule regex must compile")
});

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Validate an IPv4, IPv6, or CIDR address.
///
/// Only hex digits, dots, colons, and slashes are permitted. Shell
/// metacharacters, whitespace, and `%` are rejected.
pub fn validate_ip(ip: &str) -> Result<(), AppError> {
    if ip.is_empty() {
        return Err(AppError::Validation(
            "IP address cannot be empty".to_owned(),
        ));
    }

    if !IP_RE.is_match(ip) {
        return Err(AppError::Validation(format!(
            "IP address '{ip}' contains invalid characters"
        )));
    }

    // If there is a CIDR slash, validate the prefix length is numeric.
    if let Some((_addr, prefix)) = ip.rsplit_once('/') {
        if prefix.parse::<u8>().is_err() {
            return Err(AppError::Validation(format!(
                "invalid CIDR prefix in '{ip}'"
            )));
        }
    }

    Ok(())
}

/// Validate a port specification.
///
/// Accepted formats: `80`, `443/tcp`, `53/udp`, `8000:9000/tcp`, `80,443/tcp`.
/// Also validates that port numbers are in the 1-65535 range.
pub fn validate_port(port: &str) -> Result<(), AppError> {
    if port.is_empty() {
        return Err(AppError::Validation("Port cannot be empty".to_owned()));
    }

    if !PORT_RE.is_match(port) {
        return Err(AppError::Validation(format!(
            "Port '{port}' has invalid format; expected e.g. '80', '443/tcp', '8000:9000/tcp'"
        )));
    }

    // Explicit protocol allowlist. The regex already restricts this, but the
    // value is spliced into the ufw argv as a bare `proto <p>` token, so it
    // gets a second, independent check.
    if let Some((_, proto)) = port.split_once('/') {
        if !matches!(proto, "tcp" | "udp") {
            return Err(AppError::Validation(format!(
                "Protocol '{proto}' is not supported; use 'tcp' or 'udp'"
            )));
        }
    }

    // Validate actual port numbers are in the valid range.
    let port_part = port.split('/').next().unwrap_or(port);
    for segment in port_part.split(',') {
        if segment.is_empty() {
            return Err(AppError::Validation(
                "empty port segment in comma-separated list".to_owned(),
            ));
        }
        for p in segment.split(':') {
            if p.is_empty() {
                return Err(AppError::Validation(
                    "empty port in range specification".to_owned(),
                ));
            }
            let num: u16 = p.parse().map_err(|_| {
                AppError::Validation(format!(
                    "port number '{p}' is out of range (must be 1-65535)"
                ))
            })?;
            if num == 0 {
                return Err(AppError::Validation("port 0 is not valid".to_owned()));
            }
        }
    }

    Ok(())
}

/// Split a validated port specification into ufw's `port …` / `proto …` parts.
///
/// `ufw` accepts the compact `65500/tcp` form **only** in the short
/// `ufw allow 65500/tcp` syntax. In the full syntax used for
/// `from <ip> to any port …` it insists on a bare port list plus a separate
/// `proto <p>` — `to any port 65500/tcp` is rejected with `Bad port '65500/tcp'`
/// and the rule never gets added. `models::security` documents `"22/tcp"` and
/// `"80,443/tcp"` as accepted input, so the split has to happen here.
///
/// Returns `(port_list, Some(proto))` or `(port_list, None)`. Assumes
/// [`validate_port`] has already run.
fn split_port_proto(port: &str) -> (&str, Option<&str>) {
    match port.split_once('/') {
        Some((ports, proto)) => (ports, Some(proto)),
        None => (port, None),
    }
}

/// Sanitise a comment string by removing single quotes and trimming whitespace.
/// Caps length at 255 characters.
fn sanitize_comment(comment: &str) -> String {
    // No quote, no control character, and no leading `-` (ufw would
    // read it as an option; the root helper refuses that shape).
    let cleaned: String = comment.chars().filter(|c| *c != '\'' && !c.is_control()).collect();
    let cleaned = cleaned.trim().trim_start_matches(['-', ' ']).trim();
    // By characters: a byte slice could cut a multi-byte character (panic).
    cleaned.chars().take(MAX_COMMENT_LEN).collect::<String>().trim_end().to_owned()
}

#[cfg(test)]
mod comment_tests {
    #[test]
    fn comments_never_start_with_a_dash_or_hold_control_characters() {
        assert_eq!(super::sanitize_comment("--rootdir=/tmp"), "rootdir=/tmp");
        assert_eq!(super::sanitize_comment("- ban\nme"), "banme");
        assert_eq!(super::sanitize_comment(&"ລ".repeat(300)).chars().count(), 255);
    }
}

// ---------------------------------------------------------------------------
// Command runner
// ---------------------------------------------------------------------------

/// Execute `sudo /usr/sbin/ufw <args>` and return stdout on success.
async fn run_ufw(args: &[&str]) -> Result<String, AppError> {
    let output = crate::sudo::Sudo::new()
        .arg(UFW_BIN)
        .args(args)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute ufw: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(AppError::SystemCommand(format!(
            "ufw exited with {}: {stderr}",
            output.status
        )))
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Build the `ufw` argv for an IP-scoped allow/deny rule.
///
/// Split out from [`ip_rule`] so the exact argument shape is unit-testable —
/// a wrong argv is otherwise something no test can see.
fn build_ip_rule_args(
    action: &str,
    ip: &str,
    port: Option<&str>,
    comment: Option<&str>,
) -> Result<Vec<String>, AppError> {
    validate_ip(ip)?;
    if let Some(p) = port {
        validate_port(p)?;
    }

    // Deny/reject rules must be evaluated BEFORE the installer's allow rules
    // (ufw is first-match). Appending them after `allow 22/80/443/...` means
    // they never fire for any allowed port — the ban silently does nothing.
    // `prepend`, not `insert 1`: position 1 is an IPv4 rule, so ufw refused
    // to insert an IPv6 deny there ("Invalid position") and IPv6 bans failed.
    let mut args: Vec<String> = if action == "deny" || action == "reject" {
        vec!["prepend".to_owned(), action.to_owned()]
    } else {
        vec![action.to_owned()]
    };
    args.push("from".to_owned());
    args.push(ip.to_owned());

    // `to any port <list> [proto <p>]` — never `to any port <list>/<proto>`,
    // which ufw rejects outright ("Bad port '65500/tcp'").
    if let Some(p) = port {
        let (ports, proto) = split_port_proto(p);
        args.push("to".to_owned());
        args.push("any".to_owned());
        args.push("port".to_owned());
        args.push(ports.to_owned());
        if let Some(proto) = proto {
            args.push("proto".to_owned());
            args.push(proto.to_owned());
        }
    }

    if let Some(c) = comment {
        let sanitized = sanitize_comment(c);
        if !sanitized.is_empty() {
            args.push("comment".to_owned());
            args.push(sanitized);
        }
    }

    Ok(args)
}

/// Add an allow/deny rule for a specific IP, optionally restricted to a port.
async fn ip_rule(
    action: &str,
    ip: &str,
    port: Option<&str>,
    comment: Option<&str>,
) -> Result<(), AppError> {
    let args = build_ip_rule_args(action, ip, port, comment)?;
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_ufw(&refs).await?;
    Ok(())
}

/// Add an allow/deny rule for a port from anywhere.
async fn port_rule(action: &str, port: &str, comment: Option<&str>) -> Result<(), AppError> {
    validate_port(port)?;

    let mut args: Vec<&str> = vec![action, port];

    let sanitized;
    if let Some(c) = comment {
        sanitized = sanitize_comment(c);
        if !sanitized.is_empty() {
            args.push("comment");
            args.push(&sanitized);
        }
    }

    run_ufw(&args).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Query the current UFW status and numbered rule list.
///
/// Parses `sudo ufw status numbered` output, including IPv6 `(v6)` rules.
pub async fn get_status() -> Result<FirewallStatus, AppError> {
    let stdout = run_ufw(&["status", "numbered"]).await?;

    let status_line = stdout
        .lines()
        .find(|l| l.starts_with("Status:"))
        .unwrap_or("Status: inactive");

    if status_line.contains("inactive") {
        return Ok(FirewallStatus {
            active: false,
            rules: Vec::new(),
        });
    }

    let mut rules = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(caps) = RULE_RE.captures(trimmed) {
            let number = caps.get(1).unwrap().as_str().parse::<i32>().unwrap_or(0);
            let ipv6 = trimmed.contains("(v6)");
            // Strip (v6) suffix for cleaner display.
            let to = caps
                .get(2)
                .unwrap()
                .as_str()
                .replace(" (v6)", "")
                .trim()
                .to_owned();
            let action = caps.get(3).unwrap().as_str().to_owned();
            let from = caps
                .get(4)
                .unwrap()
                .as_str()
                .replace(" (v6)", "")
                .trim()
                .to_owned();
            let comment = caps.get(5).map(|m| m.as_str().trim().to_owned());

            rules.push(FirewallRule {
                number,
                to,
                action,
                from,
                comment,
                ipv6,
            });
        }
    }

    Ok(FirewallStatus {
        active: true,
        rules,
    })
}

/// Allow traffic from an IP, optionally restricted to a specific port.
pub async fn allow_ip(ip: &str, port: Option<&str>, comment: Option<&str>) -> Result<(), AppError> {
    ip_rule("allow", ip, port, comment).await
}

/// Deny traffic from an IP, optionally restricted to a specific port.
pub async fn deny_ip(ip: &str, port: Option<&str>, comment: Option<&str>) -> Result<(), AppError> {
    ip_rule("deny", ip, port, comment).await
}

/// Enable UFW firewall.
pub async fn enable() -> Result<(), AppError> {
    run_ufw(&["--force", "enable"]).await?;
    Ok(())
}

/// Disable UFW firewall.
pub async fn disable() -> Result<(), AppError> {
    run_ufw(&["disable"]).await?;
    Ok(())
}

/// Delete a firewall rule by its numbered position.
///
/// Refuses to delete SSH (port 22) allow rules to prevent lockout.
pub async fn delete_rule(rule_number: i32) -> Result<(), AppError> {
    if rule_number < 1 {
        return Err(AppError::Validation(
            "Rule number must be greater than zero".to_owned(),
        ));
    }

    // Guard: prevent deletion of SSH allow rules to avoid lockout.
    let status = get_status().await?;
    // A rule number that does not exist is a 404, not a ufw failure.
    let Some(rule) = status.rules.iter().find(|r| r.number == rule_number) else {
        return Err(AppError::NotFoundMsg(format!("There is no firewall rule number {rule_number}")));
    };
    if rule.to.contains("22") && rule.action.to_lowercase().contains("allow") {
        return Err(AppError::BadRequest(
            "Cannot delete SSH (port 22) allow rule via API. Remove manually via console.".into(),
        ));
    }

    let num_str = rule_number.to_string();
    run_ufw(&["--force", "delete", &num_str]).await?;
    Ok(())
}

/// Allow traffic on a port from anywhere.
pub async fn allow_port(port: &str, comment: Option<&str>) -> Result<(), AppError> {
    port_rule("allow", port, comment).await
}

/// Deny traffic on a port from anywhere.
pub async fn deny_port(port: &str, comment: Option<&str>) -> Result<(), AppError> {
    port_rule("deny", port, comment).await
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── `to any port <p>/<proto>` is rejected by ufw ────────────────────

    #[test]
    fn port_proto_is_split_for_the_full_ufw_syntax() {
        assert_eq!(split_port_proto("65500/tcp"), ("65500", Some("tcp")));
        assert_eq!(split_port_proto("80,443/tcp"), ("80,443", Some("tcp")));
        assert_eq!(split_port_proto("8000:9000/udp"), ("8000:9000", Some("udp")));
        assert_eq!(split_port_proto("65500"), ("65500", None));
    }

    #[test]
    fn ip_rule_emits_proto_as_its_own_token() {
        let args =
            build_ip_rule_args("allow", "203.0.113.7/32", Some("65500/tcp"), None).unwrap();
        assert_eq!(
            args,
            vec!["allow", "from", "203.0.113.7/32", "to", "any", "port", "65500", "proto", "tcp"]
        );
        // The compact form must never reach ufw: it answers `Bad port`.
        assert!(!args.iter().any(|a| a.contains('/') && a.contains("tcp")));
    }

    #[test]
    fn ip_rule_supports_comma_lists_and_ranges() {
        let args = build_ip_rule_args("allow", "10.0.0.1", Some("80,443/tcp"), None).unwrap();
        assert_eq!(args[5], "port");
        assert_eq!(args[6], "80,443");
        assert_eq!(args[7..], ["proto", "tcp"]);

        let args = build_ip_rule_args("allow", "10.0.0.1", Some("8000:9000/udp"), None).unwrap();
        assert_eq!(args[6], "8000:9000");
        assert_eq!(args[7..], ["proto", "udp"]);
    }

    #[test]
    fn bare_port_still_works_and_emits_no_proto() {
        let args = build_ip_rule_args("allow", "10.0.0.1", Some("65500"), None).unwrap();
        assert_eq!(
            args,
            vec!["allow", "from", "10.0.0.1", "to", "any", "port", "65500"]
        );
        assert!(!args.iter().any(|a| a == "proto"));
    }

    #[test]
    fn deny_rules_are_still_inserted_first() {
        let args = build_ip_rule_args("deny", "10.0.0.1", Some("22/tcp"), Some("ban")).unwrap();
        assert_eq!(args[..2], ["prepend", "deny"]);
        let v6 = build_ip_rule_args("deny", "2001:db8::7", None, None).unwrap();
        assert_eq!(v6[..4], ["prepend", "deny", "from", "2001:db8::7"]);
        assert_eq!(args[args.len() - 2..], ["comment", "ban"]);
    }

    #[test]
    fn portless_rule_omits_the_port_clause() {
        let args = build_ip_rule_args("allow", "10.0.0.1", None, None).unwrap();
        assert_eq!(args, vec!["allow", "from", "10.0.0.1"]);
    }

    #[test]
    fn invalid_ports_and_protocols_are_rejected() {
        assert!(validate_port("65536").is_err());
        assert!(validate_port("0").is_err());
        assert!(validate_port("80/sctp").is_err());
        assert!(validate_port("80/TCP").is_err());
        assert!(validate_port("80;id").is_err());
        assert!(build_ip_rule_args("allow", "10.0.0.1", Some("70000/tcp"), None).is_err());
        assert!(validate_port("65535/udp").is_ok());
        assert!(validate_port("1").is_ok());
    }

    #[test]
    fn valid_ipv4_accepted() {
        assert!(validate_ip("192.168.1.1").is_ok());
        assert!(validate_ip("10.0.0.0/8").is_ok());
        assert!(validate_ip("255.255.255.255").is_ok());
    }

    #[test]
    fn valid_ipv6_accepted() {
        assert!(validate_ip("2001:db8::1").is_ok());
        assert!(validate_ip("::1").is_ok());
        assert!(validate_ip("fe80::1").is_ok());
        assert!(validate_ip("2001:db8::/32").is_ok());
    }

    #[test]
    fn empty_ip_rejected() {
        assert!(validate_ip("").is_err());
    }

    #[test]
    fn percent_in_ip_rejected() {
        assert!(validate_ip("fe80::1%eth0").is_err());
    }

    #[test]
    fn shell_metacharacters_in_ip_rejected() {
        assert!(validate_ip("1.2.3.4; rm -rf /").is_err());
        assert!(validate_ip("$(whoami)").is_err());
        assert!(validate_ip("1.2.3.4|cat").is_err());
    }

    #[test]
    fn invalid_cidr_prefix_rejected() {
        assert!(validate_ip("10.0.0.0/abc").is_err());
    }

    #[test]
    fn valid_ports_accepted() {
        assert!(validate_port("80").is_ok());
        assert!(validate_port("443/tcp").is_ok());
        assert!(validate_port("53/udp").is_ok());
        assert!(validate_port("8000:9000/tcp").is_ok());
        assert!(validate_port("80,443/tcp").is_ok());
    }

    #[test]
    fn empty_port_rejected() {
        assert!(validate_port("").is_err());
    }

    #[test]
    fn invalid_port_format_rejected() {
        assert!(validate_port("abc").is_err());
        assert!(validate_port("80/http").is_err());
        assert!(validate_port("80;echo").is_err());
    }

    #[test]
    fn port_out_of_range_rejected() {
        assert!(validate_port("99999").is_err());
        assert!(validate_port("0").is_err());
    }

    #[test]
    fn sanitize_removes_single_quotes() {
        assert_eq!(sanitize_comment("it's a test"), "its a test");
    }

    #[test]
    fn sanitize_trims_whitespace() {
        assert_eq!(sanitize_comment("  hello  "), "hello");
    }

    #[test]
    fn sanitize_caps_length() {
        let long = "a".repeat(300);
        assert_eq!(sanitize_comment(&long).len(), MAX_COMMENT_LEN);
    }
}
