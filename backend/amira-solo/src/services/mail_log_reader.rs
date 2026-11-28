//! Bounded access to the recent system mail log.

use std::time::Duration;

use crate::error::AppError;

const MAX_LOG_BYTES: &str = "16777216";

/// Read at most the newest 16 MiB of syslog with a fixed command shape.
pub async fn read_recent_syslog() -> Result<String, AppError> {
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        crate::sudo::Sudo::new()
            .args([
                "--non-interactive",
                "--",
                "/usr/bin/tail",
                "-c",
                MAX_LOG_BYTES,
                "--",
                "/var/log/syslog",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| AppError::SystemCommand("Reading syslog timed out".to_owned()))?
    .map_err(|e| AppError::SystemCommand(format!("Failed to read syslog: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "Failed to read syslog: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| AppError::SystemCommand("Syslog contains invalid UTF-8".to_owned()))
}

// Delivery Logs (sender of each delivery) and, in Solo Full, email
// marketing bounce tracking.
/// Envelope sender of each queue ID, from qmgr's `QID: from=<addr>` lines.
#[must_use]
pub fn senders_by_queue_id(content: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in content.lines() {
        if !line.contains("postfix/") {
            continue;
        }
        let Some(rest) = line.find(": from=<").map(|i| &line[i..]) else {
            continue;
        };
        let Some(id) = queue_id(line) else { continue };
        let from = &rest[": from=<".len()..];
        if let Some(end) = from.find('>') {
            map.insert(id.to_owned(), from[..end].to_owned());
        }
    }
    map
}

/// The Postfix queue ID of a log line (`postfix/x[pid]: <ID>: ...`).
#[must_use]
pub fn queue_id(line: &str) -> Option<&str> {
    let after = &line[line.find("]: ")? + 3..];
    let id = &after[..after.find(':')?];
    (id.len() >= 5 && id.chars().all(|c| c.is_ascii_alphanumeric())).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_ids_and_senders_are_read_from_postfix_lines() {
        let log = "2026-10-08T15:45:20.1+00:00 panel postfix/qmgr[1234]: 4F1A2B3C9D: from=<a@x.com>, size=512, nrcpt=1 (queue active)\n\
                   2026-10-08T15:45:21.1+00:00 panel postfix/lmtp[99]: 4F1A2B3C9D: to=<b@y.com>, status=sent (250 ok)";
        let senders = senders_by_queue_id(log);
        let delivery = log.lines().nth(1).expect("two lines");
        assert_eq!(queue_id(delivery), Some("4F1A2B3C9D"));
        assert_eq!(senders.get("4F1A2B3C9D").map(String::as_str), Some("a@x.com"));
        assert_eq!(queue_id("postfix/smtpd[1]: connect from x"), None);
    }
}
