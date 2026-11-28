//! Parse `/var/log/syslog` for Postfix delivery status entries.

use crate::error::AppError;
use crate::services::mail_log_reader;
use serde::{Deserialize, Serialize};

const MAX_RESULTS: usize = 1_000;

/// A parsed delivery log entry from the Postfix mail log.
#[derive(Debug, Serialize)]
pub struct MailLogEntry {
    pub timestamp: String,
    pub from: String,
    pub to: String,
    pub status: String,
    pub relay: String,
    pub delay: String,
    /// The receiving (or this) server's answer, as logged.
    pub detail: String,
    /// `mail`: a message this server accepted and delivered, is retrying or
    /// bounced. `refused`: an attempt refused before anything was accepted
    /// (Postfix NOQUEUE rejects, status `rejected`) — relay bots, outsiders
    /// using a hosted domain as sender, blocklisted senders, unknown
    /// recipients. Most refused attempts on a public server are spam.
    pub kind: &'static str,
    /// Why, as a short code: `delivered`, `deferred`, `bounced` for mail;
    /// for refused attempts `relay_attempt`, `spoofed_sender`,
    /// `sender_not_owned`, `not_logged_in`, `blocklisted`,
    /// `unknown_recipient`, `mailbox_full`, `greylisted`, `bad_helo`,
    /// `no_reverse_dns`, `unknown_domain`, `spf_fail` or `other`.
    pub category: &'static str,
    /// The answer in plain words, when it is a common one (`detail` keeps
    /// the raw text).
    pub reason: Option<&'static str>,
}

/// `kind` of an entry.
pub const KIND_MAIL: &str = "mail";
/// `kind` of an entry.
pub const KIND_REFUSED: &str = "refused";

/// Counts over the stretch of log a search read: entries that match every
/// filter except `kind`.
#[derive(Debug, Default, Serialize)]
pub struct LogSummary {
    pub mail: usize,
    pub refused: usize,
    /// Refused attempts per `category`.
    pub refused_by_category: std::collections::BTreeMap<&'static str, usize>,
}

/// Entries plus the counts of both kinds.
#[derive(Debug, Serialize)]
pub struct LogSearch {
    pub entries: Vec<MailLogEntry>,
    pub summary: LogSummary,
}

/// The HTTP answer: the bare list (what API clients have always got) or,
/// with `summary=true`, the list and the counts.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum LogSearchResponse {
    Entries(Vec<MailLogEntry>),
    WithSummary(LogSearch),
}

/// Query parameters for filtering mail log results.
#[derive(Debug, Default, Deserialize)]
pub struct LogQuery {
    pub from: Option<String>,
    pub to: Option<String>,
    pub status: Option<String>,
    pub limit: Option<usize>,
    pub date_from: Option<String>,
    pub date_to: Option<String>,
    pub delivery_type: Option<String>,
    /// all (default) | mail (accepted mail only) | refused (refused attempts
    /// only). See [`MailLogEntry::kind`].
    pub kind: Option<String>,
    /// Answer with the entries and a [`LogSummary`] instead of the bare list.
    pub summary: Option<bool>,
}

/// Search the mail log for delivery status entries and refused attempts,
/// optionally filtered by sender, recipient, status, date range, delivery
/// type and kind. Newest first.
///
/// Reads the newest bounded syslog window and filters Postfix entries in memory.
// Used by the AI assistant (Solo Full only).
#[cfg_attr(not(feature = "full"), allow(dead_code))]
pub async fn search_logs(query: &LogQuery) -> Result<Vec<MailLogEntry>, AppError> {
    Ok(search(query).await?.entries)
}

/// [`search`], answered the way the query asks (`summary=true`: with counts).
pub async fn search_response(query: &LogQuery) -> Result<LogSearchResponse, AppError> {
    let found = search(query).await?;
    Ok(if query.summary == Some(true) {
        LogSearchResponse::WithSummary(found)
    } else {
        LogSearchResponse::Entries(found.entries)
    })
}

/// [`search_logs`] with the counts of accepted mail and refused attempts.
pub async fn search(query: &LogQuery) -> Result<LogSearch, AppError> {
    let limit = query.limit.unwrap_or(200);
    if !(1..=MAX_RESULTS).contains(&limit) {
        return Err(AppError::Validation(format!(
            "limit must be between 1 and {MAX_RESULTS}"
        )));
    }
    let filter_from = normalize_filter(query.from.as_deref(), "from", 320)?;
    let filter_to = normalize_filter(query.to.as_deref(), "to", 320)?;
    let filter_status = normalize_filter(query.status.as_deref(), "status", 32)?;
    let date_from = normalize_date(query.date_from.as_deref(), "date_from")?;
    let date_to = normalize_date(query.date_to.as_deref(), "date_to")?;
    let delivery_type = query.delivery_type.as_deref().unwrap_or("all");
    if !matches!(delivery_type, "" | "all" | "local" | "relayed") {
        return Err(AppError::Validation(
            "delivery_type must be all, local, or relayed".to_owned(),
        ));
    }
    let kind = query.kind.as_deref().map(str::trim).unwrap_or("all");
    if !matches!(kind, "" | "all" | KIND_MAIL | KIND_REFUSED) {
        return Err(AppError::Validation(
            "kind must be all, mail, or refused".to_owned(),
        ));
    }

    // Read only the newest 16 MiB. Unlike an unbounded grep, this places a
    // hard ceiling on child output and request memory even on busy servers.
    let content = mail_log_reader::read_recent_syslog().await?;
    // Delivery lines carry no sender; qmgr's "QID: from=<...>" line does.
    let queue_senders = mail_log_reader::senders_by_queue_id(&content);
    let mut entries = Vec::new();
    let mut summary = LogSummary::default();

    for line in content.lines().rev() {
        if entries.len() >= limit {
            break;
        }

        // Delivery status lines, and connections refused at RCPT time.
        if !line.contains("postfix/") {
            continue;
        }
        let rejected = line.contains("NOQUEUE: reject:") || line.contains(": reject: RCPT");
        if !line.contains("status=") && !rejected {
            continue;
        }

        // Parse syslog ISO timestamp (e.g. "2026-02-25T16:01:35.123456+00:00")
        let timestamp = extract_syslog_timestamp(line);

        // Date range filters
        if let Some(ref date_from) = date_from {
            if timestamp.len() >= 10 && &timestamp[..10] < date_from.as_str() {
                continue;
            }
        }
        if let Some(ref date_to) = date_to {
            if timestamp.len() >= 10 && &timestamp[..10] > date_to.as_str() {
                continue;
            }
        }

        let mut from_val = extract_field(line, "from=<", ">");
        if from_val.is_empty() {
            if let Some(sender) = mail_log_reader::queue_id(line).and_then(|id| queue_senders.get(id)) {
                from_val.clone_from(sender);
            }
        }
        let to_val = extract_field(line, "to=<", ">");
        let (status_val, relay_val, delay_val, detail) = if rejected {
            let detail = line
                .split_once(" reject: ")
                .map(|(_, r)| r.split(" from=<").next().unwrap_or(r).to_owned())
                .unwrap_or_default();
            ("rejected".to_owned(), String::new(), String::new(), detail)
        } else {
            (
                extract_field(line, "status=", " "),
                extract_field(line, "relay=", ","),
                extract_field(line, "delay=", ","),
                status_answer(line),
            )
        };

        // Delivery type filter
        match delivery_type {
            "local" => {
                if rejected || !is_local_relay(&relay_val) {
                    continue;
                }
            }
            "relayed" => {
                if rejected || is_local_relay(&relay_val) {
                    continue;
                }
            }
            _ => {} // "all" or empty — no filter
        }

        // Apply text filters
        if let Some(ref filter_from) = filter_from {
            if !from_val.to_lowercase().contains(filter_from) {
                continue;
            }
        }
        if let Some(ref filter_to) = filter_to {
            if !to_val.to_lowercase().contains(filter_to) {
                continue;
            }
        }
        if let Some(ref filter_status) = filter_status {
            if !status_val.to_lowercase().starts_with(filter_status) {
                continue;
            }
        }

        let (entry_kind, category, reason) = if rejected {
            explain_refused(&detail)
        } else {
            explain_mail(&status_val, &relay_val, &detail)
        };
        if entry_kind == KIND_REFUSED {
            summary.refused += 1;
            *summary.refused_by_category.entry(category).or_default() += 1;
        } else {
            summary.mail += 1;
        }
        if !matches!(kind, "" | "all") && kind != entry_kind {
            continue;
        }

        entries.push(MailLogEntry {
            timestamp,
            from: from_val,
            to: to_val,
            status: status_val,
            relay: relay_val,
            delay: delay_val,
            detail,
            kind: entry_kind,
            category,
            reason,
        });
    }

    Ok(LogSearch { entries, summary })
}

/// Delivered into a mailbox on this server (Dovecot LMTP, local transport).
fn is_local_relay(relay: &str) -> bool {
    relay.to_lowercase().contains("local") || relay.contains("lmtp")
}

/// Classify a refused attempt (a NOQUEUE reject) by Postfix's answer.
/// `detail` is "RCPT from host[ip]: 454 4.7.1 <addr>: Reason;". The reason
/// text is taken after the last ">: " — the address before it is the
/// client's own text and may contain anything.
fn explain_refused(detail: &str) -> (&'static str, &'static str, Option<&'static str>) {
    let answer = detail.rsplit_once(">: ").map_or(detail, |(_, r)| r).to_lowercase();
    let has = |s: &str| answer.contains(s);
    let (category, reason) = if has("relay access denied") {
        ("relay_attempt", "Refused: an outside machine tried to send through this server (spam bot)")
    } else if has("sender address rejected: not logged in") {
        (
            "spoofed_sender",
            "Refused: an outside machine used an address hosted here as the sender without logging in (spoofing, usually spam)",
        )
    } else if has("not owned by user") {
        ("sender_not_owned", "Refused: a logged-in mailbox tried to send as an address it does not own")
    } else if has("blocked using") || (has("client host [") && has("blocked")) || has("blocklist") || has("blacklist") {
        ("blocklisted", "Refused: the sending machine is on a public spam blocklist")
    } else if has("greylist") {
        ("greylisted", "Delayed by greylisting: a real mail server tries again in a few minutes and gets through")
    } else if has("user unknown") || has("unknown user") || has("undeliverable address") || has("does not exist") {
        (
            "unknown_recipient",
            "Refused: no such mailbox on this server (a typo, a deleted mailbox, or spam to guessed addresses)",
        )
    } else if has("mailbox is full") || has("quota") || has("over quota") {
        ("mailbox_full", "Refused: the mailbox here is full")
    } else if has("recipient address rejected: access denied") {
        ("not_logged_in", "Refused: tried to send without logging in")
    } else if has("helo command rejected") {
        ("bad_helo", "Refused: the sending machine introduced itself with an invalid name (typical of spam bots)")
    } else if has("cannot find your hostname") || has("cannot find your reverse hostname") {
        ("no_reverse_dns", "Refused: the sending machine has no valid reverse DNS (typical of spam bots)")
    } else if has("domain not found") {
        if has("sender address rejected") {
            ("unknown_domain", "Refused: the sender's domain does not exist")
        } else {
            ("unknown_domain", "Refused: the recipient's domain does not exist")
        }
    } else if has("spf") {
        ("spf_fail", "Refused: the sender's domain does not allow this machine to send its mail (SPF)")
    } else {
        ("other", "Refused before the message was accepted")
    };
    (KIND_REFUSED, category, Some(reason))
}

/// Classify accepted mail by its status, and put the most common remote
/// answers (bounces, deferrals) in plain words.
fn explain_mail(status: &str, relay: &str, detail: &str) -> (&'static str, &'static str, Option<&'static str>) {
    let is_local = is_local_relay(relay);
    let status = status.to_lowercase();
    let category = if status.starts_with("sent") {
        "delivered"
    } else if status.starts_with("deferred") {
        "deferred"
    } else if status.starts_with("bounced") || status.starts_with("expired") {
        "bounced"
    } else {
        "other"
    };
    let reason = if category == "delivered" { None } else { remote_answer_reason(detail, is_local) };
    (KIND_MAIL, category, reason)
}

/// Common answers of receiving servers (Gmail, Microsoft and others) in plain
/// words; `local` = delivery into a mailbox on this server. Order matters:
/// specific provider codes before generic ones.
fn remote_answer_reason(detail: &str, local: bool) -> Option<&'static str> {
    let d = detail.to_lowercase();
    let has = |s: &str| d.contains(s);
    let gmail = has("google.com") || has("gmail");
    Some(if has("4.7.28") || has("unusual rate") {
        "Gmail is rate-limiting this server (too much similar mail at once); it will be retried"
    } else if has("5.4.1") && has("access denied") {
        "This mailbox doesn't exist at the recipient's mail provider or doesn't accept outside mail"
    } else if has("5.7.26") || has("5.7.27") || has("dmarc") || (gmail && has("unauthenticated")) {
        "Refused by the recipient: the sender's domain failed SPF/DKIM/DMARC checks (check the domain's email DNS records)"
    } else if has("4.2.2") || has("5.2.2") || has("out of storage") || has("mailbox full") || has("mailbox is full")
        || has("over quota") || has("quota exceeded") || has("insufficient system storage")
    {
        if local { "The mailbox on this server is full" } else { "Recipient's mailbox is full" }
    } else if has("5.1.1") || has("does not exist") || has("user unknown") || has("unknown user") || has("no such user")
        || has("recipient not found") || (has("mailbox unavailable") && has("550"))
    {
        if local {
            "No such mailbox on this server"
        } else if gmail {
            "No such Gmail address"
        } else {
            "No such mailbox at the recipient's mail provider (check the address for a typo)"
        }
    } else if has("5.3.4") || has("5.2.3") || has("message size exceeds") || has("message too big") || has("too large") {
        "The message is too large for the recipient's mail provider"
    } else if has("spamhaus") || has("block list") || has("blocklist") || has("blacklist") || has("s3150")
        || has("ip reputation") || has("poor reputation")
    {
        "The recipient's provider blocked this server's IP address (it is on a spam blocklist or has a poor reputation)"
    } else if has("spam") || has("suspicious") {
        "The recipient's provider considered the message spam"
    } else if has("5.7.1") && (has("blocked") || has("policy") || has("rejected")) {
        "The recipient's provider refused the message by its own policy (its answer below says why)"
    } else if has("rate limit") || has("too many") || has("try again later") || has("4.7.0") {
        "The recipient's provider is limiting how fast this server may send; it will be retried"
    } else if has("greylist") || (has("4.7.1") && has("try again")) {
        "The recipient's server asks to try again later (greylisting); it will be retried"
    } else if has("host or domain name not found") || has("name service error") || has("no mx") {
        "The recipient's domain has no working mail server in DNS (check the address for a typo)"
    } else if has("connection timed out") || has("connection refused") || has("no route to host")
        || has("network is unreachable")
    {
        "Could not connect to the recipient's mail server"
    } else if has("loops back to myself") {
        "The recipient's domain points its mail (MX) at this server, but the domain is not set up here"
    } else {
        return None;
    })
}

fn normalize_filter(
    value: Option<&str>,
    field: &str,
    max_bytes: usize,
) -> Result<Option<String>, AppError> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(AppError::Validation(format!("{field} filter is invalid")));
    }
    Ok(Some(value.to_lowercase()))
}

fn normalize_date(value: Option<&str>, field: &str) -> Result<Option<String>, AppError> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map_err(|_| AppError::Validation(format!("{field} must use YYYY-MM-DD")))?;
    Ok(Some(value.to_owned()))
}

/// Extract the ISO timestamp from a syslog line.
/// Format: "2026-02-25T16:01:35.123456+00:00 hostname ..."
fn extract_syslog_timestamp(line: &str) -> String {
    // Find first space — everything before it is the timestamp
    if let Some(idx) = line.find(' ') {
        let ts = &line[..idx];
        // Return just date + time portion (strip microseconds/timezone for display)
        if let Some(dot) = ts.find('.') {
            return ts[..dot].replace('T', " ");
        }
        return ts.replace('T', " ");
    }
    // Fallback: first 19 chars
    line.get(..19).unwrap_or("").to_string()
}

/// Extract text between a start marker and an end marker from a line.
fn extract_field(line: &str, start_marker: &str, end_marker: &str) -> String {
    if let Some(start) = line.find(start_marker) {
        let rest = &line[start + start_marker.len()..];
        if let Some(end) = rest.find(end_marker) {
            return rest[..end].to_string();
        }
        // If no end marker, take rest of string (trimmed)
        return rest.trim().to_string();
    }
    String::new()
}

/// The answer after `status=xxx (`, up to the line's last `)` (answers
/// often contain parentheses themselves).
fn status_answer(line: &str) -> String {
    if let Some(i) = line.find("status=") {
        let rest = &line[i..];
        if let (Some(open), Some(close)) = (rest.find(" ("), rest.rfind(')')) {
            if close > open + 2 {
                return rest[open + 2..close].to_owned();
            }
        }
    }
    extract_parenthesized(line)
}

/// Extract text within the last parenthesized section of a line.
fn extract_parenthesized(line: &str) -> String {
    if let Some(start) = line.rfind('(') {
        if let Some(end) = line.rfind(')') {
            if end > start {
                return line[start + 1..end].to_string();
            }
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_answer_keeps_inner_parentheses() {
        let l = "x postfix/smtp[1]: AB12C: to=<r@gmail.com>, relay=gmail-smtp-in.l.google.com[142.250.4.27]:25, delay=1, dsn=5.1.1, status=bounced (host gmail-smtp-in.l.google.com[142.250.4.27] said: 550-5.1.1 The email account that you tried to reach does not exist. (in reply to RCPT TO command))";
        assert_eq!(
            status_answer(l),
            "host gmail-smtp-in.l.google.com[142.250.4.27] said: 550-5.1.1 The email account that you tried to reach does not exist. (in reply to RCPT TO command)"
        );
        assert_eq!(explain_mail("bounced", "gmail-smtp-in.l.google.com", &status_answer(l)).2, Some("No such Gmail address"));
    }

    /// The detail search() keeps for a NOQUEUE line.
    fn reject_detail(line: &str) -> String {
        line.split_once(" reject: ").map(|(_, r)| r.split(" from=<").next().unwrap_or(r).to_owned()).unwrap_or_default()
    }

    #[test]
    fn refused_attempts_are_classified() {
        let relay = "2026-10-28T02:03:37.751843+07:00 h postfix/smtpd[1]: NOQUEUE: reject: RCPT from unknown[203.0.113.77]: 454 4.7.1 <someone@example.org>: Relay access denied; from=<sender@example.net> to=<someone@example.org> proto=ESMTP helo=<WIN-EXAMPLE01>";
        let (kind, cat, reason) = explain_refused(&reject_detail(relay));
        assert_eq!((kind, cat), (KIND_REFUSED, "relay_attempt"));
        assert_eq!(reason, Some("Refused: an outside machine tried to send through this server (spam bot)"));
        let cases = [
            ("RCPT from unknown[192.0.2.45]: 553 5.7.1 <ceo@hosted.la>: Sender address rejected: not logged in;", "spoofed_sender"),
            ("RCPT from localhost[127.0.0.1]: 553 5.7.1 <test@hosted.la>: Sender address rejected: not owned by user qa@hosted.la;", "sender_not_owned"),
            ("RCPT from mail.example.org[192.0.2.44]: 550 5.1.1 <nobody@hosted.la>: Recipient address rejected: User unknown in virtual mailbox table;", "unknown_recipient"),
            ("RCPT from [192.0.2.9]:5678: 550 5.7.1 Service unavailable; client [192.0.2.9] blocked using zen.spamhaus.org;", "blocklisted"),
            ("RCPT from unknown[192.0.2.10]: 552 5.2.2 <full@hosted.la>: Recipient address rejected: Mailbox is full;", "mailbox_full"),
            ("RCPT from unknown[192.0.2.11]: 554 5.7.1 <x@gmail.com>: Recipient address rejected: Access denied;", "not_logged_in"),
            ("RCPT from unknown[192.0.2.12]: 504 5.5.2 <WIN>: Helo command rejected: need fully-qualified hostname;", "bad_helo"),
            ("RCPT from unknown[192.0.2.13]: 450 4.1.8 <a@nowhere.invalid>: Sender address rejected: Domain not found;", "unknown_domain"),
            ("RCPT from unknown[192.0.2.14]: 451 4.3.0 <a@hosted.la>: Temporary lookup failure;", "other"),
        ];
        for (detail, want) in cases {
            let (kind, cat, reason) = explain_refused(detail);
            assert_eq!((kind, cat), (KIND_REFUSED, want), "{detail}");
            assert!(reason.is_some());
        }
        // Text the client chose (inside the address) does not decide it.
        let crafted = "RCPT from unknown[192.0.2.46]: 550 5.1.1 <a: Relay access denied@x.la>: Recipient address rejected: User unknown in virtual mailbox table;";
        assert_eq!(explain_refused(crafted).1, "unknown_recipient");
    }

    #[test]
    fn remote_answers_in_plain_words() {
        let cases = [
            ("host example-hosting-net.mail.protection.outlook.com[52.101.1.1] said: 550 5.4.1 Recipient address rejected: Access denied. [SG1PEPF0000A].", "This mailbox doesn't exist at the recipient's mail provider or doesn't accept outside mail"),
            ("host gmail-smtp-in.l.google.com[142.250.4.27] said: 550-5.1.1 The email account that you tried to reach does not exist. (in reply to RCPT TO command)", "No such Gmail address"),
            ("host gmail-smtp-in.l.google.com[142.250.4.27] said: 452-4.2.2 The recipient's inbox is out of storage space. (in reply to RCPT TO command)", "Recipient's mailbox is full"),
            ("host gmail-smtp-in.l.google.com[142.250.4.27] said: 421-4.7.28 Gmail has detected an unusual rate of unsolicited mail. (in reply to end of DATA command)", "Gmail is rate-limiting this server (too much similar mail at once); it will be retried"),
            ("host mx.example.net[192.0.2.5] said: 550 5.1.1 <bob@example.net>: Recipient address rejected: User unknown", "No such mailbox at the recipient's mail provider (check the address for a typo)"),
            ("connect to mx.example.net[192.0.2.5]:25: Connection timed out", "Could not connect to the recipient's mail server"),
            ("host eur.olc.protection.outlook.com[52.101.2.2] said: 550 5.7.1 Unfortunately, messages from [203.0.113.5] weren't sent. Please contact your Internet service provider since part of their network is on our block list (S3150).", "The recipient's provider blocked this server's IP address (it is on a spam blocklist or has a poor reputation)"),
        ];
        for (detail, want) in cases {
            assert_eq!(explain_mail("deferred", "mx.example.net[192.0.2.5]:25", detail).2, Some(want), "{detail}");
        }
        let local = explain_mail("bounced", "local", "unknown user: \"root@amirapanel.com\"");
        assert_eq!(local, (KIND_MAIL, "bounced", Some("No such mailbox on this server")));
        assert_eq!(explain_mail("sent", "private/dovecot-lmtp", "250 2.0.0 <r@x.la> Saved"), (KIND_MAIL, "delivered", None));
        assert_eq!(explain_mail("deferred", "", "something new").2, None);
    }
}
