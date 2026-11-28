//! The catalogue of security event types Solo really records, with plain
//! labels (port of Pro's `services::security_events::EVENT_TYPES`).
//!
//! The Notifications page filters on these names and the Security dashboard
//! shows their labels. The list is built from the constants the writers use
//! (`security_alerts`, `rbl_alerts`, `mail_login_guard`, ...), so a name the
//! page offers is always one the backend sends. The page used to hard-code
//! 11 names, four of which nothing ever wrote (`brute_force`,
//! `waf_violation`, `resource_abuse`, `account_suspended`).
//!
//! The features ported from Amira Pro (Bot Protection, Outgoing, Security
//! Checkup) record their events through [`record`], which stores the row and
//! hands it to the notification channels at once (`notifications::deliver`)
//! with a plain-language subject and body ([`render`]).
//!
//! Adding a new event writer: add its constant here (the test below lists
//! every writer's constant, so a forgotten one is caught in review).

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::security::SecurityEvent;
use crate::services::{
    cloudflare_protection, mail_limits, mail_login_guard, mail_shared_ip, rbl_alerts,
    security_alerts,
};

/// WordPress break-in findings (planted admins, backdoors) from
/// `services::wp_compromise`.
pub const WP_SECURITY: &str = "wp_security";

/// A scheduled Security Checkup found new critical/high problems or the
/// score dropped (services::security_checkup).
pub const SECURITY_CHECKUP: &str = "security_checkup";
/// A client or a whole network reads a website like a copying machine
/// (services::bot_activity).
pub const BOT_SCRAPING: &str = "bot_scraping";
/// Password guessing on the WordPress logins of several websites at once
/// (services::bot_activity).
pub const BOT_LOGIN_CAMPAIGN: &str = "bot_login_campaign";
/// Addresses pretending to be a search engine's crawler (services::bot_activity).
pub const BOT_IMPOSTOR: &str = "bot_impostor";
/// Auto-protect blocked addresses by itself (services::bot_auto_protect).
/// One event per batch, at most every 30 minutes.
pub const BOT_AUTO_BLOCKED: &str = "bot_auto_blocked";
/// An account opens many connections to other servers: scraping or
/// attacking them, guessing SSH passwords, spamming, mining
/// (services::outbound_monitor).
pub const OUTBOUND_ABUSE: &str = "outbound_abuse";
/// A server service the panel depends on is down (alert_checker): the
/// database clusters, web server, mail, DNS, Docker...
pub const SERVICE_DOWN: &str = "service_down";

/// Every event type the panel records, with a human label. `rbl_delisted`
/// is not offered on its own: it goes to every channel that takes
/// blocklist alerts (see `notifications::channel_accepts`).
pub const EVENT_TYPES: &[(&str, &str)] = &[
    (security_alerts::EVENT_MALWARE, "Malware found by a scheduled scan"),
    (security_alerts::EVENT_ROOTKIT, "Rootkit scan warnings"),
    (security_alerts::EVENT_PROCESS, "Suspicious process"),
    (security_alerts::EVENT_LYNIS_DROP, "Lynis hardening score dropped"),
    (rbl_alerts::EVENT_LISTED, "IP listed on a blocklist (RBL)"),
    (mail_login_guard::EVENT_LOGIN_ATTACK, "Password guessing on a mailbox"),
    (
        mail_shared_ip::EVENT_SHARED_ADDRESS,
        "Shared mail address: mistyped login, mailbox locked for one address, or guessing",
    ),
    (mail_limits::EVENT_SENDING_ABUSE, "Mailbox paused or bouncing a lot (sending limits)"),
    (
        cloudflare_protection::EVENT_LOCKDOWN_OFF,
        "Cloudflare lockdown turned off automatically",
    ),
    (SECURITY_CHECKUP, "Security checkup found new problems"),
    (BOT_SCRAPING, "A bot is copying a website (scraping)"),
    (BOT_LOGIN_CAMPAIGN, "WordPress login attack on several websites"),
    (BOT_IMPOSTOR, "Fake search engine crawlers"),
    (BOT_AUTO_BLOCKED, "Addresses blocked automatically (Auto-protect)"),
    (OUTBOUND_ABUSE, "An account attacks or scrapes other servers"),
    (SERVICE_DOWN, "A server service is down (database, web server, mail...)"),
];

/// Severities in increasing order of urgency.
pub const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];

/// Plain label of an event type (the type itself when unknown, e.g. a row
/// written by an older version).
#[must_use]
pub fn label(event_type: &str) -> &str {
    match event_type {
        rbl_alerts::EVENT_DELISTED => "IP no longer on a blocklist",
        WP_SECURITY => "WordPress site has a security problem",
        // Older rows used the Pro name.
        "rootkit_findings" => "Rootkit scan warnings",
        _ => EVENT_TYPES
            .iter()
            .find(|(t, _)| *t == event_type)
            .map_or(event_type, |(_, l)| l),
    }
}

/// Whether `event_type` is one a notification filter may name.
#[must_use]
pub fn is_known_event_type(event_type: &str) -> bool {
    EVENT_TYPES.iter().any(|(t, _)| *t == event_type)
}

/// A security event to record.
#[derive(Debug, Clone)]
pub struct NewEvent<'a> {
    pub event_type: &'a str,
    pub severity: &'a str,
    /// What noticed it (`bot_watch`, `security_checkup`, ...).
    pub source: &'a str,
    pub account_id: Option<Uuid>,
    pub ip_address: Option<&'a str>,
    pub details: serde_json::Value,
}

/// Subject and body of the notification for an event.
#[must_use]
pub fn render(event_type: &str, details: &serde_json::Value) -> (String, String) {
    let label = label(event_type);
    let text = |k: &str| details.get(k).and_then(serde_json::Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let summary = text("summary");
    let subject = match summary {
        Some(s) => format!("{label}: {}", s.chars().take(140).collect::<String>()),
        None => label.to_owned(),
    };
    let mut body = String::new();
    body.push_str(summary.unwrap_or(label));
    body.push('\n');
    if let Some(why) = text("why") {
        body.push_str(&format!("\nWhy: {why}\n"));
    }
    if let Some(todo) = text("what_to_do") {
        body.push_str(&format!("\nWhat to do: {todo}\n"));
    }
    (subject, body)
}

/// Insert a security event and send it to the notification channels whose
/// filters want it. Returns the event id.
pub async fn record(db: &PgPool, event: NewEvent<'_>) -> Result<i64, AppError> {
    let row = sqlx::query_as::<_, SecurityEvent>(
        r#"
        INSERT INTO security_events
            (event_type, severity, source, account_id, ip_address, details, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, NOW())
        RETURNING id, event_type, severity, source, account_id, ip_address,
                  details, acknowledged, created_at
        "#,
    )
    .bind(event.event_type)
    .bind(event.severity)
    .bind(event.source)
    .bind(event.account_id)
    .bind(event.ip_address)
    .bind(&event.details)
    .fetch_one(db)
    .await?;
    let (subject, body) = render(event.event_type, &event.details);
    let owner_fallback = matches!(event.severity, "high" | "critical");
    crate::services::notifications::deliver(db, &row, &subject, &body, owner_fallback).await?;
    Ok(row.id)
}

/// [`record`] where a failure must not fail the operation that noticed the
/// event: log and move on.
pub async fn record_or_log(db: &PgPool, event: NewEvent<'_>) {
    let event_type = event.event_type;
    if let Err(e) = record(db, event).await {
        tracing::error!(error = %e, event_type, "failed to record security event");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_writer_constant_is_listed() {
        for t in [
            security_alerts::EVENT_MALWARE,
            security_alerts::EVENT_ROOTKIT,
            security_alerts::EVENT_PROCESS,
            security_alerts::EVENT_LYNIS_DROP,
            rbl_alerts::EVENT_LISTED,
            mail_login_guard::EVENT_LOGIN_ATTACK,
            mail_shared_ip::EVENT_SHARED_ADDRESS,
            mail_limits::EVENT_SENDING_ABUSE,
            cloudflare_protection::EVENT_LOCKDOWN_OFF,
            SECURITY_CHECKUP,
            BOT_SCRAPING,
            BOT_LOGIN_CAMPAIGN,
            BOT_IMPOSTOR,
            BOT_AUTO_BLOCKED,
            OUTBOUND_ABUSE,
        ] {
            assert!(is_known_event_type(t), "{t} missing from EVENT_TYPES");
        }
    }

    #[test]
    fn names_nothing_sends_are_not_offered() {
        for t in ["brute_force", "waf_violation", "resource_abuse", "account_suspended", "rbl_delisted"] {
            assert!(!is_known_event_type(t), "{t} must not be offered");
        }
    }

    #[test]
    fn types_are_unique_and_labelled() {
        let mut seen = std::collections::BTreeSet::new();
        for (t, l) in EVENT_TYPES {
            assert!(seen.insert(*t), "duplicate {t}");
            assert!(!l.is_empty());
            assert_eq!(label(t), *l);
        }
        assert_eq!(label("rbl_delisted"), "IP no longer on a blocklist");
        assert_eq!(label("something_old"), "something_old");
    }

    #[test]
    fn every_listed_type_passes_its_own_filter() {
        let filters = serde_json::json!(EVENT_TYPES.iter().map(|(t, _)| *t).collect::<Vec<_>>());
        for (t, _) in EVENT_TYPES {
            assert!(
                crate::services::notifications::channel_accepts("info", &filters, t, "high"),
                "{t}"
            );
        }
    }

    #[test]
    fn messages_are_plain_words() {
        let (subject, body) = render(
            BOT_SCRAPING,
            &serde_json::json!({ "summary": "1,200 pages from 203.0.113.9 on shop.example in 3 h", "why": "fast; in order", "what_to_do": "Block it." }),
        );
        assert_eq!(subject, "A bot is copying a website (scraping): 1,200 pages from 203.0.113.9 on shop.example in 3 h");
        assert!(body.contains("Why: fast; in order") && body.contains("What to do: Block it."));
        assert_eq!(render("other", &serde_json::json!({})).0, "other");
    }
}
