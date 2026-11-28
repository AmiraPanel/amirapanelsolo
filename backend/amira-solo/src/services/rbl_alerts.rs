//! Alerts when a server or mail-pool IP lands on (or comes off) a blocklist.
//!
//! The RBL checks only used to write a dashboard event. This module turns a
//! *change* in an IP's listing state into a security event and hands it to the
//! owner's notification channels (email / webhook / Telegram). When no channel
//! is configured at all, the owner's account email gets the alert directly, so
//! a fresh install is still told.
//!
//! De-duplication is by state change: an IP that stays listed is reported
//! once, again only if it shows up on an additional list, and once more when
//! it is clear of every list. A lookup that failed (timeout) keeps the list's
//! previous state, so a flaky DNSBL does not produce "cleared / listed again"
//! pairs.

use std::collections::BTreeSet;

use sqlx::PgPool;

use crate::error::AppError;
use crate::models::security::{RblListResult, SecurityEvent};
use crate::services::rbl_monitor::lookup_failed;

/// Event type for an IP found on one or more blocklists.
pub const EVENT_LISTED: &str = "rbl_listing";
/// Event type for an IP that is clear of every blocklist again.
pub const EVENT_DELISTED: &str = "rbl_delisted";

/// A change in an IP's blocklist state worth telling the owner about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RblChange {
    /// Listed on lists it was not on before. `new` are the fresh lists,
    /// `all` every list the IP is on now.
    Listed { new: Vec<String>, all: Vec<String> },
    /// Clear of every list; `was` are the lists it had been on (may be empty
    /// when the previous lists are not known).
    Delisted { was: Vec<String> },
}

/// Lists marked `listed` in a stored `rbl_checks.listings` JSON array.
#[must_use]
pub fn listed_providers(listings: &serde_json::Value) -> BTreeSet<String> {
    listings
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r.get("listed").and_then(serde_json::Value::as_bool) == Some(true))
        .filter_map(|r| r.get("provider").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// The change between the previously known listing state and a fresh check.
///
/// `previous` is `None` for an IP never checked before (treated as clean).
/// A list whose lookup failed this round keeps its previous state.
#[must_use]
pub fn change_since(
    previous: Option<&BTreeSet<String>>,
    results: &[RblListResult],
) -> Option<RblChange> {
    let empty = BTreeSet::new();
    let previous = previous.unwrap_or(&empty);

    let mut now: BTreeSet<String> = results
        .iter()
        .filter(|r| r.listed)
        .map(|r| r.provider.clone())
        .collect();
    for failed in results.iter().filter(|r| lookup_failed(r)) {
        if previous.contains(&failed.provider) {
            now.insert(failed.provider.clone());
        }
    }

    let new: Vec<String> = now.difference(previous).cloned().collect();
    if !new.is_empty() {
        return Some(RblChange::Listed {
            new,
            all: now.into_iter().collect(),
        });
    }
    if now.is_empty() && !previous.is_empty() {
        return Some(RblChange::Delisted {
            was: previous.iter().cloned().collect(),
        });
    }
    None
}

/// Subject and body for an RBL alert.
#[must_use]
pub fn render(ip: &str, change: &RblChange) -> (String, String) {
    match change {
        RblChange::Listed { new, all } => (
            format!("[Amira] IP {ip} is on a blocklist ({})", new.join(", ")),
            format!(
                "The server IP {ip} was found on {} blocklist(s): {}.\n\
                 Newly listed on: {}.\n\n\
                 Mail sent from this IP may be rejected or land in spam. \
                 Check the listing on each list's website, fix the cause \
                 (an open relay, a compromised mailbox or script, missing \
                 PTR/SPF/DKIM), then request removal.\n\n\
                 You will be told again only if it appears on another list, \
                 and when it is clear.",
                all.len(),
                all.join(", "),
                new.join(", "),
            ),
        ),
        RblChange::Delisted { was } => {
            let lists = if was.is_empty() {
                String::new()
            } else {
                format!(" (was on: {})", was.join(", "))
            };
            (
                format!("[Amira] IP {ip} is off every blocklist"),
                format!("The server IP {ip} is no longer listed on any checked blocklist{lists}."),
            )
        }
    }
}

/// Record the change as a security event and notify the owner.
///
/// `source` names the checker; `extra` is merged into the event details.
pub async fn raise(
    db: &PgPool,
    ip: &str,
    change: &RblChange,
    source: &str,
    extra: serde_json::Value,
) -> Result<(), AppError> {
    let (event_type, severity, mut details) = match change {
        RblChange::Listed { new, all } => (
            EVENT_LISTED,
            "high",
            serde_json::json!({ "ip": ip, "lists": all, "new_lists": new, "listed_count": all.len() }),
        ),
        RblChange::Delisted { was } => (
            EVENT_DELISTED,
            "medium",
            serde_json::json!({ "ip": ip, "was_listed_on": was }),
        ),
    };
    if let (Some(d), Some(e)) = (details.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            d.insert(k.clone(), v.clone());
        }
    }

    let event = sqlx::query_as::<_, SecurityEvent>(
        r#"
        INSERT INTO security_events
            (event_type, severity, source, ip_address, details, created_at)
        VALUES ($1, $2, $3, $4, $5, NOW())
        RETURNING id, event_type, severity, source, account_id, ip_address,
                  details, acknowledged, created_at
        "#,
    )
    .bind(event_type)
    .bind(severity)
    .bind(source)
    .bind(ip)
    .bind(&details)
    .fetch_one(db)
    .await?;

    let (subject, body) = render(ip, change);
    // No channel configured: the owner is told directly.
    crate::services::notifications::deliver(db, &event, &subject, &body, true).await?;

    tracing::warn!(ip, event_type, source, "RBL state changed; owner notified");
    Ok(())
}

/// [`raise`], logging instead of failing: an alert problem must never break
/// the check that found it.
pub async fn raise_or_log(
    db: &PgPool,
    ip: &str,
    change: &RblChange,
    source: &str,
    extra: serde_json::Value,
) {
    if let Err(e) = raise(db, ip, change, source, extra).await {
        tracing::error!(ip, error = %e, "failed to send RBL alert");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn r(provider: &str, listed: bool) -> RblListResult {
        RblListResult {
            provider: provider.to_owned(),
            listed,
            detail: listed.then(|| "127.0.0.2".to_owned()),
        }
    }

    fn failed(provider: &str) -> RblListResult {
        RblListResult {
            provider: provider.to_owned(),
            listed: false,
            detail: Some("lookup error: connection timed out".to_owned()),
        }
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn first_listing_alerts() {
        let c = change_since(None, &[r("zen.spamhaus.org", true), r("bl.spamcop.net", false)]);
        assert_eq!(
            c,
            Some(RblChange::Listed {
                new: vec!["zen.spamhaus.org".to_owned()],
                all: vec!["zen.spamhaus.org".to_owned()],
            })
        );
    }

    #[test]
    fn staying_listed_does_not_alert_again() {
        let prev = set(&["zen.spamhaus.org"]);
        assert_eq!(change_since(Some(&prev), &[r("zen.spamhaus.org", true)]), None);
    }

    #[test]
    fn clean_and_never_listed_is_silent() {
        assert_eq!(change_since(None, &[r("zen.spamhaus.org", false)]), None);
        assert_eq!(change_since(Some(&set(&[])), &[r("zen.spamhaus.org", false)]), None);
    }

    #[test]
    fn an_additional_list_alerts_with_only_the_new_one() {
        let prev = set(&["zen.spamhaus.org"]);
        let c = change_since(
            Some(&prev),
            &[r("zen.spamhaus.org", true), r("bl.spamcop.net", true)],
        );
        assert_eq!(
            c,
            Some(RblChange::Listed {
                new: vec!["bl.spamcop.net".to_owned()],
                all: vec!["bl.spamcop.net".to_owned(), "zen.spamhaus.org".to_owned()],
            })
        );
    }

    #[test]
    fn clearing_every_list_alerts_once() {
        let prev = set(&["zen.spamhaus.org"]);
        assert_eq!(
            change_since(Some(&prev), &[r("zen.spamhaus.org", false)]),
            Some(RblChange::Delisted { was: vec!["zen.spamhaus.org".to_owned()] })
        );
    }

    #[test]
    fn coming_off_one_of_two_lists_is_silent() {
        let prev = set(&["zen.spamhaus.org", "bl.spamcop.net"]);
        assert_eq!(
            change_since(Some(&prev), &[r("zen.spamhaus.org", false), r("bl.spamcop.net", true)]),
            None
        );
    }

    #[test]
    fn a_timeout_is_not_a_delisting() {
        let prev = set(&["zen.spamhaus.org"]);
        assert_eq!(change_since(Some(&prev), &[failed("zen.spamhaus.org")]), None);
        // ...and a timeout on a list it was never on is not a listing.
        assert_eq!(change_since(Some(&set(&[])), &[failed("zen.spamhaus.org")]), None);
    }

    #[test]
    fn stored_listings_are_read_back() {
        let listings = json!([
            { "provider": "zen.spamhaus.org", "listed": true, "detail": "127.0.0.2" },
            { "provider": "bl.spamcop.net", "listed": false, "detail": null },
        ]);
        assert_eq!(listed_providers(&listings), set(&["zen.spamhaus.org"]));
        assert!(listed_providers(&json!(null)).is_empty());
    }

    #[test]
    fn messages_name_the_ip_and_lists() {
        let (subject, body) = render(
            "203.0.113.5",
            &RblChange::Listed {
                new: vec!["bl.spamcop.net".to_owned()],
                all: vec!["bl.spamcop.net".to_owned()],
            },
        );
        assert!(subject.contains("203.0.113.5") && subject.contains("bl.spamcop.net"));
        assert!(body.contains("request removal"));
        let (subject, _) = render("203.0.113.5", &RblChange::Delisted { was: vec![] });
        assert!(subject.contains("off every blocklist"));
    }
}
