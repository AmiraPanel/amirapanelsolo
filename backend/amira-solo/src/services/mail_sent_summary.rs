//! Parse `/var/log/syslog` to produce per-sender mail delivery summaries.

use chrono::Datelike;

use crate::error::AppError;
use crate::services::mail_log_reader;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Per-sender delivery summary.
#[derive(Debug, Serialize)]
pub struct SentSummary {
    pub sender: String,
    pub total_sent: u64,
    pub total_bounced: u64,
    pub total_deferred: u64,
    pub recipients: Vec<String>,
    pub last_sent: String,
}

/// Query parameters for sent summary.
#[derive(Debug, Deserialize)]
pub struct SentSummaryQuery {
    pub hours: Option<u64>,
    pub limit: Option<usize>,
}

/// Aggregate send statistics grouped by sender address.
pub async fn get_sent_summary(query: &SentSummaryQuery) -> Result<Vec<SentSummary>, AppError> {
    let content = mail_log_reader::read_recent_syslog().await?;
    let hours = query.hours.unwrap_or(24).clamp(1, 168);
    let limit = query.limit.unwrap_or(50).clamp(1, 1_000);

    let cutoff = chrono::Utc::now() - chrono::Duration::hours(hours as i64);

    // sender -> (sent, bounced, deferred, recipients, last_seen)
    let mut map: HashMap<String, (u64, u64, u64, HashSet<String>, String)> = HashMap::new();

    for line in content.lines() {
        if !line.contains("postfix/") || !line.contains("status=") {
            continue;
        }

        // Parse timestamp
        let ts = parse_syslog_timestamp(line);
        if let Some(ref t) = ts {
            if *t < cutoff {
                continue;
            }
        }

        let from_val = extract_field(line, "from=<", ">");
        if from_val.is_empty() {
            continue;
        }

        let to_val = extract_field(line, "to=<", ">");
        let status_val = extract_field(line, "status=", " ").to_lowercase();

        let ts_str = ts
            .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default();

        let entry = map
            .entry(from_val)
            .or_insert_with(|| (0, 0, 0, HashSet::new(), String::new()));

        if status_val.starts_with("sent") {
            entry.0 += 1;
        } else if status_val.starts_with("bounced") {
            entry.1 += 1;
        } else if status_val.starts_with("deferred") {
            entry.2 += 1;
        }

        if !to_val.is_empty() {
            entry.3.insert(to_val);
        }
        if ts_str > entry.4 {
            entry.4 = ts_str;
        }
    }

    let mut results: Vec<SentSummary> = map
        .into_iter()
        .map(
            |(sender, (sent, bounced, deferred, recips, last))| SentSummary {
                sender,
                total_sent: sent,
                total_bounced: bounced,
                total_deferred: deferred,
                recipients: recips.into_iter().collect(),
                last_sent: last,
            },
        )
        .collect();

    // Sort by total_sent descending
    results.sort_by(|a, b| b.total_sent.cmp(&a.total_sent));
    results.truncate(limit);

    Ok(results)
}

fn parse_syslog_timestamp(line: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    // Try ISO/RFC 3339 first: "2026-02-25T16:01:35.123456+00:00 hostname ..."
    let ts_end = line.find(' ')?;
    let ts_str = &line[..ts_end];
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts_str) {
        return Some(dt.with_timezone(&chrono::Utc));
    }

    // Fallback: BSD syslog format "Feb 25 16:01:35 hostname ..."
    if line.len() >= 15 {
        let bsd_str = &line[..15];
        let year = chrono::Utc::now().year();
        let with_year = format!("{bsd_str} {year}");
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(&with_year, "%b %e %H:%M:%S %Y") {
            return Some(dt.and_utc());
        }
    }
    None
}

fn extract_field(line: &str, start_marker: &str, end_marker: &str) -> String {
    if let Some(start) = line.find(start_marker) {
        let rest = &line[start + start_marker.len()..];
        if let Some(end) = rest.find(end_marker) {
            return rest[..end].to_string();
        }
        // end_marker not found — don't return garbage
    }
    String::new()
}
