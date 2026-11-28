//! Parse `/var/log/syslog` for SASL-authenticated relay users.

use chrono::Datelike;

use crate::error::AppError;
use crate::services::mail_log_reader;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// An aggregated relayer entry.
#[derive(Debug, Serialize)]
pub struct RelayerEntry {
    pub sasl_username: String,
    pub message_count: u64,
    pub last_seen: String,
    pub source_ips: Vec<String>,
}

/// Query parameters for relayer listing.
#[derive(Debug, Deserialize)]
pub struct RelayerQuery {
    pub hours: Option<u64>,
    pub limit: Option<usize>,
}

/// List authenticated relay users from syslog.
pub async fn list_relayers(query: &RelayerQuery) -> Result<Vec<RelayerEntry>, AppError> {
    let content = mail_log_reader::read_recent_syslog().await?;
    let hours = query.hours.unwrap_or(24).clamp(1, 168);
    let limit = query.limit.unwrap_or(50).clamp(1, 1_000);

    // Calculate cutoff time
    let cutoff = chrono::Utc::now() - chrono::Duration::hours(hours as i64);

    // Aggregate by username
    let mut map: HashMap<String, (u64, String, HashSet<String>)> = HashMap::new();

    for line in content.lines() {
        if !line.contains("sasl_username=") {
            continue;
        }
        // Parse timestamp
        let ts = parse_syslog_timestamp(line);
        if let Some(ref t) = ts {
            if *t < cutoff {
                continue;
            }
        }

        // Extract sasl_username
        let username = extract_between(line, "sasl_username=", |c| {
            c == ',' || c == ' ' || c == '\n'
        });
        if username.is_empty() {
            continue;
        }

        // Extract client IP (from "client=hostname[IP]")
        let ip = extract_bracket_content(line, "client=");

        let ts_str = ts
            .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default();

        let entry = map
            .entry(username)
            .or_insert_with(|| (0, String::new(), HashSet::new()));
        entry.0 += 1;
        if ts_str > entry.1 {
            entry.1 = ts_str;
        }
        if !ip.is_empty() {
            entry.2.insert(ip);
        }
    }

    let mut results: Vec<RelayerEntry> = map
        .into_iter()
        .map(|(username, (count, last_seen, ips))| RelayerEntry {
            sasl_username: username,
            message_count: count,
            last_seen,
            source_ips: ips.into_iter().collect(),
        })
        .collect();

    // Sort by message count descending
    results.sort_by(|a, b| b.message_count.cmp(&a.message_count));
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
        let bsd_str = &line[..15]; // "Feb 25 16:01:35"
        let year = chrono::Utc::now().year();
        let with_year = format!("{bsd_str} {year}");
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(&with_year, "%b %e %H:%M:%S %Y") {
            return Some(dt.and_utc());
        }
    }
    None
}

fn extract_between(line: &str, marker: &str, is_end: impl Fn(char) -> bool) -> String {
    if let Some(start) = line.find(marker) {
        let rest = &line[start + marker.len()..];
        let end = rest.find(|c| is_end(c)).unwrap_or(rest.len());
        return rest[..end].to_string();
    }
    String::new()
}

fn extract_bracket_content(line: &str, marker: &str) -> String {
    if let Some(start) = line.find(marker) {
        let rest = &line[start..];
        if let Some(open) = rest.find('[') {
            if let Some(close) = rest[open..].find(']') {
                return rest[open + 1..open + close].to_string();
            }
        }
    }
    String::new()
}
