//! Comprehensive mail statistics: hourly breakdown, top senders/recipients,
//! combined with Rspamd stats.

use chrono::Datelike;

use crate::error::AppError;
use crate::services::mail_log_reader;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Overall mail statistics response.
#[derive(Debug, Serialize)]
pub struct MailStatistics {
    pub totals: MailTotals,
    pub hourly_breakdown: Vec<HourlyBucket>,
    pub top_senders: Vec<TopEntry>,
    pub top_recipients: Vec<TopEntry>,
    pub rspamd: Option<RspamdSummary>,
}

#[derive(Debug, Serialize)]
pub struct MailTotals {
    pub sent: u64,
    pub bounced: u64,
    pub deferred: u64,
    pub rejected: u64,
    pub total: u64,
}

#[derive(Debug, Serialize)]
pub struct HourlyBucket {
    pub hour: String,
    pub sent: u64,
    pub bounced: u64,
    pub deferred: u64,
}

#[derive(Debug, Serialize)]
pub struct TopEntry {
    pub address: String,
    pub count: u64,
}

#[derive(Debug, Serialize)]
pub struct RspamdSummary {
    pub scanned: u64,
    pub spam: u64,
    pub ham: u64,
    pub greylist: u64,
}

/// Query parameters.
#[derive(Debug, Deserialize)]
pub struct StatsQuery {
    pub hours: Option<u64>,
}

/// Gather comprehensive mail statistics.
pub async fn get_statistics(
    query: &StatsQuery,
    http_client: &reqwest::Client,
) -> Result<MailStatistics, AppError> {
    let hours = query.hours.unwrap_or(24).clamp(1, 168);
    let cutoff = chrono::Utc::now() - chrono::Duration::hours(hours as i64);

    let content = mail_log_reader::read_recent_syslog().await?;

    let mut totals = MailTotals {
        sent: 0,
        bounced: 0,
        deferred: 0,
        rejected: 0,
        total: 0,
    };
    let mut hourly: HashMap<String, (u64, u64, u64)> = HashMap::new();
    let mut senders: HashMap<String, u64> = HashMap::new();
    let mut recipients: HashMap<String, u64> = HashMap::new();

    for line in content.lines() {
        if !line.contains("postfix/") {
            continue;
        }
        // Parse timestamp
        let ts = parse_syslog_timestamp(line);
        if let Some(ref t) = ts {
            if *t < cutoff {
                continue;
            }
        }

        // Rejected messages (logged by smtpd)
        if line.contains("NOQUEUE: reject") {
            totals.rejected += 1;
            totals.total += 1;
            if let Some(ref t) = ts {
                let hour_key = t.format("%Y-%m-%d %H:00").to_string();
                // Count rejected as bounced in hourly for simplicity
                let bucket = hourly.entry(hour_key).or_insert((0, 0, 0));
                bucket.1 += 1;
            }
            continue;
        }

        if !line.contains("status=") {
            continue;
        }

        let status = extract_field(line, "status=", " ").to_lowercase();
        let from_val = extract_field(line, "from=<", ">");
        let to_val = extract_field(line, "to=<", ">");

        // Count totals
        if status.starts_with("sent") {
            totals.sent += 1;
        } else if status.starts_with("bounced") {
            totals.bounced += 1;
        } else if status.starts_with("deferred") {
            totals.deferred += 1;
        }
        totals.total += 1;

        // Hourly buckets
        if let Some(ref t) = ts {
            let hour_key = t.format("%Y-%m-%d %H:00").to_string();
            let bucket = hourly.entry(hour_key).or_insert((0, 0, 0));
            if status.starts_with("sent") {
                bucket.0 += 1;
            } else if status.starts_with("bounced") {
                bucket.1 += 1;
            } else if status.starts_with("deferred") {
                bucket.2 += 1;
            }
        }

        // Top senders/recipients
        if !from_val.is_empty() {
            *senders.entry(from_val).or_insert(0) += 1;
        }
        if !to_val.is_empty() {
            *recipients.entry(to_val).or_insert(0) += 1;
        }
    }

    // Build sorted hourly breakdown
    let mut hourly_vec: Vec<HourlyBucket> = hourly
        .into_iter()
        .map(|(hour, (sent, bounced, deferred))| HourlyBucket {
            hour,
            sent,
            bounced,
            deferred,
        })
        .collect();
    hourly_vec.sort_by(|a, b| a.hour.cmp(&b.hour));

    // Top 20 senders
    let mut sender_vec: Vec<TopEntry> = senders
        .into_iter()
        .map(|(address, count)| TopEntry { address, count })
        .collect();
    sender_vec.sort_by(|a, b| b.count.cmp(&a.count));
    sender_vec.truncate(20);

    // Top 20 recipients
    let mut recip_vec: Vec<TopEntry> = recipients
        .into_iter()
        .map(|(address, count)| TopEntry { address, count })
        .collect();
    recip_vec.sort_by(|a, b| b.count.cmp(&a.count));
    recip_vec.truncate(20);

    // Rspamd stats
    let rspamd = fetch_rspamd_summary(http_client).await.ok();

    Ok(MailStatistics {
        totals,
        hourly_breakdown: hourly_vec,
        top_senders: sender_vec,
        top_recipients: recip_vec,
        rspamd,
    })
}

async fn fetch_rspamd_summary(client: &reqwest::Client) -> Result<RspamdSummary, AppError> {
    let resp = client
        .get("http://127.0.0.1:11334/stat")
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Rspamd stat request failed: {e}")))?;

    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Rspamd stat parse failed: {e}")))?;

    Ok(RspamdSummary {
        scanned: body["scanned"].as_u64().unwrap_or(0),
        spam: body["spam_count"].as_u64().unwrap_or(0),
        ham: body["ham_count"].as_u64().unwrap_or(0),
        greylist: body["actions"]["greylist"].as_u64().unwrap_or(0),
    })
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
