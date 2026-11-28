//! Security summary (Security → Notifications): once a day or once a week
//! every active notification channel gets a short plain-language report —
//! what was blocked, what was found, what needs the admin — so owners know
//! what is going on without opening the panel. Setting `security_digest`:
//! `weekly` (default, Monday), `daily` or `off`; sent after 08:00 server
//! time. Only counts what the panel already records; nothing new is stored.
//! Ported from Amira Pro; Solo's version also gives the latest Security
//! Checkup score.

use std::time::Duration;

use chrono::{DateTime, Datelike, Local, Utc};
use sqlx::PgPool;

use crate::error::AppError;
use crate::services::notifications;

const SETTING: &str = "security_digest";
const LAST: &str = "security_digest_last";

async fn setting(db: &PgPool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1").bind(key).fetch_optional(db).await.ok().flatten()
}

/// `daily`, `weekly` or `off`.
pub async fn frequency(db: &PgPool) -> String {
    match setting(db, SETTING).await.as_deref() {
        Some("daily") => "daily".to_owned(),
        Some("off") => "off".to_owned(),
        _ => "weekly".to_owned(),
    }
}

pub async fn set_frequency(db: &PgPool, value: &str) -> Result<(), AppError> {
    if !["daily", "weekly", "off"].contains(&value) {
        return Err(AppError::Validation("frequency must be daily, weekly or off".to_owned()));
    }
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'security', NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(SETTING)
    .bind(value)
    .execute(db)
    .await?;
    Ok(())
}

async fn count(db: &PgPool, sql: &str, since: DateTime<Utc>) -> i64 {
    sqlx::query_scalar::<_, i64>(sql).bind(since).fetch_one(db).await.unwrap_or(0)
}

/// The summary since `since`: (subject, body).
pub async fn build(db: &PgPool, since: DateTime<Utc>, period: &str) -> (String, String) {
    let host = Some(crate::services::server_reboot::hostname()).filter(|h| !h.is_empty()).unwrap_or_else(|| "this server".to_owned());
    // What the WAF refused (services::waf_audit_log keeps the events).
    let waf = count(db, "SELECT COUNT(*) FROM waf_events WHERE action_taken = 'blocked' AND created_at >= $1", since).await;
    let events: Vec<(String, i64)> = sqlx::query_as(
        "SELECT event_type, COUNT(*) FROM security_events WHERE created_at >= $1 GROUP BY event_type ORDER BY COUNT(*) DESC",
    )
    .bind(since)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let findings: Vec<(String, i64)> = sqlx::query_as(
        "SELECT kind, COUNT(*) FROM bot_suspicions WHERE first_seen >= $1 GROUP BY kind ORDER BY COUNT(*) DESC",
    )
    .bind(since)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    // Solo has no WordPress fleet scan table (WordPress Security is per site).
    let (wp_danger, wp_updates) = (0_i64, 0_i64);
    let unhardened = count(db, "SELECT COUNT(*) FROM domains d JOIN accounts a ON a.id = d.account_id WHERE a.php_hardening_opt_out AND a.system_username IS NOT NULL AND $1 IS NOT NULL", since).await;
    let checkup: Option<(i32, String, serde_json::Value)> = sqlx::query_as(
        "SELECT score, grade, counts FROM security_checkup_runs WHERE status = 'completed' AND score IS NOT NULL \
         ORDER BY completed_at DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let open_findings = count(db, "SELECT COUNT(*) FROM bot_suspicions WHERE status = 'open' AND last_seen >= $1", since).await;

    let label = |t: &str| {
        crate::services::security_events::EVENT_TYPES
            .iter()
            .find(|(k, _)| *k == t)
            .map_or_else(|| t.replace('_', " "), |(_, l)| (*l).to_owned())
    };
    // Bot findings are security events too (bot_scraping, bot_impostor…):
    // listed once, by kind, in plain words.
    let kind_label = |k: &str| match k {
        "scraping" | "scraping_network" | "scraping_ip" => "a bot copying a website",
        "wp_login_campaign" => "a WordPress login attack",
        "impostor" => "fake search engine crawlers",
        "scanner" => "a scanner looking for leaked files and weak spots",
        "outbound" => "a hosting account attacking other servers",
        _ => "another bot finding",
    }
    .to_owned();
    let mut found: Vec<(String, i64)> = Vec::new();
    for (k, n) in &findings {
        let l = kind_label(k);
        match found.iter_mut().find(|(x, _)| *x == l) {
            Some(e) => e.1 += n,
            None => found.push((l, *n)),
        }
    }
    let from_findings = |t: &str| t.starts_with("bot_") && t != "bot_auto_blocked" || t == "outbound_abuse";

    let mut lines = Vec::new();
    lines.push(format!("Security summary for {host}, {period}."));
    lines.push(String::new());
    lines.push("Stopped:".to_owned());
    lines.push(format!("- {waf} requests blocked by the web firewall"));
    for (t, n) in events.iter().filter(|(t, _)| t.contains("block") || t.contains("lockout") || t.contains("ban")) {
        lines.push(format!("- {n} × {}", label(t)));
    }
    lines.push(String::new());
    lines.push("Found:".to_owned());
    let other: Vec<&(String, i64)> = events
        .iter()
        .filter(|(t, _)| !(t.contains("block") || t.contains("lockout") || t.contains("ban")) && !from_findings(t))
        .take(8)
        .collect();
    if found.is_empty() && other.is_empty() {
        lines.push("- nothing unusual".to_owned());
    }
    for (l, n) in &found {
        lines.push(format!("- {n} × {l}"));
    }
    for (t, n) in other {
        lines.push(format!("- {n} × {}", label(t)));
    }
    lines.push(String::new());
    lines.push("Needs you:".to_owned());
    let mut needs = 0;
    if open_findings > 0 {
        needs += open_findings;
        lines.push(format!("- {open_findings} open finding(s): Security → Bot Protection"));
    }
    if wp_danger > 0 {
        needs += wp_danger;
        lines.push(format!("- {wp_danger} WordPress site(s) with a danger-level problem: WordPress → Security"));
    }
    if wp_updates > 0 {
        lines.push(format!("- {wp_updates} plugin update(s) waiting on WordPress sites"));
    }
    if unhardened > 0 {
        lines.push(format!("- {unhardened} website(s) whose PHP may run system commands: Security → PHP Hardening"));
    }
    if let Some((score, grade, counts)) = &checkup {
        let serious = counts.get("critical").and_then(serde_json::Value::as_i64).unwrap_or(0)
            + counts.get("high").and_then(serde_json::Value::as_i64).unwrap_or(0);
        if serious > 0 {
            needs += serious;
            lines.push(format!("- Security Checkup: {score}/100 ({grade}), {serious} critical or high finding(s): Security → Security Checkup"));
        } else {
            lines.push(format!("- Security Checkup: {score}/100 ({grade}), no critical or high findings"));
        }
    }
    if needs == 0 && wp_updates == 0 && unhardened == 0 {
        lines.push("- nothing — all good".to_owned());
    }
    let blocked: i64 = waf + events.iter().filter(|(t, _)| t.contains("block") || t.contains("lockout") || t.contains("ban")).map(|(_, n)| n).sum::<i64>();
    let subject = format!(
        "[Amira {host}] Security summary: {blocked} blocked, {}",
        if needs > 0 { format!("{needs} need attention") } else { "nothing needs you".to_owned() }
    );
    (subject, lines.join("\n"))
}

/// Send the summary now (also the "Send a summary now" button).
pub async fn send_now(db: &PgPool, http: &reqwest::Client, days: i64, enc_key: Option<&[u8; 32]>) -> Result<usize, AppError> {
    let since = Utc::now() - chrono::Duration::days(days.clamp(1, 31));
    let period = if days == 1 { "the last 24 hours".to_owned() } else { format!("the last {days} days") };
    let (subject, body) = build(db, since, &period).await;
    Ok(notifications::send_to_active_channels(db, http, &subject, &body, enc_key).await)
}

async fn tick(db: &PgPool, http: &reqwest::Client, enc_key: Option<&[u8; 32]>) -> Result<(), AppError> {
    let freq = frequency(db).await;
    if freq == "off" {
        return Ok(());
    }
    let now = Local::now();
    if now.format("%H").to_string().parse::<u32>().unwrap_or(0) < 8 || (freq == "weekly" && now.weekday() != chrono::Weekday::Mon) {
        return Ok(());
    }
    let today = now.format("%Y-%m-%d").to_string();
    if setting(db, LAST).await.as_deref() == Some(today.as_str()) {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'security', NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(LAST)
    .bind(&today)
    .execute(db)
    .await?;
    let sent = send_now(db, http, if freq == "daily" { 1 } else { 7 }, enc_key).await?;
    tracing::info!(sent, freq, "security summary sent");
    Ok(())
}

/// Every 15 minutes: is today's summary due?
pub async fn run(db: PgPool, enc_key: Option<[u8; 32]>) {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    {
        tokio::time::sleep(Duration::from_secs(10 * 60)).await;
        loop {
            if let Err(e) = tick(&db, &http, enc_key.as_ref()).await {
                tracing::warn!(error = %e, "security summary");
            }
            tokio::time::sleep(Duration::from_secs(15 * 60)).await;
        }
    }
}
