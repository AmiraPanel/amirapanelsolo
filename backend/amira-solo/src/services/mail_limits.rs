//! Sending limits per mailbox and for the whole server (ported from Amira
//! Pro `services::mail_limits`; Solo has one owner, so Pro's per-account
//! tier is the server: every mailbox and script together).
//!
//! An Rspamd plugin (installer/solo/lib/mail_protection.sh) counts the
//! recipients each sender and the server send per hour and per day, and puts
//! mail over a limit on hold in Postfix instead of sending it. This module
//! keeps the limits (defaults in panel settings, per-mailbox overrides in
//! `mail_send_limits`), writes them to the map the plugin reads, lists and
//! releases or deletes held mail per sender, and watches for abuse every two
//! minutes:
//!
//! - mail held for a sender → an alert (once per 6 hours per sender);
//! - a mailbox with at least max(50, its hourly limit) messages held, i.e.
//!   it tried to send about twice its limit → probably hacked: its sending
//!   is paused (setting `mail_limit_auto_pause`) and an alert raised;
//! - many bounces for one sender in the last hour → an alert.
//!
//! The panel's own campaigns and notifications carry `X-Amira-Bulk` with a
//! secret from the map, which the plugin removes and does not count.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;

use crate::error::AppError;
use crate::services::mail_queue::{self, QueueEntry};
use crate::services::security_alerts;

/// Read by the Rspamd plugin. The directory is `amira:_rspamd` 2750 (made by
/// installer/solo/lib/mail_protection.sh), so the panel writes the file
/// itself and Rspamd reads it through the group.
pub const MAP_PATH: &str = "/etc/rspamd/amira/send-limits.map";

/// Event types (Security → Notifications filters).
pub const EVENT_SENDING_ABUSE: &str = "mail_sending_abuse";

// ── Settings ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Settings {
    pub enabled: bool,
    /// Recipients per hour / day for each mailbox (-1 = unlimited).
    pub mailbox_hour: i32,
    pub mailbox_day: i32,
    /// Recipients per hour / day for the whole server, every mailbox and
    /// script together (-1 = unlimited).
    pub server_hour: i32,
    pub server_day: i32,
    /// Pause a mailbox that tried to send about twice its hourly limit.
    pub auto_pause: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { enabled: true, mailbox_hour: 200, mailbox_day: 1000, server_hour: 500, server_day: 3000, auto_pause: true }
    }
}

async fn setting(db: &PgPool, key: &str) -> Option<String> {
    sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
        .bind(key)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
}

async fn put_setting(db: &PgPool, key: &str, value: &str) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'email', NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(key)
    .bind(value)
    .execute(db)
    .await?;
    Ok(())
}

pub async fn settings(db: &PgPool) -> Settings {
    let d = Settings::default();
    let num = |v: Option<String>, def: i32| v.and_then(|s| s.parse().ok()).unwrap_or(def);
    Settings {
        enabled: setting(db, "mail_limits_enabled").await.map_or(d.enabled, |v| v != "false"),
        mailbox_hour: num(setting(db, "mail_limit_mailbox_hour").await, d.mailbox_hour),
        mailbox_day: num(setting(db, "mail_limit_mailbox_day").await, d.mailbox_day),
        server_hour: num(setting(db, "mail_limit_server_hour").await, d.server_hour),
        server_day: num(setting(db, "mail_limit_server_day").await, d.server_day),
        auto_pause: setting(db, "mail_limit_auto_pause").await.map_or(d.auto_pause, |v| v != "false"),
    }
}

fn valid_limit(v: i32, what: &str) -> Result<(), AppError> {
    if !(-1..=1_000_000).contains(&v) {
        return Err(AppError::Validation(format!("{what} must be between 0 and 1000000, or -1 for unlimited")));
    }
    Ok(())
}

pub async fn save_settings(db: &PgPool, s: &Settings) -> Result<Settings, AppError> {
    valid_limit(s.mailbox_hour, "mailbox_hour")?;
    valid_limit(s.mailbox_day, "mailbox_day")?;
    valid_limit(s.server_hour, "server_hour")?;
    valid_limit(s.server_day, "server_day")?;
    put_setting(db, "mail_limits_enabled", if s.enabled { "true" } else { "false" }).await?;
    put_setting(db, "mail_limit_mailbox_hour", &s.mailbox_hour.to_string()).await?;
    put_setting(db, "mail_limit_mailbox_day", &s.mailbox_day.to_string()).await?;
    put_setting(db, "mail_limit_server_hour", &s.server_hour.to_string()).await?;
    put_setting(db, "mail_limit_server_day", &s.server_day.to_string()).await?;
    put_setting(db, "mail_limit_auto_pause", if s.auto_pause { "true" } else { "false" }).await?;
    write_map(db).await?;
    Ok(settings(db).await)
}

static BULK_SECRET: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The secret the panel's own bulk mail carries (created on first use).
pub async fn bulk_secret(db: &PgPool) -> Result<String, AppError> {
    if let Some(s) = setting(db, "mail_bulk_secret").await.filter(|s| s.len() >= 32) {
        let _ = BULK_SECRET.set(s.clone());
        return Ok(s);
    }
    let secret: String = {
        let mut rng = rand::thread_rng();
        (0..40).map(|_| format!("{:x}", rng.gen_range(0..16u8))).collect()
    };
    put_setting(db, "mail_bulk_secret", &secret).await?;
    let _ = BULK_SECRET.set(secret.clone());
    Ok(secret)
}

/// `message` with `X-Amira-Bulk: <secret>` in front, for the panel's own
/// campaigns and notifications (Rspamd removes it and does not count them).
/// Unchanged until the secret was loaded (shortly after start).
#[must_use]
pub fn with_bulk_header(message: &str) -> std::borrow::Cow<'_, str> {
    match BULK_SECRET.get() {
        Some(s) => {
            let eol = if message.contains("\r\n") { "\r\n" } else { "\n" };
            std::borrow::Cow::Owned(format!("X-Amira-Bulk: {s}{eol}{message}"))
        }
        None => std::borrow::Cow::Borrowed(message),
    }
}

// ── Overrides ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Limit {
    /// The mailbox (or any sender address, e.g. a script's envelope sender).
    pub email: String,
    /// None = the default, -1 = unlimited.
    pub per_hour: Option<i32>,
    pub per_day: Option<i32>,
    #[serde(default)]
    pub paused: bool,
    pub reason: Option<String>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

pub async fn overrides(db: &PgPool) -> Result<Vec<Limit>, AppError> {
    Ok(sqlx::query_as::<_, Limit>(
        "SELECT email, per_hour, per_day, paused, reason, updated_at FROM mail_send_limits ORDER BY paused DESC, email",
    )
    .fetch_all(db)
    .await?)
}

/// A sender address as the map stores it (lower case; no whitespace or
/// characters that could break the map line).
fn normalize_sender(email: &str) -> Result<String, AppError> {
    let e = email.trim().to_ascii_lowercase();
    let ok = e.len() <= 254
        && e.split_once('@').is_some_and(|(l, d)| !l.is_empty() && !d.is_empty() && !d.contains('@'))
        && e.chars().all(|c| c.is_ascii_graphic() && c != '#');
    if ok {
        Ok(e)
    } else {
        Err(AppError::Validation(format!("'{}' is not an email address", email.trim())))
    }
}

pub async fn set_limit(db: &PgPool, l: &Limit) -> Result<Limit, AppError> {
    let email = normalize_sender(&l.email)?;
    if let Some(v) = l.per_hour {
        valid_limit(v, "per_hour")?;
    }
    if let Some(v) = l.per_day {
        valid_limit(v, "per_day")?;
    }
    let row = sqlx::query_as::<_, Limit>(
        "INSERT INTO mail_send_limits (email, per_hour, per_day, paused, reason, updated_at) VALUES ($1, $2, $3, $4, $5, NOW()) \
         ON CONFLICT (email) DO UPDATE SET per_hour = EXCLUDED.per_hour, per_day = EXCLUDED.per_day, \
         paused = EXCLUDED.paused, reason = EXCLUDED.reason, updated_at = NOW() \
         RETURNING email, per_hour, per_day, paused, reason, updated_at",
    )
    .bind(&email)
    .bind(l.per_hour)
    .bind(l.per_day)
    .bind(l.paused)
    .bind(l.reason.as_deref().map(str::trim).filter(|r| !r.is_empty()))
    .fetch_one(db)
    .await?;
    write_map(db).await?;
    Ok(row)
}

pub async fn remove_limit(db: &PgPool, email: &str) -> Result<(), AppError> {
    let email = normalize_sender(email)?;
    sqlx::query("DELETE FROM mail_send_limits WHERE email = $1").bind(&email).execute(db).await?;
    write_map(db).await
}

/// Pause (everything held) or resume a sender, keeping its limits.
pub async fn set_paused(db: &PgPool, email: &str, paused: bool, reason: &str) -> Result<(), AppError> {
    let email = normalize_sender(email)?;
    sqlx::query(
        "INSERT INTO mail_send_limits (email, paused, reason, updated_at) VALUES ($1, $2, $3, NOW()) \
         ON CONFLICT (email) DO UPDATE SET paused = EXCLUDED.paused, reason = EXCLUDED.reason, updated_at = NOW()",
    )
    .bind(&email)
    .bind(paused)
    .bind(Some(reason).filter(|r| !r.is_empty()))
    .execute(db)
    .await?;
    // A resumed row without its own limits is just the defaults again.
    sqlx::query("DELETE FROM mail_send_limits WHERE email = $1 AND NOT paused AND per_hour IS NULL AND per_day IS NULL")
        .bind(&email)
        .execute(db)
        .await?;
    write_map(db).await
}

// ── The map ─────────────────────────────────────────────────────────

fn map_content(s: &Settings, rows: &[Limit], secret: &str) -> String {
    let mut out = String::from("# Written by Amira Solo (services::mail_limits); edits here are overwritten.\n");
    out.push_str(&format!("enabled {}\nsecret {secret}\n", u8::from(s.enabled)));
    out.push_str(&format!("default_mailbox {} {}\n", s.mailbox_hour, s.mailbox_day));
    out.push_str(&format!("server {} {}\n", s.server_hour, s.server_day));
    for r in rows {
        let (h, d) = if r.paused {
            (0, 0)
        } else {
            (r.per_hour.unwrap_or(s.mailbox_hour), r.per_day.unwrap_or(s.mailbox_day))
        };
        out.push_str(&format!("mailbox {} {h} {d}\n", r.email));
    }
    out
}

/// Write the limits for the Rspamd plugin (atomically, 0640; the directory
/// is setgid `_rspamd` so Rspamd can read it).
pub async fn write_map(db: &PgPool) -> Result<(), AppError> {
    let content = map_content(&settings(db).await, &overrides(db).await?, &bulk_secret(db).await?);
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::path::Path::new(MAP_PATH).parent().unwrap_or(std::path::Path::new("/"));
        if !dir.is_dir() {
            return Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("{} is missing", dir.display())));
        }
        let tmp = dir.join(format!(".send-limits.{}.tmp", uuid::Uuid::new_v4()));
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o640))?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, MAP_PATH).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    })
    .await
    .map_err(|e| AppError::Internal(format!("limits map: {e}")))?
    .map_err(|e| AppError::Io(format!("could not write {MAP_PATH}: {e}")))
}

// ── Held mail ───────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct HeldSender {
    pub sender: String,
    pub messages: usize,
    pub recipients: usize,
    pub oldest: String,
    pub newest: String,
    /// Up to 10 recipients.
    pub sample_recipients: Vec<String>,
    /// Is it a mailbox on this server.
    pub mailbox: bool,
}

fn held_by_sender(queue: &[QueueEntry]) -> HashMap<String, Vec<&QueueEntry>> {
    let mut by: HashMap<String, Vec<&QueueEntry>> = HashMap::new();
    for e in queue.iter().filter(|e| e.status == "hold") {
        by.entry(e.sender.to_ascii_lowercase()).or_default().push(e);
    }
    by
}

pub async fn held(db: &PgPool) -> Result<Vec<HeldSender>, AppError> {
    let queue = mail_queue::list_queue().await?;
    let mailboxes: Vec<String> = sqlx::query_scalar("SELECT lower(email) FROM email_accounts").fetch_all(db).await?;
    let mut out: Vec<HeldSender> = held_by_sender(&queue)
        .into_iter()
        .map(|(sender, list)| {
            let mut sample: Vec<String> = list.iter().flat_map(|e| e.recipients.iter().cloned()).collect();
            sample.sort();
            sample.dedup();
            let recipients = list.iter().map(|e| e.recipients.len()).sum();
            sample.truncate(10);
            HeldSender {
                mailbox: mailboxes.contains(&sender),
                messages: list.len(),
                recipients,
                oldest: list.iter().map(|e| e.arrival_time.clone()).min().unwrap_or_default(),
                newest: list.iter().map(|e| e.arrival_time.clone()).max().unwrap_or_default(),
                sample_recipients: sample,
                sender,
            }
        })
        .collect();
    out.sort_by(|a, b| b.messages.cmp(&a.messages));
    Ok(out)
}

/// Release (send now, not counted) or delete every held message of `sender`.
/// Returns how many.
pub async fn act_on_held(sender: &str, release: bool) -> Result<usize, AppError> {
    let queue = mail_queue::list_queue().await?;
    let ids: Vec<String> = held_by_sender(&queue)
        .remove(&sender.trim().to_ascii_lowercase())
        .unwrap_or_default()
        .iter()
        .map(|e| e.queue_id.clone())
        .collect();
    mail_queue::postsuper_many(if release { "-H" } else { "-d" }, &ids).await?;
    Ok(ids.len())
}

/// Everything the Sending Limits page and the `email_sending_status` MCP
/// tool show: settings, overrides, held mail per sender, top senders.
pub async fn status(db: &PgPool) -> Result<serde_json::Value, AppError> {
    use crate::services::mail_sent_summary::{get_sent_summary, SentSummary, SentSummaryQuery};
    let top = |v: Vec<SentSummary>| {
        v.into_iter()
            .map(|s| {
                json!({ "sender": s.sender, "sent": s.total_sent, "bounced": s.total_bounced,
                        "deferred": s.total_deferred, "recipients": s.recipients.len() })
            })
            .collect::<Vec<_>>()
    };
    let q1 = SentSummaryQuery { hours: Some(1), limit: Some(15) };
    let q24 = SentSummaryQuery { hours: Some(24), limit: Some(15) };
    Ok(json!({
        "settings": settings(db).await,
        "overrides": overrides(db).await?,
        "held": held(db).await?,
        "top_senders_1h": top(get_sent_summary(&q1).await.unwrap_or_default()),
        "top_senders_24h": top(get_sent_summary(&q24).await.unwrap_or_default()),
        "plugin_installed": std::path::Path::new(MAP_PATH).parent().is_some_and(std::path::Path::is_dir),
    }))
}

// ── Watching ────────────────────────────────────────────────────────

/// Alert once per sender and kind; returns false when one was sent recently
/// (unless the count doubled since).
async fn should_alert(db: &PgPool, sender: &str, kind: &str, count: i64, hours: i32) -> Result<bool, AppError> {
    let fresh: Option<i32> = sqlx::query_scalar(
        "SELECT count FROM mail_send_alerts WHERE sender = $1 AND kind = $2 AND alerted_at > NOW() - make_interval(hours => $3)",
    )
    .bind(sender)
    .bind(kind)
    .bind(hours)
    .fetch_optional(db)
    .await?;
    if fresh.is_some_and(|c| count < i64::from(c) * 2) {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO mail_send_alerts (sender, kind, alerted_at, count) VALUES ($1, $2, NOW(), $3) \
         ON CONFLICT (sender, kind) DO UPDATE SET alerted_at = NOW(), count = EXCLUDED.count",
    )
    .bind(sender)
    .bind(kind)
    .bind(i32::try_from(count).unwrap_or(i32::MAX))
    .execute(db)
    .await?;
    Ok(true)
}

/// Record a monitoring alert (Monitoring → Alerts) and, for `event`, a
/// security event that goes to the notification channels.
async fn alert(db: &PgPool, severity: &str, subject: &str, message: &str, details: serde_json::Value, event: bool) {
    if let Err(e) = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('mail_sending', $1, $2, $3)")
        .bind(severity)
        .bind(message)
        .bind(&details)
        .execute(db)
        .await
    {
        tracing::error!(error = %e, "could not record a mail sending alert");
    }
    if event {
        security_alerts::raise_or_log(
            db,
            &security_alerts::Alert {
                event_type: EVENT_SENDING_ABUSE,
                severity: if severity == "critical" { "high" } else { "medium" },
                source: "mail_limits",
                account_id: None,
                details,
                subject: subject.to_owned(),
                body: message.to_owned(),
            },
        )
        .await;
    }
    tracing::warn!(message, "mail sending alert");
}

async fn watch_held(db: &PgPool) -> Result<(), AppError> {
    let s = settings(db).await;
    if !s.enabled {
        return Ok(());
    }
    let rows = overrides(db).await?;
    for h in held(db).await? {
        let own = rows.iter().find(|r| r.email == h.sender);
        let paused = own.is_some_and(|r| r.paused);
        let hourly = own.and_then(|r| r.per_hour).unwrap_or(s.mailbox_hour);
        let threshold = usize::try_from(hourly.max(50)).unwrap_or(50);
        if s.auto_pause && h.mailbox && !paused && hourly >= 0 && h.messages >= threshold {
            set_paused(db, &h.sender, true, &format!("Automatic: tried to send {}+ messages over its limit", h.messages)).await?;
            let message = format!(
                "{} looks hacked: {} messages held after it reached its sending limit ({}/hour). Its sending is paused \
                 (everything it sends is held). Change its password, then resume it and release or delete the held mail \
                 in Email Admin → Sending Limits.",
                h.sender, h.messages, hourly
            );
            should_alert(db, &h.sender, "paused", i64::try_from(h.messages).unwrap_or(i64::MAX), 1).await?;
            alert(
                db,
                "critical",
                &format!("Mailbox paused: {} looks hacked", h.sender),
                &message,
                json!({ "message": message, "sender": h.sender, "held": h.messages, "paused": true }),
                true,
            )
            .await;
            continue;
        }
        if should_alert(db, &h.sender, "held", i64::try_from(h.messages).unwrap_or(i64::MAX), 6).await? {
            let message = format!(
                "Sending limit reached for {}: {} message(s) to {} recipient(s) are on hold. Release or delete them in \
                 Email Admin → Sending Limits{}.",
                h.sender,
                h.messages,
                h.recipients,
                if paused { " (its sending is paused)" } else { "" }
            );
            alert(
                db,
                "warning",
                &format!("Sending limit reached: {}", h.sender),
                &message,
                json!({ "message": message, "sender": h.sender, "held": h.messages }),
                false,
            )
            .await;
        }
    }
    Ok(())
}

/// Many bounces in the last hour for one sender: a hacked mailbox sending to
/// bought or guessed addresses, or a broken mailing list.
async fn watch_bounces(db: &PgPool) -> Result<(), AppError> {
    let q = crate::services::mail_sent_summary::SentSummaryQuery { hours: Some(1), limit: Some(100) };
    let summary = crate::services::mail_sent_summary::get_sent_summary(&q).await?;
    for s in summary {
        let (total, bounced) = (i64::try_from(s.total_sent + s.total_bounced + s.total_deferred).unwrap_or(i64::MAX), i64::try_from(s.total_bounced).unwrap_or(i64::MAX));
        let sender = s.sender.to_ascii_lowercase();
        if !bounce_alarm(total, bounced) || sender.is_empty() {
            continue;
        }
        if should_alert(db, &sender, "bounces", bounced, 6).await? {
            let message = format!(
                "{sender}: {bounced} of {total} messages sent in the last hour bounced. It may be hacked and sending spam, \
                 or sending to a bad list. Check Email Admin → Delivery Logs."
            );
            alert(
                db,
                "warning",
                &format!("Many bounces from {sender}"),
                &message,
                json!({ "message": message, "sender": sender, "sent": total, "bounced": bounced }),
                true,
            )
            .await;
        }
    }
    Ok(())
}

/// At least 20 bounces, and at least half of what the sender sent.
fn bounce_alarm(total: i64, bounced: i64) -> bool {
    bounced >= 20 && bounced * 2 >= total
}

/// Background task: write the map shortly after start, then watch held mail
/// every 2 minutes and bounces every 10.
pub async fn run(db: PgPool) {
    tokio::time::sleep(Duration::from_secs(45)).await;
    if let Err(e) = write_map(&db).await {
        tracing::warn!(error = %e, "sending limits map not written");
    }
    let mut round: u32 = 0;
    loop {
        if let Err(e) = watch_held(&db).await {
            tracing::warn!(error = %e, "sending limits: held-mail check failed");
        }
        if round % 5 == 0 {
            if let Err(e) = watch_bounces(&db).await {
                tracing::warn!(error = %e, "sending limits: bounce check failed");
            }
        }
        round = round.wrapping_add(1);
        tokio::time::sleep(Duration::from_secs(120)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(email: &str, h: Option<i32>, d: Option<i32>, paused: bool) -> Limit {
        Limit { email: email.into(), per_hour: h, per_day: d, paused, reason: None, updated_at: Utc::now() }
    }

    #[test]
    fn map_lists_defaults_overrides_and_paused() {
        let s = Settings::default();
        let rows = vec![
            limit("sales@shop.la", Some(1000), None, false),
            limit("info@shop.la", Some(5), Some(5), true),
            limit("news@shop.la", Some(-1), Some(-1), false),
        ];
        let m = map_content(&s, &rows, "abc");
        assert!(m.contains("enabled 1\nsecret abc\n"));
        assert!(m.contains("default_mailbox 200 1000\n"));
        assert!(m.contains("server 500 3000\n"));
        assert!(m.contains("mailbox sales@shop.la 1000 1000\n"));
        assert!(m.contains("mailbox info@shop.la 0 0\n"));
        assert!(m.contains("mailbox news@shop.la -1 -1\n"));
    }

    #[test]
    fn senders_are_validated() {
        assert_eq!(normalize_sender(" Info@Shop.la ").unwrap(), "info@shop.la");
        assert!(normalize_sender("nope").is_err());
        assert!(normalize_sender("a b@c.la").is_err());
        assert!(normalize_sender("a@b.la\nenabled 0").is_err());
        assert!(normalize_sender("@b.la").is_err());
        assert!(normalize_sender("a@b@c.la").is_err());
    }

    #[test]
    fn limits_are_bounded() {
        assert!(valid_limit(-1, "x").is_ok());
        assert!(valid_limit(0, "x").is_ok());
        assert!(valid_limit(-2, "x").is_err());
        assert!(valid_limit(1_000_001, "x").is_err());
    }

    #[test]
    fn bulk_header_keeps_line_endings() {
        let _ = BULK_SECRET.set("s3cr3t".into());
        assert_eq!(with_bulk_header("To: a\r\n\r\nx"), "X-Amira-Bulk: s3cr3t\r\nTo: a\r\n\r\nx");
        assert_eq!(with_bulk_header("To: a\n\nx"), "X-Amira-Bulk: s3cr3t\nTo: a\n\nx");
    }

    #[test]
    fn bounce_alarm_needs_many_and_most() {
        assert!(bounce_alarm(30, 20));
        assert!(!bounce_alarm(100, 20));
        assert!(!bounce_alarm(19, 19));
    }

    #[test]
    fn held_groups_only_the_hold_queue() {
        let e = |id: &str, from: &str, q: &str| QueueEntry {
            queue_id: id.into(),
            sender: from.into(),
            recipients: vec!["x@y.la".into()],
            size: 1,
            arrival_time: String::new(),
            status: q.into(),
            reason: None,
        };
        let q = vec![e("A1", "A@b.la", "hold"), e("A2", "a@b.la", "hold"), e("A3", "a@b.la", "deferred")];
        let by = held_by_sender(&q);
        assert_eq!(by.len(), 1);
        assert_eq!(by["a@b.la"].len(), 2);
    }
}
