//! Notification channel management and dispatch service.
//!
//! Manages notification channels (email, webhook, telegram), enqueues
//! notifications when security events occur, and processes the queue by
//! dispatching messages through the appropriate transport.

use sqlx::PgPool;
use tokio::process::Command;

use crate::error::AppError;
use crate::models::security::{
    NotificationChannel, NotificationChannelRequest, NotificationQueueEntry, SecurityEvent,
};

/// Severity levels ordered by priority (index = weight for comparison).
const SEVERITY_ORDER: &[&str] = &["low", "medium", "high", "critical"];

/// Config key for a Discord channel's encrypted webhook URL (holds a token).
const DISCORD_URL_ENC: &str = "url_encrypted";

// ---------------------------------------------------------------------------
// Channel CRUD
// ---------------------------------------------------------------------------

/// List all notification channels, ordered by name.
pub async fn list_channels(db: &PgPool) -> Result<Vec<NotificationChannel>, AppError> {
    let rows = sqlx::query_as::<_, NotificationChannel>(
        r#"
        SELECT c.id, c.name, c.channel_type, c.config, c.is_active,
               c.event_filters, c.min_severity, c.created_at,
               q.status AS last_status,
               q.error_message AS last_error,
               COALESCE(q.sent_at, q.created_at) AS last_attempt_at
        FROM notification_channels c
        LEFT JOIN LATERAL (
            SELECT status, error_message, sent_at, created_at
            FROM notification_queue
            WHERE channel_id = c.id
            ORDER BY id DESC
            LIMIT 1
        ) q ON TRUE
        ORDER BY c.name
        "#,
    )
    .fetch_all(db)
    .await?;

    Ok(rows)
}

/// Create a new notification channel.
pub async fn create_channel(
    db: &PgPool,
    req: NotificationChannelRequest,
    enc_key: Option<&[u8; 32]>,
) -> Result<NotificationChannel, AppError> {
    let config = validate_channel_request(&req, enc_key, None)?;

    let event_filters = serde_json::to_value(known_event_filters(req.event_filters.as_deref()))
        .unwrap_or_default();

    let row = sqlx::query_as::<_, NotificationChannel>(
        r#"
        INSERT INTO notification_channels
            (name, channel_type, config, event_filters, min_severity, is_active, critical_alerts)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING id, name, channel_type, config, is_active,
                  event_filters, min_severity, critical_alerts, created_at
        "#,
    )
    .bind(&req.name)
    .bind(&req.channel_type)
    .bind(&config)
    .bind(&event_filters)
    .bind(&req.min_severity)
    .bind(req.is_active.unwrap_or(true))
    .bind(req.critical_alerts.unwrap_or(true))
    .fetch_one(db)
    .await?;

    Ok(row)
}

/// Update an existing notification channel.
pub async fn update_channel(
    db: &PgPool,
    id: i64,
    req: NotificationChannelRequest,
    enc_key: Option<&[u8; 32]>,
) -> Result<NotificationChannel, AppError> {
    let existing = fetch_channel(db, id).await?.ok_or(AppError::NotFound)?;
    let config = validate_channel_request(&req, enc_key, Some(&existing.config))?;

    let event_filters = serde_json::to_value(known_event_filters(req.event_filters.as_deref()))
        .unwrap_or_default();

    let row = sqlx::query_as::<_, NotificationChannel>(
        r#"
        UPDATE notification_channels
        SET name = $1, channel_type = $2, config = $3,
            event_filters = $4, min_severity = $5,
            is_active = COALESCE($7, is_active),
            critical_alerts = COALESCE($8, critical_alerts)
        WHERE id = $6
        RETURNING id, name, channel_type, config, is_active,
                  event_filters, min_severity, critical_alerts, created_at
        "#,
    )
    .bind(&req.name)
    .bind(&req.channel_type)
    .bind(&config)
    .bind(&event_filters)
    .bind(&req.min_severity)
    .bind(id)
    .bind(req.is_active)
    .bind(req.critical_alerts)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(row)
}

/// Delete a notification channel by ID.
pub async fn delete_channel(db: &PgPool, id: i64) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM notification_channels WHERE id = $1")
        .bind(id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(())
}

/// Send a test notification through the specified channel.
///
/// Fetches the channel configuration and dispatches a test message through
/// the appropriate transport (email, webhook, or telegram).
async fn fetch_channel(db: &PgPool, id: i64) -> Result<Option<NotificationChannel>, AppError> {
    Ok(sqlx::query_as::<_, NotificationChannel>(
        r#"
        SELECT id, name, channel_type, config, is_active,
               event_filters, min_severity, critical_alerts, created_at
        FROM notification_channels
        WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(db)
    .await?)
}

pub async fn test_channel(
    db: &PgPool,
    http_client: &reqwest::Client,
    id: i64,
    enc_key: Option<&[u8; 32]>,
) -> Result<(), AppError> {
    let channel = fetch_channel(db, id).await?.ok_or(AppError::NotFound)?;

    let subject = "Amira Panel - Test Notification";
    let body = format!(
        "This is a test notification from Amira Panel.\n\
         Channel: {} ({})\n\
         Time: {}",
        channel.name,
        channel.channel_type,
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    );

    dispatch_to_channel(http_client, &channel, subject, &body, enc_key).await
}

/// A failed test delivery as a 400 with its reason: the transports report
/// failures as internal/system errors, which the API turns into a bare
/// "internal server error" (a webhook answering 405 looked like a panel
/// crash). Not-found and validation errors pass through unchanged.
#[must_use]
pub fn delivery_error_for_test(e: AppError) -> AppError {
    match e {
        AppError::Internal(m) | AppError::SystemCommand(m) | AppError::Io(m) => {
            AppError::BadRequest(format!("The test notification was not delivered: {m}"))
        }
        other => other,
    }
}

/// Send one message (not tied to a security event) to every active channel
/// at once, best-effort; returns how many channels took it. Used when the
/// queue would be too late (services::server_reboot: the server goes down
/// seconds later).
pub async fn send_to_active_channels(db: &PgPool, http_client: &reqwest::Client, subject: &str, body: &str, enc_key: Option<&[u8; 32]>) -> usize {
    let channels = match sqlx::query_as::<_, NotificationChannel>(
        r#"
        SELECT id, name, channel_type, config, is_active,
               event_filters, min_severity, critical_alerts, created_at
        FROM notification_channels
        WHERE is_active = TRUE
        ORDER BY id
        "#,
    )
    .fetch_all(db)
    .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "could not list notification channels");
            return 0;
        }
    };
    let mut sent = 0;
    for channel in &channels {
        match dispatch_to_channel(http_client, channel, subject, body, enc_key).await {
            Ok(()) => sent += 1,
            Err(e) => tracing::warn!(channel = %channel.name, error = %e, "message not delivered"),
        }
    }
    sent
}


// ---------------------------------------------------------------------------
// Event enqueuing
// ---------------------------------------------------------------------------

/// What [`enqueue_rendered`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnqueueOutcome {
    /// Active channels that exist at all.
    pub active_channels: usize,
    /// Queue entries created (channels that wanted this event).
    pub queued: usize,
}

/// Whether a channel with `min_severity` and `event_filters` wants an event.
///
/// The notification settings page once offered `rbl_listed` while the
/// checker writes `rbl_listing`; both names select blocklist alerts. The
/// "clear again" event (`rbl_delisted`) goes to every channel that takes
/// blocklist alerts, at the listing's severity, so whoever got the alarm also
/// gets the all-clear.
#[must_use]
pub fn channel_accepts(
    min_severity: &str,
    event_filters: &serde_json::Value,
    event_type: &str,
    severity: &str,
) -> bool {
    let is_rbl = matches!(event_type, "rbl_listing" | "rbl_listed" | "rbl_delisted");
    // Rootkit events were written as `rootkit_findings` while the settings
    // page filters on `rootkit_found`; both select rootkit alerts.
    let is_rootkit = matches!(event_type, "rootkit_found" | "rootkit_findings");
    let effective_severity = if event_type == "rbl_delisted" { "high" } else { severity };
    if severity_index(effective_severity) < severity_index(min_severity) {
        return false;
    }
    match event_filters.as_array() {
        Some(filters) if !filters.is_empty() => filters.iter().filter_map(|f| f.as_str()).any(|f| {
            f == event_type
                || (is_rbl && matches!(f, "rbl_listing" | "rbl_listed"))
                || (is_rootkit && matches!(f, "rootkit_found" | "rootkit_findings"))
        }),
        _ => true,
    }
}

/// Enqueue notifications for a security event, with a generic message.
///
/// Kept for event sources without a dedicated message; RBL alerts use
/// [`enqueue_rendered`].
#[allow(dead_code)]
///
/// Finds all active channels whose `min_severity` and `event_filters`
/// match the event, and creates queue entries for each.
pub async fn enqueue_for_event(db: &PgPool, event: &SecurityEvent) -> Result<EnqueueOutcome, AppError> {
    let subject = format!(
        "[Amira] {} - {} event",
        event.severity.to_uppercase(),
        event.event_type
    );

    let body = format!(
        "Security Event Detected\n\
         Type: {}\n\
         Severity: {}\n\
         Source: {}\n\
         IP: {}\n\
         Time: {}\n\
         Details: {}",
        event.event_type,
        event.severity,
        event.source,
        event.ip_address.as_deref().unwrap_or("N/A"),
        event.created_at.format("%Y-%m-%d %H:%M:%S UTC"),
        event
            .details
            .as_ref()
            .map(|d| d.to_string())
            .unwrap_or_else(|| "N/A".to_owned()),
    );

    enqueue_rendered(db, event, &subject, &body).await
}

/// Enqueue a security event with a caller-written subject and body to every
/// active channel that wants it (see [`channel_accepts`]).
pub async fn enqueue_rendered(
    db: &PgPool,
    event: &SecurityEvent,
    subject: &str,
    body: &str,
) -> Result<EnqueueOutcome, AppError> {
    let channels = sqlx::query_as::<_, NotificationChannel>(
        r#"
        SELECT id, name, channel_type, config, is_active,
               event_filters, min_severity, critical_alerts, created_at
        FROM notification_channels
        WHERE is_active = TRUE
        "#,
    )
    .fetch_all(db)
    .await?;

    let mut outcome = EnqueueOutcome {
        active_channels: channels.len(),
        queued: 0,
    };

    for channel in &channels {
        if !channel_accepts(
            &channel.min_severity,
            &channel.event_filters,
            &event.event_type,
            &event.severity,
        ) {
            continue;
        }

        sqlx::query(
            r#"
            INSERT INTO notification_queue
                (channel_id, event_id, subject, body, status)
            VALUES ($1, $2, $3, $4, 'pending')
            "#,
        )
        .bind(channel.id)
        .bind(event.id)
        .bind(subject)
        .bind(body)
        .execute(db)
        .await?;
        outcome.queued += 1;
    }

    Ok(outcome)
}

/// [`enqueue_rendered`], and when no channel is configured at all (and
/// `owner_fallback` is set) email the owner's account address directly, so a
/// fresh install is still told about an incident.
pub async fn deliver(
    db: &PgPool,
    event: &SecurityEvent,
    subject: &str,
    body: &str,
    owner_fallback: bool,
) -> Result<EnqueueOutcome, AppError> {
    let outcome = enqueue_rendered(db, event, subject, body).await?;
    if outcome.active_channels == 0 && owner_fallback {
        let owner: Option<(String,)> = sqlx::query_as(
            "SELECT email FROM accounts WHERE role = 'admin' AND status = 'active' \
             ORDER BY created_at ASC LIMIT 1",
        )
        .fetch_optional(db)
        .await?;
        if let Some((email,)) = owner {
            send_email(&email, subject, body).await?;
        } else {
            tracing::warn!(
                event_type = event.event_type,
                "security alert but no notification channel and no owner email"
            );
        }
    }
    Ok(outcome)
}

// ---------------------------------------------------------------------------
// Queue processing
// ---------------------------------------------------------------------------

/// Process all pending notifications in the queue.
///
/// Fetches pending entries, dispatches each through the appropriate channel,
/// and updates the status to `sent` or `failed`.  Returns the count of
/// successfully sent notifications.
pub async fn process_queue(db: &PgPool, http_client: &reqwest::Client, enc_key: Option<&[u8; 32]>) -> Result<i32, AppError> {
    let pending = sqlx::query_as::<_, NotificationQueueEntry>(
        r#"
        SELECT id, channel_id, event_id, subject, body, status,
               attempts, error_message, created_at, sent_at
        FROM notification_queue
        WHERE status = 'pending'
        ORDER BY created_at ASC
        LIMIT 100
        "#,
    )
    .fetch_all(db)
    .await?;

    let mut sent_count = 0;

    for entry in &pending {
        // Fetch the channel for this queue entry.
        let channel = sqlx::query_as::<_, NotificationChannel>(
            r#"
            SELECT id, name, channel_type, config, is_active,
                   event_filters, min_severity, critical_alerts, created_at
            FROM notification_channels
            WHERE id = $1
            "#,
        )
        .bind(entry.channel_id)
        .fetch_optional(db)
        .await?;

        let Some(channel) = channel else {
            // Channel was deleted; mark as failed.
            mark_failed(db, entry.id, "channel not found").await;
            continue;
        };

        let result = dispatch_to_channel(http_client, &channel, &entry.subject, &entry.body, enc_key).await;

        match result {
            Ok(()) => {
                sqlx::query(
                    r#"
                    UPDATE notification_queue
                    SET status = 'sent', sent_at = NOW(),
                        attempts = attempts + 1
                    WHERE id = $1
                    "#,
                )
                .bind(entry.id)
                .execute(db)
                .await?;

                sent_count += 1;
            }
            Err(e) => {
                mark_failed(db, entry.id, &e.to_string()).await;
            }
        }
    }

    Ok(sent_count)
}

// ---------------------------------------------------------------------------
// Transport dispatch
// ---------------------------------------------------------------------------

/// Dispatch a message through the appropriate channel transport.
async fn dispatch_to_channel(
    http_client: &reqwest::Client,
    channel: &NotificationChannel,
    subject: &str,
    body: &str,
    enc_key: Option<&[u8; 32]>,
) -> Result<(), AppError> {
    match channel.channel_type.as_str() {
        "email" => {
            let to = channel
                .config
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AppError::Internal("email channel missing 'to' in config".to_owned())
                })?;
            send_email(to, subject, body).await
        }
        "webhook" => {
            let url = channel
                .config
                .get("url")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AppError::Internal("webhook channel missing 'url' in config".to_owned())
                })?;
            let payload = serde_json::json!({
                "subject": subject,
                "body": body,
                "channel": channel.name,
                "timestamp": chrono::Utc::now().to_rfc3339(),
            });
            send_webhook(http_client, url, &payload).await
        }
        "telegram" => {
            let bot_token = channel
                .config
                .get("bot_token")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AppError::Internal("telegram channel missing 'bot_token' in config".to_owned())
                })?;
            let chat_id = channel
                .config
                .get("chat_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AppError::Internal("telegram channel missing 'chat_id' in config".to_owned())
                })?;
            let message = format!("{subject}\n\n{body}");
            send_telegram(http_client, bot_token, chat_id, &message).await
        }
        "discord" => {
            let url = discord_url(&channel.config, enc_key)?;
            let payload = amira_guard::discord::build_payload(subject, body, None, channel.min_severity.as_str());
            send_discord(http_client, &url, &payload).await
        }
        other => Err(AppError::Internal(format!(
            "unsupported channel type: {other}"
        ))),
    }
}

/// Decrypt a Discord channel's stored webhook URL.
fn discord_url(config: &serde_json::Value, enc_key: Option<&[u8; 32]>) -> Result<String, AppError> {
    let enc = config.get(DISCORD_URL_ENC).and_then(|v| v.as_str()).ok_or_else(|| {
        AppError::Validation("Discord channel has no webhook URL".to_owned())
    })?;
    let key = enc_key.ok_or_else(|| AppError::Internal("the encryption key is required to read the Discord webhook URL".to_owned()))?;
    crate::services::crypto::decrypt_password(enc, key)
}

/// Send a Discord webhook message, honouring one HTTP 429 retry-after. The
/// URL is a secret and is never put in an error message.
async fn send_discord(http_client: &reqwest::Client, url: &str, payload: &serde_json::Value) -> Result<(), AppError> {
    let _ = http_client;
    let client = crate::services::net_guard::admin_url_client(url, std::time::Duration::from_secs(10))
        .await
        .map_err(AppError::Validation)?;
    for attempt in 0..2 {
        let response = client
            .post(url)
            .json(payload)
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("discord request failed: {}", e.without_url())))?;
        if response.status().as_u16() == 429 && attempt == 0 {
            let header = response.headers().get("retry-after").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let body_retry = response.json::<serde_json::Value>().await.ok().and_then(|v| v.get("retry_after").and_then(serde_json::Value::as_f64));
            let wait = amira_guard::discord::retry_after_ms(header.as_deref(), body_retry).min(10_000);
            tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            continue;
        }
        if !response.status().is_success() {
            return Err(AppError::Internal(format!("discord returned HTTP {}", response.status())));
        }
        return Ok(());
    }
    Err(AppError::Internal("discord rate-limited twice".to_owned()))
}

// ---------------------------------------------------------------------------
// Email transport (sendmail)
// ---------------------------------------------------------------------------

/// Send an email using the local `sendmail` binary.
///
/// Constructs a minimal RFC 2822 message and pipes it to sendmail's stdin.
/// The From address uses `noreply@{domain}` where domain is read from
/// Postfix's `mydomain` setting, falling back to the system hostname.
pub async fn send_email(to: &str, subject: &str, body: &str) -> Result<(), AppError> {
    if to.is_empty() {
        return Err(AppError::Validation(
            "email recipient cannot be empty".to_owned(),
        ));
    }

    let from_domain = read_postfix_mydomain().await;
    let message = format!(
        "To: {to}\n\
         From: noreply@{from_domain}\n\
         Subject: {subject}\n\
         Content-Type: text/plain; charset=UTF-8\n\
         \n\
         {body}"
    );

    let mut child = Command::new("/usr/sbin/sendmail")
        .arg("-t")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("failed to spawn sendmail: {e}")))?;

    if let Some(ref mut stdin) = child.stdin {
        use tokio::io::AsyncWriteExt;
        stdin
            .write_all(crate::services::mail_limits::with_bulk_header(&message).as_bytes())
            .await
            .map_err(|e| AppError::SystemCommand(format!("failed to write to sendmail: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("sendmail wait failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "sendmail exited with {}: {stderr}",
            output.status
        )));
    }

    Ok(())
}

/// Read the mail domain from Postfix config or system hostname.
/// Uses `postconf -h mydomain` for robustness, falls back to hostname apex.
/// Result is cached for the lifetime of the process.
async fn read_postfix_mydomain() -> String {
    use tokio::sync::OnceCell;
    static CACHED: OnceCell<String> = OnceCell::const_new();

    CACHED
        .get_or_init(|| async {
            // Try postconf first (handles includes, defaults, parameter expansion).
            if let Ok(output) = tokio::process::Command::new("postconf")
                .arg("-h")
                .arg("mydomain")
                .output()
                .await
            {
                let domain = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                if !domain.is_empty() && domain.contains('.') {
                    return domain;
                }
            }
            // Fallback: extract apex from system hostname using the shared DNS utility.
            if let Ok(output) = tokio::process::Command::new("hostname")
                .arg("-f")
                .output()
                .await
            {
                let h = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                if h.contains('.') {
                    let (apex, _) = crate::services::dns::extract_apex_domain(&h);
                    if !apex.is_empty() {
                        return apex.to_owned();
                    }
                }
            }
            "localhost".to_owned()
        })
        .await
        .clone()
}

// ---------------------------------------------------------------------------
// Webhook transport
// ---------------------------------------------------------------------------

/// Send a webhook notification via HTTP POST with a JSON payload.
pub async fn send_webhook(
    http_client: &reqwest::Client,
    url: &str,
    payload: &serde_json::Value,
) -> Result<(), AppError> {
    if url.is_empty() {
        return Err(AppError::Validation(
            "webhook URL cannot be empty".to_owned(),
        ));
    }

    // No redirect or DNS answer may lead it to an internal address.
    let _ = http_client;
    let client = crate::services::net_guard::admin_url_client(url, std::time::Duration::from_secs(10))
        .await
        .map_err(AppError::Validation)?;
    let response = client
        .post(url)
        .json(payload)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("webhook request failed: {}", e.without_url())))?;

    if !response.status().is_success() {
        return Err(AppError::Internal(format!(
            "webhook returned HTTP {}",
            response.status()
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Telegram transport
// ---------------------------------------------------------------------------

/// Send a Telegram message via the Bot API.
async fn send_telegram(
    http_client: &reqwest::Client,
    bot_token: &str,
    chat_id: &str,
    message: &str,
) -> Result<(), AppError> {
    let url = format!("https://api.telegram.org/bot{bot_token}/sendMessage");

    let response = http_client
        .get(&url)
        .query(&[("chat_id", chat_id), ("text", message)])
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("telegram request failed: {}", e.without_url())))?;

    if !response.status().is_success() {
        let body = response
            .text()
            .await
            .unwrap_or_else(|_| "no body".to_owned());
        return Err(AppError::Internal(format!("telegram API error: {body}")));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Return the numeric severity index (higher = more severe).
fn severity_index(severity: &str) -> usize {
    SEVERITY_ORDER
        .iter()
        .position(|&s| s == severity)
        .unwrap_or(0)
}

/// Mark a notification queue entry as failed with an error message.
async fn mark_failed(db: &PgPool, entry_id: i64, error_msg: &str) {
    let result = sqlx::query(
        r#"
        UPDATE notification_queue
        SET status = 'failed', error_message = $1,
            attempts = attempts + 1
        WHERE id = $2
        "#,
    )
    .bind(error_msg)
    .bind(entry_id)
    .execute(db)
    .await;

    if let Err(e) = result {
        tracing::error!(
            entry_id,
            error = %e,
            "failed to mark notification queue entry as failed"
        );
    }
}

/// Validate a notification channel request.
/// The event filter as stored: only names the backend really sends
/// (`security_events::EVENT_TYPES`, plus the old aliases `rbl_listed` and
/// `rootkit_findings`); empty = every event. Names nothing sends (older
/// pages offered `brute_force`, `waf_violation`, ...) are dropped, so a
/// channel never waits for an event that cannot happen.
#[must_use]
pub fn known_event_filters(filters: Option<&[String]>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in filters.unwrap_or(&[]) {
        let f = f.trim();
        let known = crate::services::security_events::is_known_event_type(f)
            || matches!(f, "rbl_listed" | "rootkit_findings");
        if known && !out.iter().any(|o| o == f) {
            out.push(f.to_owned());
        }
    }
    out
}

fn validate_channel_request(
    req: &NotificationChannelRequest,
    enc_key: Option<&[u8; 32]>,
    existing: Option<&serde_json::Value>,
) -> Result<serde_json::Value, AppError> {
    if req.name.trim().is_empty() {
        return Err(AppError::Validation(
            "channel name cannot be empty".to_owned(),
        ));
    }

    let valid_types = ["email", "webhook", "telegram", "discord"];
    if !valid_types.contains(&req.channel_type.as_str()) {
        return Err(AppError::Validation(format!(
            "invalid channel_type '{}'; expected one of: {}",
            req.channel_type,
            valid_types.join(", ")
        )));
    }

    // Validate that the config contains the required fields for the type.
    match req.channel_type.as_str() {
        "email" => {
            if req.config.get("to").and_then(|v| v.as_str()).is_none() {
                return Err(AppError::Validation(
                    "email channel config must include a 'to' address".to_owned(),
                ));
            }
        }
        "webhook" => {
            if req.config.get("url").and_then(|v| v.as_str()).is_none() {
                return Err(AppError::Validation(
                    "webhook channel config must include a 'url'".to_owned(),
                ));
            }
        }
        "telegram" => {
            if req
                .config
                .get("bot_token")
                .and_then(|v| v.as_str())
                .is_none()
            {
                return Err(AppError::Validation(
                    "telegram channel config must include 'bot_token'".to_owned(),
                ));
            }
            if req.config.get("chat_id").and_then(|v| v.as_str()).is_none() {
                return Err(AppError::Validation(
                    "telegram channel config must include 'chat_id'".to_owned(),
                ));
            }
        }
        "discord" => {
            match req.config.get("url").and_then(|v| v.as_str()).map(str::trim).filter(|u| !u.is_empty()) {
                Some(url) if !amira_guard::discord::is_webhook_url(url) => {
                    return Err(AppError::Validation(
                        "enter a Discord webhook URL (https://discord.com/api/webhooks/…)".to_owned(),
                    ));
                }
                // present+valid, or blank on update (kept below): fine.
                _ => {}
            }
        }
        _ => {} // Already validated above.
    }

    let valid_severities = ["low", "medium", "high", "critical"];
    if !valid_severities.contains(&req.min_severity.as_str()) {
        return Err(AppError::Validation(format!(
            "invalid min_severity '{}'; expected one of: {}",
            req.min_severity,
            valid_severities.join(", ")
        )));
    }

    // Discord stores its webhook URL encrypted; everything else stores config
    // as given. A blank URL on an update keeps the stored (encrypted) one.
    if req.channel_type == "discord" {
        let config = match req.config.get("url").and_then(|v| v.as_str()).map(str::trim).filter(|u| !u.is_empty()) {
            Some(url) => {
                let key = enc_key.ok_or_else(|| AppError::Internal(
                    "the encryption key is not configured; cannot store the Discord webhook URL".to_owned(),
                ))?;
                let ciphertext = crate::services::crypto::encrypt_password(url, key)?;
                serde_json::json!({ DISCORD_URL_ENC: ciphertext })
            }
            None => {
                let kept = existing
                    .and_then(|c| c.get(DISCORD_URL_ENC))
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| AppError::Validation("enter the Discord webhook URL".to_owned()))?;
                serde_json::json!({ DISCORD_URL_ENC: kept })
            }
        };
        return Ok(config);
    }

    Ok(req.config.clone())
}

#[cfg(test)]
mod tests {
    use super::{channel_accepts, known_event_filters};
    use serde_json::json;

    /// A failed test delivery is a 400 with its reason, never a
    /// bare 500.
    #[test]
    fn failed_test_delivery_is_a_bad_request_with_the_reason() {
        use crate::error::AppError;
        let e = super::delivery_error_for_test(AppError::Internal("webhook returned HTTP 405 Method Not Allowed".into()));
        assert!(matches!(&e, AppError::BadRequest(m) if m.contains("HTTP 405")), "{e:?}");
        assert!(matches!(super::delivery_error_for_test(AppError::NotFound), AppError::NotFound));
        assert!(matches!(super::delivery_error_for_test(AppError::Validation("x".into())), AppError::Validation(_)));
    }

    #[test]
    fn severity_floor_applies() {
        assert!(channel_accepts("medium", &json!([]), "rbl_listing", "high"));
        assert!(!channel_accepts("critical", &json!([]), "rbl_listing", "high"));
        assert!(!channel_accepts("high", &json!([]), "suspicious_process", "medium"));
    }

    #[test]
    fn stored_filters_keep_only_real_events() {
        let given: Vec<String> = ["brute_force", "rbl_listing", "waf_violation", "rbl_listing", "mail_login_attack", "rootkit_findings"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(
            known_event_filters(Some(&given)),
            vec!["rbl_listing".to_owned(), "mail_login_attack".to_owned(), "rootkit_findings".to_owned()]
        );
        assert!(known_event_filters(None).is_empty());
    }

    #[test]
    fn filters_select_event_types() {
        assert!(channel_accepts("low", &json!(["rbl_listing"]), "rbl_listing", "high"));
        assert!(!channel_accepts("low", &json!(["rootkit_findings"]), "rbl_listing", "high"));
        assert!(channel_accepts("low", &json!(null), "rbl_listing", "high"));
    }

    #[test]
    fn the_old_settings_page_name_still_selects_blocklist_alerts() {
        // Channels saved from the settings page carry "rbl_listed".
        assert!(channel_accepts("medium", &json!(["rbl_listed"]), "rbl_listing", "high"));
        assert!(channel_accepts("medium", &json!(["rbl_listed"]), "rbl_delisted", "medium"));
    }

    #[test]
    fn the_all_clear_reaches_every_channel_that_got_the_alarm() {
        // A high-only channel took the listing, so it takes the all-clear too.
        assert!(channel_accepts("high", &json!(["rbl_listing"]), "rbl_delisted", "medium"));
        assert!(!channel_accepts("critical", &json!([]), "rbl_delisted", "medium"));
        assert!(!channel_accepts("low", &json!(["brute_force"]), "rbl_delisted", "medium"));
    }
}
