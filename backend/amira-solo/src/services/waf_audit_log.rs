//! WAF events from the ModSecurity audit log.
//!
//! nginx's ModSecurity connector writes every relevant transaction to
//! [`AUDIT_LOG_PATH`] (Serial format, `www-data:adm 0640`; the panel user is
//! in `adm`). A background task reads what was appended since the last run,
//! parses each transaction (`---<id>---A--` ... `---<id>---Z--`) and records
//! it in `waf_events`, which the WAF Events page and the `waf_list_events`
//! MCP tool read.
//!
//! The read position survives restarts (`panel_settings` key
//! [`CURSOR_KEY`]): the file's inode, the byte offset just past the last
//! complete transaction, and the first bytes of the file as a fingerprint.
//! logrotate (`copytruncate`, weekly) makes the file shorter or gives it
//! other first bytes; a rename gives it another inode. Either way the
//! rotated copy (`.1`) is read up to its end when its first bytes match,
//! then the new file is read from the start.
//!
//! Each run reads at most [`MAX_READ_BYTES`] and records at most
//! [`MAX_EVENTS_PER_RUN`] transactions; the rest waits for the next run. A
//! server without the WAF (Ubuntu 22.04, never installed) has no file and
//! the task does nothing.

use std::collections::HashSet;
use std::io::SeekFrom;
use std::os::unix::fs::MetadataExt;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::error::AppError;

/// The audit log nginx's ModSecurity connector writes.
pub const AUDIT_LOG_PATH: &str = crate::services::modsecurity::AUDIT_LOG_PATH;

/// `panel_settings` key holding the read position.
const CURSOR_KEY: &str = "waf_audit_log_cursor";

/// How often the log is read.
const INTERVAL: Duration = Duration::from_secs(30);

/// Most bytes read from one file in one run.
const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;

/// On the very first run, how much of an existing log is imported.
const INITIAL_BACKFILL_BYTES: u64 = 1024 * 1024;

/// Most transactions recorded in one run.
const MAX_EVENTS_PER_RUN: usize = 2000;

/// Bytes of the file start kept as its fingerprint.
const HEAD_LEN: usize = 64;

/// Events older than this are deleted.
const RETENTION_DAYS: i32 = 90;

/// Runs between two retention sweeps (about an hour).
const RETENTION_EVERY_RUNS: u32 = 120;

/// Most rule hits kept per event.
const MAX_RULES_PER_EVENT: usize = 20;

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// One rule that matched a transaction (id, msg, severity, the variable
/// that matched and a short snippet of the value, secrets hidden).
pub use amira_waf::RuleHit;

/// One transaction from the audit log, ready to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub unique_id: Option<String>,
    pub timestamp: Option<DateTime<Utc>>,
    pub client_ip: Option<String>,
    pub method: Option<String>,
    pub request_uri: Option<String>,
    pub host: Option<String>,
    /// The rule that matched the attack (not CRS's anomaly-score rule).
    pub rule_id: Option<String>,
    pub severity: Option<String>,
    pub message: Option<String>,
    pub matched_data: Option<String>,
    /// `blocked` (ModSecurity denied the request) or `logged`.
    pub action: &'static str,
    /// Every attack rule that matched, in log order.
    pub rules: Vec<RuleHit>,
}

/// Transactions of a chunk and how many bytes of it they used.
#[derive(Debug, Default)]
pub struct ParsedChunk {
    pub events: Vec<AuditEvent>,
    /// Offset just past the last complete transaction (its `Z` line); the
    /// next read starts there.
    pub consumed: usize,
}

static BOUNDARY_RE: LazyLock<Regex> = LazyLock::new(|| {
    // v3: `---a1B2c3D4---A--`, v2: `--a1b2c3d4-A--`.
    Regex::new(r"^-{2,3}([0-9A-Za-z]+)-{1,3}([A-Z])--\s*$").expect("static regex")
});

/// A transaction being collected.
#[derive(Default)]
struct Entry {
    unique_id: Option<String>,
    timestamp: Option<DateTime<Utc>>,
    client_ip: Option<String>,
    method: Option<String>,
    request_uri: Option<String>,
    host: Option<String>,
    response_status: Option<u16>,
    messages: Vec<String>,
}

/// Parse the Serial-format transactions in `buf`. A transaction cut off at
/// the start (no `A` line) is skipped; one cut off at the end is left for
/// the next read ([`ParsedChunk::consumed`] stops before it).
#[must_use]
pub fn parse_chunk(buf: &[u8]) -> ParsedChunk {
    let mut out = ParsedChunk::default();
    let mut entry: Option<Entry> = None;
    let mut section = ' ';
    let mut first_line = false;
    let mut pos = 0usize;

    while pos < buf.len() {
        // A line without its newline is still being written.
        let Some(nl) = buf[pos..].iter().position(|&b| b == b'\n') else {
            break;
        };
        let next = pos + nl + 1;
        let raw = String::from_utf8_lossy(&buf[pos..pos + nl]);
        let line = raw.trim_end_matches('\r');
        pos = next;

        if let Some(caps) = BOUNDARY_RE.captures(line) {
            section = caps[2].chars().next().unwrap_or(' ');
            first_line = true;
            match section {
                'A' => entry = Some(Entry::default()),
                'Z' => {
                    if let Some(done) = entry.take() {
                        if let Some(ev) = to_event(done) {
                            out.events.push(ev);
                        }
                    }
                    out.consumed = next;
                }
                _ => {}
            }
            continue;
        }

        let Some(cur) = entry.as_mut() else { continue };
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        match section {
            'A' if first_line => {
                parse_section_a(line, cur);
                first_line = false;
            }
            'B' => {
                if first_line {
                    // `GET /path?query HTTP/1.1`
                    let mut parts = line.split_whitespace();
                    cur.method = parts.next().map(str::to_owned);
                    cur.request_uri = parts.next().map(str::to_owned);
                    first_line = false;
                } else if let Some((name, value)) = line.split_once(':') {
                    if name.trim().eq_ignore_ascii_case("host") {
                        cur.host = normalize_host(value);
                    }
                }
            }
            'F' if first_line => {
                // `HTTP/1.1 403` (v3 may omit the reason phrase).
                cur.response_status = line.split_whitespace().nth(1).and_then(|s| s.parse().ok());
                first_line = false;
            }
            'H' if line.starts_with("ModSecurity:") || line.contains("] ModSecurity:") => {
                cur.messages.push(line.to_owned());
            }
            _ => {}
        }
    }
    out
}

/// `[16/Oct/2026:10:00:00 +0000] <unique id> <client ip> <client port> <server ip> <server port>`
fn parse_section_a(line: &str, cur: &mut Entry) {
    let Some(rest) = line.strip_prefix('[') else {
        return;
    };
    let Some((ts, rest)) = rest.split_once(']') else {
        return;
    };
    cur.timestamp = DateTime::parse_from_str(ts.trim(), "%d/%b/%Y:%H:%M:%S %z")
        .or_else(|_| DateTime::parse_from_str(ts.trim(), "%d/%b/%Y:%H:%M:%S%.f %z"))
        .ok()
        .map(|t| t.with_timezone(&Utc));
    let mut fields = rest.split_whitespace();
    cur.unique_id = fields.next().map(str::to_owned);
    cur.client_ip = fields.next().map(str::to_owned);
}

/// Host header without port, lowercase, no trailing dot; a bracketed IPv6
/// literal is kept whole (without brackets).
fn normalize_host(value: &str) -> Option<String> {
    let host = value.trim();
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => host.split(':').next().unwrap_or(host),
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// The value of `[name "value"]` in a ModSecurity message.
fn field<'a>(msg: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("[{name} \"");
    let start = msg.find(&open)? + open.len();
    let rest = &msg[start..];
    // Values may hold quotes; a field ends at `"] ` or at the end of line.
    let end = rest
        .find("\"] [")
        .or_else(|| rest.rfind("\"]"))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// CRS's scoring, reporting and setup rules: they deny or report, the attack
/// itself was matched by an earlier rule.
fn is_scoring_rule(id: &str) -> bool {
    ["949", "959", "980", "901", "905"]
        .iter()
        .any(|p| id.starts_with(p))
}

fn severity_name(raw: &str) -> String {
    match raw.trim() {
        "0" | "1" | "2" => "critical".to_owned(),
        "3" => "error".to_owned(),
        "4" => "warning".to_owned(),
        "5" | "6" | "7" => "notice".to_owned(),
        other => other.to_ascii_lowercase(),
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

/// A transaction with at least one rule message becomes an event. The rule
/// that matched the attack gives the id, message and data when there is
/// one; otherwise the denying rule itself (bot protection, blocklist).
fn to_event(entry: Entry) -> Option<AuditEvent> {
    if entry.messages.is_empty() {
        // A 4xx/5xx response no rule commented on.
        return None;
    }
    let denied_msg = entry.messages.iter().find(|m| m.contains("Access denied"));
    let id_of = |m: &str| field(m, "id").map(str::to_owned).filter(|id| !id.is_empty());

    // Some connector builds do not log the "Access denied" line; a CRS
    // blocking-evaluation rule plus a 403 response is the same thing.
    let blocked = denied_msg.is_some()
        || (entry.response_status == Some(403)
            && entry
                .messages
                .iter()
                .any(|m| id_of(m).is_some_and(|id| id.starts_with("949") || id.starts_with("959"))));

    let primary = entry
        .messages
        .iter()
        .find(|m| !m.contains("Access denied") && id_of(m).is_some_and(|id| !is_scoring_rule(&id)))
        .or(denied_msg)
        .or_else(|| entry.messages.first())?;

    let mut rules: Vec<RuleHit> = Vec::new();
    for m in &entry.messages {
        let Some(hit) = amira_waf::events::rule_hit_from_message(m) else { continue };
        if is_scoring_rule(&hit.id)
            || rules.iter().any(|r| r.id == hit.id && r.variable == hit.variable)
        {
            continue;
        }
        if rules.len() >= MAX_RULES_PER_EVENT {
            break;
        }
        rules.push(hit);
    }
    // The raw data holds the matched value; a password must not be stored.
    let primary_hit = amira_waf::events::rule_hit_from_message(primary);
    let matched_data = match primary_hit.as_ref() {
        Some(h) if h.data.as_deref() == Some(amira_waf::events::HIDDEN_SECRET) => h
            .variable
            .as_ref()
            .map(|v| format!("{v}: {}", amira_waf::events::HIDDEN_SECRET)),
        _ => field(primary, "data")
            .map(|s| truncate_chars(s, 500))
            .filter(|s| !s.is_empty()),
    };

    let severity = field(primary, "severity")
        .filter(|s| !s.is_empty())
        .or_else(|| denied_msg.and_then(|d| field(d, "severity")))
        .map(severity_name);

    Some(AuditEvent {
        unique_id: entry.unique_id,
        timestamp: entry.timestamp,
        client_ip: entry.client_ip,
        method: entry.method,
        request_uri: entry.request_uri.map(|u| truncate_chars(&u, 2000)),
        host: entry.host,
        rule_id: id_of(primary),
        severity,
        message: field(primary, "msg")
            .map(|s| truncate_chars(s, 500))
            .filter(|s| !s.is_empty()),
        matched_data,
        action: if blocked { "blocked" } else { "logged" },
        rules,
    })
}

/// The panel domain a Host header belongs to: itself, or without `www.`;
/// anything else (an IP, an unknown name) is kept as sent.
fn map_domain(host: Option<&str>, domains: &HashSet<String>) -> Option<String> {
    let host = host?;
    if domains.contains(host) {
        return Some(host.to_owned());
    }
    if let Some(bare) = host.strip_prefix("www.") {
        if domains.contains(bare) {
            return Some(bare.to_owned());
        }
    }
    Some(host.to_owned())
}

// ---------------------------------------------------------------------------
// Read position
// ---------------------------------------------------------------------------

/// Where the last run stopped.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Cursor {
    inode: u64,
    offset: u64,
    /// Hex of the file's first bytes (up to [`HEAD_LEN`]).
    head: String,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Whether a file whose first bytes are `head` (hex, possibly longer) is
/// the file the cursor was taken on.
fn same_start(cursor_head: &str, head: &str) -> bool {
    head.starts_with(cursor_head)
}

/// What to do with the current file, given the stored cursor.
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    /// First run: import the newest part only.
    Backfill { from: u64 },
    /// Same file: continue at the offset.
    Continue { from: u64 },
    /// Rotated or truncated: drain the old copy, then read from the start.
    Rotated,
}

fn plan(cursor: Option<&Cursor>, inode: u64, len: u64, head: &str) -> Plan {
    let Some(c) = cursor else {
        return Plan::Backfill {
            from: len.saturating_sub(INITIAL_BACKFILL_BYTES),
        };
    };
    if c.inode != inode || len < c.offset || !same_start(&c.head, head) {
        Plan::Rotated
    } else {
        Plan::Continue { from: c.offset }
    }
}

async fn load_cursor(db: &PgPool) -> Option<Cursor> {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
        .bind(CURSOR_KEY)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
    value.and_then(|v| serde_json::from_str(&v).ok())
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// An open log file with its identity.
struct LogFile {
    file: tokio::fs::File,
    inode: u64,
    len: u64,
    head: String,
}

async fn open_log(path: &str) -> Result<Option<LogFile>, std::io::Error> {
    let mut file = match tokio::fs::File::open(path).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = file.metadata().await?;
    let mut head = vec![0u8; HEAD_LEN];
    let mut filled = 0;
    while filled < HEAD_LEN {
        let n = file.read(&mut head[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    head.truncate(filled);
    Ok(Some(LogFile {
        file,
        inode: meta.ino(),
        len: meta.len(),
        head: hex(&head),
    }))
}

/// Read `[from, min(len, from + MAX_READ_BYTES))`, parse it and return the
/// events with the offset to continue at.
async fn read_from(log: &mut LogFile, from: u64) -> Result<(Vec<AuditEvent>, u64), std::io::Error> {
    if from >= log.len {
        return Ok((Vec::new(), from));
    }
    let want = (log.len - from).min(MAX_READ_BYTES);
    log.file.seek(SeekFrom::Start(from)).await?;
    let mut buf = Vec::with_capacity(usize::try_from(want).unwrap_or(0));
    (&mut log.file).take(want).read_to_end(&mut buf).await?;
    let parsed = parse_chunk(&buf);
    let mut consumed = parsed.consumed as u64;
    if consumed == 0 && buf.len() as u64 >= MAX_READ_BYTES {
        // One transaction larger than a whole read: skip it rather than
        // stall here forever.
        tracing::warn!(offset = from, "WAF audit log entry larger than {MAX_READ_BYTES} bytes skipped");
        consumed = buf.len() as u64;
    }
    Ok((parsed.events, from + consumed))
}

/// Strip what PostgreSQL TEXT cannot hold and cut to the column width.
fn col(value: Option<&str>, max: usize) -> Option<String> {
    value
        .map(|v| v.replace('\0', ""))
        .map(|v| v.chars().take(max).collect::<String>())
        .filter(|v| !v.is_empty())
}

/// Record `events` and the new cursor in one transaction, so a crash in
/// between neither loses nor repeats events.
async fn store(db: &PgPool, events: &[AuditEvent], cursor: &Cursor) -> Result<usize, AppError> {
    let domains: HashSet<String> = if events.is_empty() {
        HashSet::new()
    } else {
        sqlx::query_scalar::<_, String>("SELECT LOWER(domain) FROM domains")
            .fetch_all(db)
            .await?
            .into_iter()
            .collect()
    };

    let mut tx = db.begin().await?;
    let mut inserted = 0usize;
    for ev in events {
        let rules = serde_json::to_value(&ev.rules).unwrap_or_else(|_| serde_json::json!([]));
        let domain = map_domain(ev.host.as_deref(), &domains);
        let done = sqlx::query(
            r#"
            INSERT INTO waf_events
                (rule_id, severity, client_ip, request_uri, matched_data, message,
                 domain, action_taken, created_at, http_method, unique_id, rules)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, COALESCE($9, NOW()), $10, $11, $12)
            ON CONFLICT (unique_id) WHERE unique_id IS NOT NULL DO NOTHING
            "#,
        )
        .bind(col(ev.rule_id.as_deref(), 20))
        .bind(col(ev.severity.as_deref(), 20))
        .bind(col(ev.client_ip.as_deref(), 45))
        .bind(col(ev.request_uri.as_deref(), 2000))
        .bind(col(ev.matched_data.as_deref(), 500))
        .bind(col(ev.message.as_deref(), 500))
        .bind(col(domain.as_deref(), 255))
        .bind(ev.action)
        .bind(ev.timestamp)
        .bind(col(ev.method.as_deref(), 16))
        .bind(col(ev.unique_id.as_deref(), 64))
        .bind(rules)
        .execute(&mut *tx)
        .await?;
        inserted += usize::try_from(done.rows_affected()).unwrap_or(0);
    }

    let value = serde_json::to_string(cursor).unwrap_or_default();
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'security', NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(CURSOR_KEY)
    .bind(value)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(inserted)
}

/// Warned once that the log cannot be read (panel user not in `adm`).
static PERMISSION_WARNED: AtomicBool = AtomicBool::new(false);

/// Read what was appended since the last run and record it. Returns the
/// number of new events.
pub async fn ingest_once(db: &PgPool) -> Result<usize, AppError> {
    let mut log = match open_log(AUDIT_LOG_PATH).await {
        Ok(Some(log)) => log,
        Ok(None) => return Ok(0),
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                if !PERMISSION_WARNED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        path = AUDIT_LOG_PATH,
                        "cannot read the ModSecurity audit log (the panel user must be in group adm; restart the panel after adding it): WAF events are not recorded"
                    );
                }
                return Ok(0);
            }
            return Err(AppError::Io(format!("failed to open {AUDIT_LOG_PATH}: {e}")));
        }
    };
    PERMISSION_WARNED.store(false, Ordering::Relaxed);

    let cursor = load_cursor(db).await;
    let mut events: Vec<AuditEvent> = Vec::new();

    let from = match plan(cursor.as_ref(), log.inode, log.len, &log.head) {
        Plan::Backfill { from } => from,
        Plan::Continue { from } => from,
        Plan::Rotated => {
            // The rest of the old file, when its rotated copy is still plain.
            if let Some(c) = cursor.as_ref().filter(|c| !c.head.is_empty()) {
                let rotated = format!("{AUDIT_LOG_PATH}.1");
                match open_log(&rotated).await {
                    Ok(Some(mut old)) if same_start(&c.head, &old.head) && old.len > c.offset => {
                        match read_from(&mut old, c.offset).await {
                            Ok((mut evs, _)) => events.append(&mut evs),
                            Err(e) => tracing::debug!(error = %e, "reading {rotated} failed"),
                        }
                    }
                    Ok(_) => {}
                    Err(e) => tracing::debug!(error = %e, "opening {rotated} failed"),
                }
            }
            tracing::info!("ModSecurity audit log was rotated; reading the new file from the start");
            0
        }
    };

    let (mut fresh, mut next) = read_from(&mut log, from)
        .await
        .map_err(|e| AppError::Io(format!("failed to read {AUDIT_LOG_PATH}: {e}")))?;
    events.append(&mut fresh);

    if events.len() > MAX_EVENTS_PER_RUN {
        // Keep the newest; the cap protects the database from a flood
        // (scanner storm) while the offset still moves on.
        let drop = events.len() - MAX_EVENTS_PER_RUN;
        tracing::warn!(dropped = drop, "WAF audit log: too many events in one run, oldest skipped");
        events.drain(..drop);
    }
    if next > log.len {
        next = log.len;
    }

    let new_cursor = Cursor {
        inode: log.inode,
        offset: next,
        head: log.head.clone(),
    };
    if events.is_empty() && cursor.as_ref() == Some(&new_cursor) {
        return Ok(0);
    }
    store(db, &events, &new_cursor).await
}

/// Delete events older than [`RETENTION_DAYS`].
async fn purge_old(db: &PgPool) {
    match sqlx::query("DELETE FROM waf_events WHERE created_at < NOW() - make_interval(days => $1)")
        .bind(RETENTION_DAYS)
        .execute(db)
        .await
    {
        Ok(r) if r.rows_affected() > 0 => {
            tracing::info!(count = r.rows_affected(), "purged old WAF events");
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "failed to purge old WAF events"),
    }
}

/// Background task: read the audit log every [`INTERVAL`].
pub async fn run(db: PgPool) {
    tracing::info!(path = AUDIT_LOG_PATH, "WAF audit log reader started");
    let mut runs: u32 = 0;
    loop {
        match ingest_once(&db).await {
            Ok(n) if n > 0 => tracing::debug!(count = n, "WAF events recorded"),
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "WAF audit log reader failed"),
        }
        if runs % RETENTION_EVERY_RUNS == 0 {
            purge_old(&db).await;
        }
        runs = runs.wrapping_add(1);
        tokio::time::sleep(INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// libmodsecurity 3.0.12 + nginx connector, CRS 4.0.0, `SecAuditLogParts
    /// ABFHZ`: a blocked SQL injection, a logged warning (numeric Host), a
    /// plain 404 without rule messages, and the start of an entry still being
    /// written.
    const SAMPLE: &str = r#"---Qk3vL9aZ---A--
[16/Oct/2026:09:14:03 +0000] 176060604312.583213 203.0.113.7 51544 10.0.0.5 443
---Qk3vL9aZ---B--
GET /index.php?id=1%27%20OR%20%271%27=%271 HTTP/1.1
Host: www.example.com
User-Agent: curl/8.5.0
Accept: */*

---Qk3vL9aZ---F--
HTTP/1.1 403
Server: nginx
Content-Type: text/html

---Qk3vL9aZ---H--
ModSecurity: Warning. detected SQLi using libinjection. [file "/etc/modsecurity/owasp-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "46"] [id "942100"] [rev ""] [msg "SQL Injection Attack Detected via libinjection"] [data "Matched Data: s&sos found within ARGS:id: 1' OR '1'='1"] [severity "2"] [ver "OWASP_CRS/4.0.0"] [maturity "0"] [accuracy "0"] [tag "application-multi"] [tag "language-multi"] [tag "platform-multi"] [tag "attack-sqli"] [tag "paranoia-level/1"] [tag "OWASP_CRS"] [tag "capec/1000/152/248/66"] [tag "PCI/6.5.2"] [hostname "10.0.0.5"] [uri "/index.php"] [unique_id "176060604312.583213"] [ref "v19,11"]
ModSecurity: Warning. Matched "Operator `Rx' with parameter `(?i)['\"]\s*?(?:or|and)' against variable `ARGS:id' (Value: `1' OR '1'='1' ) [file "/etc/modsecurity/owasp-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "820"] [id "942130"] [rev ""] [msg "SQL Injection Attack: SQL Boolean-based attack detected"] [data "Matched Data: ' OR '1'='1 found within ARGS:id: 1' OR '1'='1"] [severity "2"] [ver "OWASP_CRS/4.0.0"] [maturity "0"] [accuracy "0"] [hostname "10.0.0.5"] [uri "/index.php"] [unique_id "176060604312.583213"] [ref "o1,11v19,11"]
ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Ge' with parameter `5' against variable `TX:BLOCKING_INBOUND_ANOMALY_SCORE' (Value: `10' ) [file "/etc/modsecurity/owasp-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "222"] [id "949110"] [rev ""] [msg "Inbound Anomaly Score Exceeded (Total Score: 10)"] [data ""] [severity "0"] [ver "OWASP_CRS/4.0.0"] [maturity "0"] [accuracy "0"] [tag "anomaly-evaluation"] [tag "OWASP_CRS"] [hostname "10.0.0.5"] [uri "/index.php"] [unique_id "176060604312.583213"] [ref ""]

---Qk3vL9aZ---Z--

---Rm4wM0bA---A--
[16/Oct/2026:09:15:41 +0000] 176060614155.120044 198.51.100.23 40112 10.0.0.5 80
---Rm4wM0bA---B--
GET / HTTP/1.1
Host: 10.0.0.5:80
User-Agent: Mozilla/5.0 zgrab/0.x

---Rm4wM0bA---F--
HTTP/1.1 200
Server: nginx

---Rm4wM0bA---H--
ModSecurity: Warning. Matched "Operator `Rx' with parameter `(?:^([\d.]+|\[[\da-f:]+\]|[\da-f:]+)(:[\d]+)?$)' against variable `REQUEST_HEADERS:Host' (Value: `10.0.0.5:80' ) [file "/etc/modsecurity/owasp-crs/rules/REQUEST-920-PROTOCOL-ENFORCEMENT.conf"] [line "734"] [id "920350"] [rev ""] [msg "Host header is a numeric IP address"] [data "10.0.0.5:80"] [severity "4"] [ver "OWASP_CRS/4.0.0"] [maturity "0"] [accuracy "0"] [hostname "10.0.0.5"] [uri "/"] [unique_id "176060614155.120044"] [ref "o0,11v24,11"]

---Rm4wM0bA---Z--

---Sn5xN1cB---A--
[16/Oct/2026:09:16:00 +0000] 176060616000.000001 192.0.2.1 40000 10.0.0.5 443
---Sn5xN1cB---B--
GET /missing.png HTTP/1.1
Host: example.com

---Sn5xN1cB---F--
HTTP/1.1 500

---Sn5xN1cB---H--

---Sn5xN1cB---Z--

---To6yO2dC---A--
[16/Oct/2026:09:17:00 +0000] 176060622000.000002 192.0.2.9 40001 10.0.0.5 443
---To6yO2dC---B--
GET /?q=<script> HTTP/1.1
"#;

    #[test]
    fn parses_blocked_and_logged_transactions() {
        let parsed = parse_chunk(SAMPLE.as_bytes());
        assert_eq!(parsed.events.len(), 2, "{:#?}", parsed.events);

        let sqli = &parsed.events[0];
        assert_eq!(sqli.action, "blocked");
        assert_eq!(sqli.unique_id.as_deref(), Some("176060604312.583213"));
        assert_eq!(
            sqli.timestamp,
            Some(DateTime::parse_from_rfc3339("2026-10-16T09:14:03Z").unwrap().with_timezone(&Utc))
        );
        assert_eq!(sqli.client_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(sqli.method.as_deref(), Some("GET"));
        assert_eq!(sqli.request_uri.as_deref(), Some("/index.php?id=1%27%20OR%20%271%27=%271"));
        assert_eq!(sqli.host.as_deref(), Some("www.example.com"));
        assert_eq!(sqli.rule_id.as_deref(), Some("942100"));
        assert_eq!(sqli.severity.as_deref(), Some("critical"));
        assert_eq!(sqli.message.as_deref(), Some("SQL Injection Attack Detected via libinjection"));
        assert_eq!(
            sqli.matched_data.as_deref(),
            Some("Matched Data: s&sos found within ARGS:id: 1' OR '1'='1")
        );
        // Both attack rules, not the anomaly-score rule.
        let ids: Vec<&str> = sqli.rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["942100", "942130"]);
        assert_eq!(
            sqli.rules[1].msg.as_deref(),
            Some("SQL Injection Attack: SQL Boolean-based attack detected")
        );

        let scan = &parsed.events[1];
        assert_eq!(scan.action, "logged");
        assert_eq!(scan.host.as_deref(), Some("10.0.0.5"));
        assert_eq!(scan.rule_id.as_deref(), Some("920350"));
        assert_eq!(scan.severity.as_deref(), Some("warning"));
        assert_eq!(scan.matched_data.as_deref(), Some("10.0.0.5:80"));

        // Stops after the last complete transaction: the 500 without rule
        // messages is consumed, the entry being written is not.
        let consumed = &SAMPLE[..parsed.consumed];
        assert!(consumed.trim_end().ends_with("---Sn5xN1cB---Z--"));
        assert!(SAMPLE[parsed.consumed..].contains("To6yO2dC---A--"));
    }

    #[test]
    fn a_transaction_cut_at_the_start_is_skipped() {
        let start = SAMPLE.find("---Qk3vL9aZ---F--").unwrap();
        let parsed = parse_chunk(&SAMPLE.as_bytes()[start..]);
        assert_eq!(parsed.events.len(), 1);
        assert_eq!(parsed.events[0].rule_id.as_deref(), Some("920350"));
    }

    #[test]
    fn a_chunk_without_a_complete_transaction_consumes_nothing() {
        let end = SAMPLE.find("---Qk3vL9aZ---H--").unwrap();
        let parsed = parse_chunk(&SAMPLE.as_bytes()[..end]);
        assert!(parsed.events.is_empty());
        assert_eq!(parsed.consumed, 0);
        // A final line without its newline is not read yet.
        let parsed = parse_chunk(b"---Qk3vL9aZ---Z--");
        assert_eq!(parsed.consumed, 0);
    }

    #[test]
    fn blocked_without_access_denied_line_uses_the_403() {
        let log = "---a1---A--\n[16/Oct/2026:09:14:03 +0000] 1.2 203.0.113.7 1 10.0.0.5 443\n\
---a1---F--\nHTTP/1.1 403\n\n---a1---H--\n\
ModSecurity: Warning. Matched \"x\" [id \"941100\"] [msg \"XSS Attack Detected via libinjection\"] [data \"Matched Data: XSS data found within ARGS:q: <script>\"] [severity \"2\"]\n\
ModSecurity: Warning. Matched \"y\" [id \"949110\"] [msg \"Inbound Anomaly Score Exceeded (Total Score: 5)\"] [severity \"0\"]\n\
---a1---Z--\n";
        let parsed = parse_chunk(log.as_bytes());
        assert_eq!(parsed.events.len(), 1);
        assert_eq!(parsed.events[0].action, "blocked");
        assert_eq!(parsed.events[0].rule_id.as_deref(), Some("941100"));
    }

    #[test]
    fn a_custom_deny_rule_is_its_own_primary() {
        let log = "---b2---A--\n[16/Oct/2026:09:14:03 +0000] 3.4 203.0.113.8 1 10.0.0.5 443\n\
---b2---H--\n\
ModSecurity: Access denied with code 403 (phase 1). Matched \"Operator `IpMatch'\" [id \"1000001\"] [msg \"Blocklisted IP\"] [severity \"2\"]\n\
---b2---Z--\n";
        let ev = &parse_chunk(log.as_bytes()).events[0];
        assert_eq!(ev.action, "blocked");
        assert_eq!(ev.rule_id.as_deref(), Some("1000001"));
        assert_eq!(ev.message.as_deref(), Some("Blocklisted IP"));
        assert!(ev.request_uri.is_none() && ev.host.is_none());
    }

    #[test]
    fn rule_hits_keep_the_variable_and_hide_passwords() {
        let log = "---c3---A--\n[23/Oct/2026:08:01:02 +0000] 5.6 198.51.100.20 1 10.0.0.5 443\n\
---c3---B--\nPOST /register HTTP/1.1\nHost: www.example.com\n\n\
---c3---F--\nHTTP/1.1 403\n\n---c3---H--\n\
ModSecurity: Warning. detected SQLi using libinjection. [id \"942100\"] [msg \"SQL Injection Attack Detected via libinjection\"] [data \"Matched Data: s&1c found within ARGS:password: Test1234!@#\"] [severity \"2\"]\n\
ModSecurity: Warning. detected SQLi using libinjection. [id \"942100\"] [msg \"SQL Injection Attack Detected via libinjection\"] [data \"Matched Data: s&1c found within ARGS:password2: Test1234!@#\"] [severity \"2\"]\n\
ModSecurity: Access denied with code 403 (phase 2). [id \"949110\"] [msg \"Inbound Anomaly Score Exceeded (Total Score: 10)\"] [severity \"0\"]\n\
---c3---Z--\n";
        let ev = &parse_chunk(log.as_bytes()).events[0];
        assert_eq!(ev.method.as_deref(), Some("POST"));
        let vars: Vec<_> = ev.rules.iter().map(|r| r.variable.as_deref().unwrap_or("")).collect();
        assert_eq!(vars, ["ARGS:password", "ARGS:password2"]);
        assert_eq!(ev.matched_data.as_deref(), Some("ARGS:password: [hidden: secret field]"));
        assert!(!format!("{ev:?}").contains("Test1234"), "passwords are never stored");
        // What list_events computes from the stored row.
        let stored: Vec<RuleHit> = serde_json::from_value(serde_json::to_value(&ev.rules).unwrap()).unwrap();
        let insight = amira_waf::explain(ev.method.as_deref(), ev.request_uri.as_deref(), Some("example.com"), &stored);
        assert!(!insight.likely_attack);
        assert_eq!(insight.suggested_exception.unwrap().target.as_deref(), Some("ARGS:password"));
    }

    #[test]
    fn hosts_map_to_panel_domains() {
        let domains: HashSet<String> = ["example.com".to_owned()].into_iter().collect();
        assert_eq!(map_domain(Some("www.example.com"), &domains).as_deref(), Some("example.com"));
        assert_eq!(map_domain(Some("example.com"), &domains).as_deref(), Some("example.com"));
        assert_eq!(map_domain(Some("10.0.0.5"), &domains).as_deref(), Some("10.0.0.5"));
        assert_eq!(map_domain(None, &domains), None);
        assert_eq!(normalize_host(" Example.COM.:443").as_deref(), Some("example.com"));
        assert_eq!(normalize_host("[2001:db8::1]:8443").as_deref(), Some("2001:db8::1"));
        assert_eq!(normalize_host(" "), None);
    }

    #[test]
    fn rotation_and_truncation_are_detected() {
        let c = Cursor {
            inode: 7,
            offset: 5000,
            head: "2d2d2d51".to_owned(),
        };
        assert_eq!(plan(None, 7, 3_000_000, ""), Plan::Backfill { from: 3_000_000 - INITIAL_BACKFILL_BYTES });
        assert_eq!(plan(None, 7, 100, ""), Plan::Backfill { from: 0 });
        assert_eq!(plan(Some(&c), 7, 9000, "2d2d2d51ab"), Plan::Continue { from: 5000 });
        // logrotate copytruncate: shorter, or regrown with other first bytes.
        assert_eq!(plan(Some(&c), 7, 100, "2d2d2d52"), Plan::Rotated);
        assert_eq!(plan(Some(&c), 7, 9000, "2d2d2d52ab"), Plan::Rotated);
        // Renamed away and recreated.
        assert_eq!(plan(Some(&c), 8, 9000, "2d2d2d51ab"), Plan::Rotated);
        // A cursor taken on an empty file has no fingerprint.
        let empty = Cursor { inode: 7, offset: 0, head: String::new() };
        assert_eq!(plan(Some(&empty), 7, 10, "aa"), Plan::Continue { from: 0 });
    }

    #[test]
    fn columns_are_cut_and_cleaned() {
        assert_eq!(col(Some("a\0b"), 10).as_deref(), Some("ab"));
        assert_eq!(col(Some("abcdef"), 3).as_deref(), Some("abc"));
        assert_eq!(col(Some(""), 3), None);
        assert_eq!(hex(&[0x2d, 0x0a]), "2d0a");
        assert_eq!(field(r#"x [msg "a "quoted" b"] [id "1"]"#, "msg"), Some(r#"a "quoted" b"#));
        assert_eq!(field(r#"x [unique_id "9"] [id "1"]"#, "id"), Some("1"));
    }
}
