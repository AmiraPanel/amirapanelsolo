//! Mailbox login protection (ported from Amira Pro
//! `services::mail_login_guard`).
//!
//! Reads the Dovecot (`/var/log/dovecot-info.log`) and Postfix
//! (`/var/log/mail.log`) logs every two minutes — group adm, which the panel
//! user is in (installer/solo/lib/mail_protection.sh) — and records, per
//! mailbox, failed IMAP/POP3/SMTP logins per hour (with their source IPs) and
//! the successful logins per source IP. A botnet guessing one mailbox's
//! password uses each IP only a few times, so fail2ban's per-IP bans miss it;
//! counted per mailbox it stands out.
//!
//! When a mailbox gets `failures` failed logins from at least `ips` IPs within
//! the last hour or two, the panel raises an alert, checks whether the
//! password is a common one or built from the address, and (setting
//! `mail_attack_auto_lock`: `weak` by default, `always`, `off`) locks it to
//! the IPs it logged in from in the last 30 days for 24 hours.
//!
//! A lock is a Dovecot `allow_real_nets` on the mailbox's passdb line
//! (services::dovecot), which also covers SMTP AUTH (Postfix asks Dovecot).
//! Solo uses `allow_real_nets`, not Pro's `allow_nets`: the webmail logs in
//! from 127.0.0.2 and passes the visitor's address with IMAP ID, which
//! `allow_nets` would check — so a locked mailbox would lose its webmail too.
//! `allow_real_nets` checks the connection's own address: loopback for the
//! webmail, the client itself for everyone else.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDateTime, TimeZone, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::EmailConfig;
use crate::error::AppError;
use crate::services::security_alerts;

const SOURCES: &[&str] = &["/var/log/mail.log", "/var/log/dovecot-info.log"];
/// At most this much of a log is read per round.
const MAX_READ: u64 = 64 * 1024 * 1024;
/// On the very first round, this much of the end of each log is read.
const FIRST_READ: u64 = 4 * 1024 * 1024;
const POS_KEY: &str = "mail_login_guard_pos";
const LOCK_MODES: &[&str] = &["known_ips", "webmail_only"];
/// How the reason of a lock this guard sets begins. Locks with another
/// reason are an admin's; the MiraMail link (Solo Full) holds a mailbox's
/// grants only for an admin's lock, never for an automatic one.
pub const AUTO_LOCK_REASON_PREFIX: &str = "Automatic:";
/// The Dovecot master user the webmail logs in with (`<mailbox>*amira-webmail`).
const WEBMAIL_MASTER_SUFFIX: char = '*';

/// Event type (Security → Notifications filters).
pub const EVENT_LOGIN_ATTACK: &str = "mail_login_attack";

// ── Settings ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Settings {
    /// Failed logins within the window that count as an attack.
    pub failures: i64,
    /// ...coming from at least this many different IPs.
    pub ips: i64,
    /// `weak` (lock when the password is weak), `always`, or `off`.
    pub auto_lock: String,
    /// Hours an automatic lock lasts.
    pub lock_hours: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Self { failures: 20, ips: 5, auto_lock: "weak".to_owned(), lock_hours: 24 }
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
    let num = |v: Option<String>, def: i64| v.and_then(|s| s.parse().ok()).unwrap_or(def);
    Settings {
        failures: num(setting(db, "mail_attack_failures").await, d.failures),
        ips: num(setting(db, "mail_attack_ips").await, d.ips),
        auto_lock: setting(db, "mail_attack_auto_lock").await.unwrap_or(d.auto_lock),
        lock_hours: num(setting(db, "mail_attack_lock_hours").await, d.lock_hours),
    }
}

fn validate_settings(s: &Settings) -> Result<(), AppError> {
    if !(3..=10_000).contains(&s.failures) {
        return Err(AppError::Validation("failures must be between 3 and 10000".to_owned()));
    }
    if !(1..=1000).contains(&s.ips) {
        return Err(AppError::Validation("ips must be between 1 and 1000".to_owned()));
    }
    if !["weak", "always", "off"].contains(&s.auto_lock.as_str()) {
        return Err(AppError::Validation("auto_lock must be weak, always or off".to_owned()));
    }
    if !(1..=720).contains(&s.lock_hours) {
        return Err(AppError::Validation("lock_hours must be between 1 and 720".to_owned()));
    }
    Ok(())
}

pub async fn save_settings(db: &PgPool, s: &Settings) -> Result<Settings, AppError> {
    validate_settings(s)?;
    put_setting(db, "mail_attack_failures", &s.failures.to_string()).await?;
    put_setting(db, "mail_attack_ips", &s.ips.to_string()).await?;
    put_setting(db, "mail_attack_auto_lock", &s.auto_lock).await?;
    put_setting(db, "mail_attack_lock_hours", &s.lock_hours.to_string()).await?;
    Ok(settings(db).await)
}

// ── Log parsing ─────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Failed { user: String, ip: String, attempts: i32, at: DateTime<Utc> },
    Login { user: String, ip: String, protocol: String, at: DateTime<Utc> },
}

/// The timestamp a syslog line starts with: RFC 3339 (rsyslog's high
/// precision format) or the traditional `Oct 11 16:43:06` (local time, no
/// year: the current one, or last year when that lands in the future).
fn line_time(line: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let first = line.split_whitespace().next()?;
    if first.len() > 18 && first.as_bytes().get(4) == Some(&b'-') {
        return DateTime::parse_from_rfc3339(first).ok().map(|d| d.with_timezone(&Utc));
    }
    let stamp = line.get(..15)?;
    let parse = |year: i32| {
        NaiveDateTime::parse_from_str(&format!("{year} {stamp}"), "%Y %b %e %H:%M:%S")
            .ok()
            .and_then(|n| chrono::Local.from_local_datetime(&n).earliest())
            .map(|d| d.with_timezone(&Utc))
    };
    let t = parse(now.year())?;
    if t > now + ChronoDuration::days(1) { parse(now.year() - 1) } else { Some(t) }
}

/// The value after `key` up to the next `,`, `>` or whitespace.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = &line[line.find(key)? + key.len()..];
    let end = rest.find(|c: char| c == ',' || c == '>' || c.is_whitespace()).unwrap_or(rest.len());
    Some(&rest[..end]).filter(|v| !v.is_empty())
}

/// The IP in `host[1.2.3.4]` after `marker`.
fn bracket_ip<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    let rest = &line[line.find(marker)? + marker.len()..];
    let open = rest.find('[')?;
    let close = rest[open..].find(']')? + open;
    Some(&rest[open + 1..close])
}

pub(crate) fn parse_line(line: &str, now: DateTime<Utc>) -> Option<Event> {
    // Postfix SMTP AUTH.
    if line.contains("postfix/") && line.contains("sasl_username=") {
        let user = field(line, "sasl_username=")?.to_ascii_lowercase();
        let at = line_time(line, now)?;
        if line.contains("authentication failed") {
            let ip = bracket_ip(line, "warning: ")?.to_owned();
            return Some(Event::Failed { user, ip, attempts: 1, at });
        }
        if line.contains("sasl_method=") {
            let ip = bracket_ip(line, "client=")?.to_owned();
            return Some(Event::Login { user, ip, protocol: "smtp".to_owned(), at });
        }
        return None;
    }
    // Dovecot imap-login / pop3-login / managesieve-login.
    let login_at = line.find("-login: ")?;
    let protocol = line[..login_at].rsplit(|c: char| c.is_whitespace()).next()?.to_owned();
    let raw_user = field(line, "user=<")?.to_ascii_lowercase();
    // The webmail opens mailboxes as "<mailbox>*amira-webmail" (Dovecot
    // master user); its IMAP ID makes rip the visitor's address.
    let (user, via_master) = match raw_user.split_once(WEBMAIL_MASTER_SUFFIX) {
        Some((u, _)) => (u.to_owned(), true),
        None => (raw_user, false),
    };
    let ip = field(line, "rip=")?.to_owned();
    let at = line_time(line, now)?;
    if let Some(i) = line.find("auth failed, ") {
        if via_master {
            return None; // the panel's own master login, not a guess at the mailbox
        }
        let attempts = line[i + 13..].split_whitespace().next()?.parse().ok()?;
        return Some(Event::Failed { user, ip, attempts, at });
    }
    if line[login_at..].contains("Login: user=<") {
        let loopback = ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback());
        let protocol = if via_master || loopback { "webmail".to_owned() } else { protocol };
        return Some(Event::Login { user, ip, protocol, at });
    }
    None
}

// ── Incremental log reading ─────────────────────────────────────────

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct Pos {
    ino: u64,
    off: u64,
}

/// Complete lines of `path` from `from` (at most MAX_READ); returns them and
/// the offset after the last complete line.
fn read_from(path: &str, from: u64) -> std::io::Result<(String, u64)> {
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    if from >= len {
        return Ok((String::new(), from.min(len)));
    }
    f.seek(SeekFrom::Start(from))?;
    let mut buf = Vec::new();
    f.take((len - from).min(MAX_READ)).read_to_end(&mut buf)?;
    let end = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    buf.truncate(end);
    Ok((String::from_utf8_lossy(&buf).into_owned(), from + end as u64))
}

/// New lines of every source since the last round, following rotation
/// (the rest of `<log>.1` when the file was rotated in between).
fn read_new(positions: &mut HashMap<String, Pos>) -> String {
    let mut out = String::new();
    for path in SOURCES {
        let Ok(meta) = std::fs::metadata(path) else { continue };
        let ino = meta.ino();
        let saved = positions.get(*path).copied();
        let start = match saved {
            None => meta.len().saturating_sub(FIRST_READ),
            Some(p) if p.ino == ino && p.off <= meta.len() => p.off,
            Some(p) => {
                let rotated = format!("{path}.1");
                if std::fs::metadata(&rotated).is_ok_and(|m| m.ino() == p.ino) {
                    if let Ok((text, _)) = read_from(&rotated, p.off) {
                        out.push_str(&text);
                    }
                }
                0
            }
        };
        match read_from(path, start) {
            Ok((text, off)) => {
                // A first read may start mid-line: drop the partial first line.
                let text = if saved.is_none() && start > 0 {
                    text.split_once('\n').map_or("", |(_, r)| r).to_owned()
                } else {
                    text
                };
                out.push_str(&text);
                positions.insert((*path).to_owned(), Pos { ino, off });
            }
            Err(e) => tracing::debug!(path, error = %e, "mail login guard: log not readable"),
        }
    }
    out
}

// ── Recording ───────────────────────────────────────────────────────

fn hour_of(t: DateTime<Utc>) -> DateTime<Utc> {
    t.with_minute(0).and_then(|t| t.with_second(0)).and_then(|t| t.with_nanosecond(0)).unwrap_or(t)
}

type Failures = HashMap<(String, DateTime<Utc>), (i32, HashSet<String>)>;
type Logins = HashMap<(String, String), (String, DateTime<Utc>, DateTime<Utc>, i32)>;


pub(crate) async fn uncounted_nets(_db: &PgPool) -> Vec<ipnetwork::IpNetwork> {
    Vec::new()
}


pub(crate) fn link_check_user(_user: &str) -> bool {
    false
}

/// Whether `ip` (as the log writes it) is inside one of `nets`.
pub(crate) fn uncounted(nets: &[ipnetwork::IpNetwork], ip: &str) -> bool {
    !nets.is_empty()
        && ip
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| nets.iter().any(|n| n.contains(a.to_canonical())))
}

/// Failed logins per (mailbox, hour) and logins per (mailbox, IP) of the
/// mailboxes in `mailboxes`; failures from `uncounted_from` are left out.
fn tally(
    text: &str,
    mailboxes: &HashSet<String>,
    now: DateTime<Utc>,
    uncounted_from: &[ipnetwork::IpNetwork],
) -> (Failures, Logins) {
    let mut failures: Failures = HashMap::new();
    let mut logins: Logins = HashMap::new();
    for line in text.lines() {
        match parse_line(line, now) {
            Some(Event::Failed { user, ip, attempts, at })
                if mailboxes.contains(&user) && !uncounted(uncounted_from, &ip) =>
            {
                let e = failures.entry((user, hour_of(at))).or_default();
                e.0 += attempts;
                if e.1.len() < 500 {
                    e.1.insert(ip);
                }
            }
            Some(Event::Login { user, ip, protocol, at }) if mailboxes.contains(&user) => {
                let e = logins.entry((user, ip)).or_insert((protocol.clone(), at, at, 0));
                e.0 = protocol;
                e.1 = e.1.min(at);
                e.2 = e.2.max(at);
                e.3 += 1;
            }
            _ => {}
        }
    }
    (failures, logins)
}

async fn record(db: &PgPool, text: &str) -> Result<(), AppError> {
    let mailboxes: HashSet<String> = sqlx::query_scalar::<_, String>("SELECT lower(email) FROM email_accounts")
        .fetch_all(db)
        .await?
        .into_iter()
        .collect();
    let uncounted_from = uncounted_nets(db).await;
    let (failures, logins) = tally(text, &mailboxes, Utc::now(), &uncounted_from);
    for ((email, hour), (count, ips)) in failures {
        let ips: Vec<String> = ips.into_iter().collect();
        sqlx::query(
            "INSERT INTO mail_login_failures (email, hour, failures, ips) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (email, hour) DO UPDATE SET failures = mail_login_failures.failures + EXCLUDED.failures, \
             ips = (SELECT COALESCE(array_agg(DISTINCT x), '{}') FROM (SELECT unnest(mail_login_failures.ips || EXCLUDED.ips) x LIMIT 500) s)",
        )
        .bind(&email)
        .bind(hour)
        .bind(count)
        .bind(&ips)
        .execute(db)
        .await?;
    }
    for ((email, ip), (protocol, first, last, count)) in logins {
        // Solo has no IP-to-country database; the column stays empty.
        sqlx::query(
            "INSERT INTO mail_logins (email, ip, protocol, country, first_seen, last_seen, logins) VALUES ($1, $2, $3, NULL, $4, $5, $6) \
             ON CONFLICT (email, ip) DO UPDATE SET protocol = EXCLUDED.protocol, \
             first_seen = LEAST(mail_logins.first_seen, EXCLUDED.first_seen), last_seen = GREATEST(mail_logins.last_seen, EXCLUDED.last_seen), \
             logins = mail_logins.logins + EXCLUDED.logins",
        )
        .bind(&email)
        .bind(&ip)
        .bind(&protocol)
        .bind(first)
        .bind(last)
        .bind(count)
        .execute(db)
        .await?;
    }
    Ok(())
}

// ── Weak passwords ──────────────────────────────────────────────────

/// Passwords botnets try first.
const COMMON: &[&str] = &[
    "123456", "12345678", "123456789", "1234567890", "12345", "1234", "111111", "000000", "123123", "123321",
    "654321", "666666", "888888", "88888888", "999999", "112233", "121212", "11111111", "password", "Password",
    "password1", "Password1", "password123", "Password123", "Password@123", "P@ssw0rd", "p@ssw0rd", "P@ssword1",
    "passw0rd", "Passw0rd", "pass", "pass123", "pass1234", "Pass@123", "Pass@1234", "qwerty", "qwerty123",
    "Qwerty123", "Qwerty@123", "qwertyuiop", "abc123", "Abc@123", "abcd1234", "Abcd1234", "Abcd@1234",
    "1q2w3e4r", "1q2w3e4r5t", "1qaz2wsx", "zaq12wsx", "q1w2e3r4", "asdf1234", "asdfgh", "1234qwer", "Aa123456",
    "aa123456", "a123456", "admin", "admin123", "Admin123", "Admin@123", "administrator", "welcome", "Welcome1",
    "Welcome@123", "welcome123", "iloveyou", "letmein", "changeme", "secret", "default", "hello", "hello123",
    "sunshine", "monkey", "dragon", "football", "master", "superman", "computer", "internet", "google",
    "office", "office123", "company", "email", "email123", "mail", "mail123", "info", "info123", "test",
    "test123", "guest", "user", "user123", "lao123", "laos", "laos123", "laos2024", "laos2025", "laos2026",
    "vientiane", "Vientiane1", "vientiane123", "sabaidee", "sabaidee123", "lao12345",
];

const SUFFIXES: &[&str] = &[
    "", "1", "12", "123", "1234", "12345", "123456", "@123", "@1234", "@12345", "!", "#123", "2024", "2025",
    "2026", "@2024", "@2025", "@2026",
];

/// Common passwords plus ones built from the address (`info@shop.la` →
/// `info123`, `Shop@2025`, ...).
fn candidates(email: &str) -> Vec<String> {
    let (local, domain) = email.split_once('@').unwrap_or((email, ""));
    let label = domain.split('.').next().unwrap_or("");
    let mut out: Vec<String> = COMMON.iter().map(|s| (*s).to_owned()).collect();
    for base in [local, label, domain] {
        if base.len() < 2 {
            continue;
        }
        let mut cap = base.to_owned();
        if let Some(f) = cap.get_mut(..1) {
            f.make_ascii_uppercase();
        }
        for s in SUFFIXES {
            out.push(format!("{base}{s}"));
            out.push(format!("{cap}{s}"));
        }
    }
    out.push(email.to_owned());
    let mut seen = HashSet::new();
    out.retain(|c| seen.insert(c.clone()));
    out
}

/// Whether `password` matches a mailbox's stored hash: `Some(true)` /
/// `Some(false)` when the panel could check it (bcrypt, SHA-512-CRYPT,
/// SHA-256-CRYPT, in a form the libraries take), `None` when it cannot
/// tell: another scheme, or a hash Dovecot (libxcrypt) takes but the
/// libraries refuse as a format (e.g. `$6$rounds=` below 1000, bcrypt with
/// non-canonical last bits from an import). CPU-bound (bcrypt): call from
/// a blocking thread.
pub(crate) fn stored_password_matches(password: &str, hash: &str) -> Option<bool> {
    let bare = hash
        .trim_start_matches("{BLF-CRYPT}")
        .trim_start_matches("{SHA512-CRYPT}")
        .trim_start_matches("{SHA256-CRYPT}")
        .trim_start_matches("{CRYPT}");
    // sha-crypt does not export its error type in this build: a mismatch
    // is told from a format or parameter error by its Debug name.
    let crypt = |r: Result<(), _>| match r {
        Ok(()) => Some(true),
        Err(e) if format!("{e:?}") == "HashMismatch" => Some(false),
        Err(_) => None,
    };
    if bare.starts_with("$2") {
        bcrypt::verify(password, bare).ok()
    } else if bare.starts_with("$6$") {
        crypt(sha_crypt::sha512_check(password, bare))
    } else if bare.starts_with("$5$") {
        crypt(sha_crypt::sha256_check(password, bare))
    } else {
        None
    }
}

fn verify(password: &str, hash: &str) -> bool {
    let hash = hash
        .trim_start_matches("{BLF-CRYPT}")
        .trim_start_matches("{SHA512-CRYPT}")
        .trim_start_matches("{SHA256-CRYPT}")
        .trim_start_matches("{CRYPT}");
    if hash.starts_with("$2") {
        bcrypt::verify(password, hash).unwrap_or(false)
    } else if hash.starts_with("$6$") {
        sha_crypt::sha512_check(password, hash).is_ok()
    } else if hash.starts_with("$5$") {
        sha_crypt::sha256_check(password, hash).is_ok()
    } else {
        false
    }
}

/// Whether the mailbox password is one of [`candidates`] (CPU-bound: runs
/// on blocking threads, four at a time). `None` when the hash type is not
/// one the panel can test.
pub async fn password_is_weak(email: &str, hash: &str) -> Option<bool> {
    let h = hash.trim_start_matches(|c: char| c != '$');
    if !(h.starts_with("$2") || h.starts_with("$6$") || h.starts_with("$5$")) {
        return None;
    }
    let list = candidates(email);
    let hash = hash.to_owned();
    tokio::task::spawn_blocking(move || {
        let chunk = list.len().div_ceil(4).max(1);
        std::thread::scope(|s| {
            let handles: Vec<_> = list.chunks(chunk).map(|c| s.spawn(|| c.iter().any(|p| verify(p, &hash)))).collect();
            handles.into_iter().any(|h| h.join().unwrap_or(false))
        })
    })
    .await
    .ok()
}

/// Check one mailbox's password and store the result.
pub async fn check_password(db: &PgPool, email_id: Uuid) -> Result<Option<bool>, AppError> {
    let (email, hash): (String, String) =
        sqlx::query_as("SELECT email, password_hash FROM email_accounts WHERE id = $1")
            .bind(email_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;
    let weak = password_is_weak(&email.to_ascii_lowercase(), &hash).await;
    sqlx::query("UPDATE email_accounts SET password_weak = $2 WHERE id = $1")
        .bind(email_id)
        .bind(weak)
        .execute(db)
        .await?;
    Ok(weak)
}

// ── Locks ───────────────────────────────────────────────────────────

async fn rebuild_dovecot(db: &PgPool, email: Option<&EmailConfig>) -> Result<(), AppError> {
    let cfg = email.ok_or_else(|| AppError::Validation("Email is not configured on this server".to_owned()))?;
    crate::services::dovecot::rebuild_and_reload(db, cfg).await
}

/// The mailbox id of an address (case-insensitive).
pub async fn find_by_address(db: &PgPool, email: &str) -> Result<Uuid, AppError> {
    sqlx::query_scalar("SELECT id FROM email_accounts WHERE lower(email) = lower($1)")
        .bind(email.trim())
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Lock (or with `mode` None unlock) a mailbox's logins.
pub async fn set_lock(
    db: &PgPool,
    email_config: Option<&EmailConfig>,
    email_id: Uuid,
    mode: Option<&str>,
    hours: Option<i64>,
    reason: &str,
) -> Result<(), AppError> {
    if let Some(m) = mode {
        if !LOCK_MODES.contains(&m) {
            return Err(AppError::Validation("mode must be known_ips or webmail_only".to_owned()));
        }
    }
    if let Some(h) = hours {
        if !(1..=720).contains(&h) {
            return Err(AppError::Validation("hours must be between 1 and 720 (or empty: until unlocked)".to_owned()));
        }
    }
    let until = hours.map(|h| Utc::now() + ChronoDuration::hours(h));
    if mode.is_none() {
        // Unlock also lifts the locks for single shared addresses
        // (services::mail_shared_ip); the rebuild below applies it.
        sqlx::query("DELETE FROM mail_address_locks WHERE email = (SELECT lower(email) FROM email_accounts WHERE id = $1)")
            .bind(email_id)
            .execute(db)
            .await?;
    }
    let r = sqlx::query(
        "UPDATE email_accounts SET login_lock = $2, login_lock_until = $3, login_lock_reason = $4, updated_at = NOW() WHERE id = $1",
    )
    .bind(email_id)
    .bind(mode)
    .bind(mode.and(until))
    .bind(mode.map(|_| reason))
    .execute(db)
    .await;
    let r = match r {
        Ok(r) => r,
        Err(e) => {
            // Committed or not, unknown: grants an admin's lock ends follow.
            crate::services::dovecot::mailbox_grants_follow(db);
            return Err(e.into());
        }
    };
    if r.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    if email_config.is_none() {
        // No Dovecot rebuild to carry it: MiraMail grants follow here.
        crate::services::dovecot::mailbox_grants_follow(db);
    }
    rebuild_dovecot(db, email_config).await
}

// ── Views ───────────────────────────────────────────────────────────

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct MailboxRow {
    pub id: Uuid,
    pub email: String,
    pub failures_24h: i64,
    pub ips_24h: i64,
    pub last_failure: Option<DateTime<Utc>>,
    pub last_login: Option<DateTime<Utc>>,
    pub last_login_ip: Option<String>,
    pub last_login_country: Option<String>,
    pub attack_detected_at: Option<DateTime<Utc>>,
    pub login_lock: Option<String>,
    pub login_lock_until: Option<DateTime<Utc>>,
    pub login_lock_reason: Option<String>,
    pub password_weak: Option<bool>,
    /// Attack detected in the last 24 hours.
    pub under_attack: bool,
}

const ROW_SQL: &str = r#"
    SELECT a.id, a.email,
           COALESCE(f.failures, 0) AS failures_24h, COALESCE(f.ips, 0) AS ips_24h, f.last_failure,
           l.last_seen AS last_login, l.ip AS last_login_ip, l.country AS last_login_country,
           a.attack_detected_at,
           CASE WHEN a.login_lock_until IS NULL OR a.login_lock_until > NOW() THEN a.login_lock END AS login_lock,
           a.login_lock_until, a.login_lock_reason, a.password_weak,
           COALESCE(a.attack_detected_at > NOW() - INTERVAL '24 hours', FALSE) AS under_attack
    FROM email_accounts a
    LEFT JOIN LATERAL (
        SELECT SUM(failures)::bigint AS failures, MAX(hour) AS last_failure,
               (SELECT COUNT(DISTINCT ip) FROM mail_login_failures f2, unnest(f2.ips) ip
                 WHERE lower(f2.email) = lower(a.email) AND f2.hour > NOW() - INTERVAL '24 hours')::bigint AS ips
        FROM mail_login_failures f1 WHERE lower(f1.email) = lower(a.email) AND f1.hour > NOW() - INTERVAL '24 hours'
    ) f ON TRUE
    LEFT JOIN LATERAL (
        SELECT ip, country, last_seen FROM mail_logins m
        WHERE lower(m.email) = lower(a.email) AND m.protocol <> 'webmail'
        ORDER BY last_seen DESC LIMIT 1
    ) l ON TRUE
"#;

/// Mailboxes with failed logins in the last 24 h, a lock, a weak password or
/// a recent attack (every mailbox with `all`); worst first.
pub async fn list(db: &PgPool, all: bool) -> Result<Vec<MailboxRow>, AppError> {
    let sql = format!(
        "{ROW_SQL} WHERE ($1 OR COALESCE(f.failures, 0) > 0 OR a.login_lock IS NOT NULL OR a.password_weak IS TRUE \
         OR a.attack_detected_at > NOW() - INTERVAL '7 days') \
         ORDER BY under_attack DESC, failures_24h DESC, a.email LIMIT 1000"
    );
    Ok(sqlx::query_as::<_, MailboxRow>(&sql).bind(all).fetch_all(db).await?)
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct HourRow {
    pub hour: DateTime<Utc>,
    pub failures: i32,
    pub ips: i32,
    /// Up to 20 of the IPs.
    pub sample_ips: Vec<String>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct LoginRow {
    pub ip: String,
    pub protocol: String,
    pub country: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub logins: i32,
}

#[derive(Debug, Serialize)]
pub struct MailboxDetail {
    #[serde(flatten)]
    pub row: MailboxRow,
    /// Failed logins per hour, last 48 hours.
    pub hours: Vec<HourRow>,
    /// Successful logins per source IP, most recent first.
    pub logins: Vec<LoginRow>,
    /// Source addresses this mailbox is locked for (wrong passwords from a
    /// trusted shared address; services::mail_shared_ip).
    pub address_locks: Vec<crate::services::mail_shared_ip::AddressLock>,
}

pub async fn detail(db: &PgPool, email_id: Uuid) -> Result<MailboxDetail, AppError> {
    let row = sqlx::query_as::<_, MailboxRow>(&format!("{ROW_SQL} WHERE a.id = $1"))
        .bind(email_id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)?;
    let hours = sqlx::query_as::<_, HourRow>(
        "SELECT hour, failures, cardinality(ips) AS ips, ips[1:20] AS sample_ips FROM mail_login_failures \
         WHERE lower(email) = lower($1) AND hour > NOW() - INTERVAL '48 hours' ORDER BY hour DESC",
    )
    .bind(&row.email)
    .fetch_all(db)
    .await?;
    let logins = sqlx::query_as::<_, LoginRow>(
        "SELECT ip, protocol, country, first_seen, last_seen, logins FROM mail_logins \
         WHERE lower(email) = lower($1) ORDER BY last_seen DESC LIMIT 50",
    )
    .bind(&row.email)
    .fetch_all(db)
    .await?;
    let address_locks = crate::services::mail_shared_ip::locks(db, Some(&row.email)).await.unwrap_or_default();
    Ok(MailboxDetail { row, hours, logins, address_locks })
}

// ── Detection ───────────────────────────────────────────────────────

/// Lock a mailbox to its known IPs for `hours` — only when no lock is in
/// force when the row is written: a lock an admin set meanwhile (after
/// [`detect`] looked) is never replaced. `true`: this lock was set.
pub(crate) async fn auto_lock(db: &PgPool, id: Uuid, hours: i64, reason: &str) -> Result<bool, AppError> {
    Ok(sqlx::query(
        "UPDATE email_accounts SET login_lock = 'known_ips', login_lock_until = NOW() + make_interval(hours => $2::int), \
                login_lock_reason = $3 \
         WHERE id = $1 AND (login_lock IS NULL OR (login_lock_until IS NOT NULL AND login_lock_until <= NOW()))",
    )
    .bind(id)
    .bind(i32::try_from(hours).unwrap_or(24))
    .bind(reason)
    .execute(db)
    .await?
    .rows_affected()
        > 0)
}

fn should_lock(auto_lock: &str, weak: Option<bool>) -> bool {
    match auto_lock {
        "always" => true,
        "weak" => weak == Some(true),
        _ => false,
    }
}

async fn detect(db: &PgPool, email_config: Option<&EmailConfig>) -> Result<(), AppError> {
    let s = settings(db).await;
    let hits: Vec<(Uuid, String, Uuid, i64, i64)> = sqlx::query_as(
        "SELECT a.id, a.email, a.account_id, f.failures, f.ips FROM email_accounts a JOIN LATERAL ( \
            SELECT SUM(failures)::bigint AS failures, \
                   (SELECT COUNT(DISTINCT ip) FROM mail_login_failures f2, unnest(f2.ips) ip \
                     WHERE lower(f2.email) = lower(a.email) AND f2.hour >= date_trunc('hour', NOW()) - INTERVAL '1 hour')::bigint AS ips \
            FROM mail_login_failures f1 WHERE lower(f1.email) = lower(a.email) AND f1.hour >= date_trunc('hour', NOW()) - INTERVAL '1 hour' \
         ) f ON TRUE \
         WHERE f.failures >= $1 AND f.ips >= $2 \
           AND (a.attack_detected_at IS NULL OR a.attack_detected_at < NOW() - INTERVAL '12 hours')",
    )
    .bind(s.failures)
    .bind(s.ips)
    .fetch_all(db)
    .await?;
    let mut relock = false;
    for (id, email, account_id, failures, ips) in hits {
        sqlx::query("UPDATE email_accounts SET attack_detected_at = NOW() WHERE id = $1").bind(id).execute(db).await?;
        let weak = check_password(db, id).await.ok().flatten();
        let already_locked: bool = sqlx::query_scalar(
            "SELECT login_lock IS NOT NULL AND (login_lock_until IS NULL OR login_lock_until > NOW()) FROM email_accounts WHERE id = $1",
        )
        .bind(id)
        .fetch_one(db)
        .await?;
        let mut locked = false;
        if should_lock(&s.auto_lock, weak) && !already_locked && email_config.is_some() {
            let reason = format!(
                "{AUTO_LOCK_REASON_PREFIX} {failures} failed logins from {ips} IPs{}",
                if weak == Some(true) { " on a weak password" } else { "" }
            );
            locked = auto_lock(db, id, s.lock_hours, &reason).await?;
            relock |= locked;
        }
        let mut message = format!(
            "Password guessing on {email}: {failures} failed logins from {ips} different IPs in the last hour or two."
        );
        match weak {
            Some(true) => message.push_str(" Its password is a common one or built from the address: change it now."),
            Some(false) => message.push_str(" The password is not a common one."),
            None => {}
        }
        if locked {
            message.push_str(&format!(
                " Logins are limited to the IPs it used in the last 30 days for {} hours (webmail keeps working).",
                s.lock_hours
            ));
        }
        let severity = if weak == Some(true) { "critical" } else { "warning" };
        let details = json!({ "message": message, "email": email, "failures": failures, "ips": ips, "password_weak": weak, "locked": locked });
        if let Err(e) = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('mail_login_attack', $1, $2, $3)")
            .bind(severity)
            .bind(&message)
            .bind(&details)
            .execute(db)
            .await
        {
            tracing::error!(error = %e, "could not record a mail login alert");
        }
        security_alerts::raise_or_log(
            db,
            &security_alerts::Alert {
                event_type: EVENT_LOGIN_ATTACK,
                severity: if weak == Some(true) { "high" } else { "medium" },
                source: "mail_login_guard",
                account_id: Some(account_id),
                details,
                subject: format!("Password guessing on {email}"),
                body: message.clone(),
            },
        )
        .await;
        tracing::warn!(message, "mail login attack");
    }

    // Locks that ran out.
    let expired = sqlx::query(
        // Rows locked in address order first (the order every multi-mailbox
        // change takes: the link's triggers end grants per mailbox).
        "UPDATE email_accounts SET login_lock = NULL, login_lock_until = NULL, login_lock_reason = NULL \
         WHERE id IN (SELECT id FROM email_accounts WHERE login_lock IS NOT NULL AND login_lock_until <= NOW() \
                      ORDER BY lower(email) FOR UPDATE)",
    )
    .execute(db)
    .await?
    .rows_affected();
    if relock || expired > 0 {
        rebuild_dovecot(db, email_config).await?;
    }
    Ok(())
}

async fn round(db: &PgPool, email_config: Option<&EmailConfig>) -> Result<(), AppError> {
    let mut positions: HashMap<String, Pos> =
        setting(db, POS_KEY).await.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
    let (text, positions) = tokio::task::spawn_blocking(move || {
        let text = read_new(&mut positions);
        (text, positions)
    })
    .await
    .map_err(|e| AppError::Internal(format!("log reader: {e}")))?;
    record(db, &text).await?;
    // Shared addresses (services::mail_shared_ip) from the same text. A
    // failure there leaves its fail2ban file to go stale: fail2ban then
    // counts every failure, as before.
    if let Err(e) = crate::services::mail_shared_ip::round(db, email_config, &text).await {
        tracing::warn!(error = %e, "mail shared address round failed");
    }
    put_setting(db, POS_KEY, &serde_json::to_string(&positions).unwrap_or_default()).await?;
    detect(db, email_config).await?;
    sqlx::query("DELETE FROM mail_login_failures WHERE hour < NOW() - INTERVAL '30 days'").execute(db).await?;
    sqlx::query("DELETE FROM mail_logins WHERE last_seen < NOW() - INTERVAL '90 days'").execute(db).await?;
    Ok(())
}

/// Background task: a round every 2 minutes.
pub async fn run(db: PgPool, email_config: Option<EmailConfig>) {
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        if let Err(e) = round(&db, email_config.as_ref()).await {
            tracing::warn!(error = %e, "mail login guard round failed");
        }
        tokio::time::sleep(Duration::from_secs(120)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 10, 26, 12, 0, 0).unwrap()
    }

    #[test]
    fn postfix_failed_and_success() {
        let l = "2026-10-25T00:04:47.319370+00:00 solo postfix/submission/smtpd[545938]: warning: unknown[198.51.100.88]: SASL LOGIN authentication failed: (reason unavailable), sasl_username=Info@Example.la";
        assert_eq!(
            parse_line(l, now()),
            Some(Event::Failed {
                user: "info@example.la".into(),
                ip: "198.51.100.88".into(),
                attempts: 1,
                at: Utc.with_ymd_and_hms(2026, 10, 25, 0, 4, 47).unwrap() + ChronoDuration::microseconds(319_370)
            })
        );
        let l = "2026-10-25T01:00:00+00:00 solo postfix/submission/smtpd[1]: 4AbC: client=unknown[203.0.113.27], sasl_method=PLAIN, sasl_username=noreply@example.la";
        assert!(matches!(parse_line(l, now()), Some(Event::Login { ref ip, ref protocol, .. }) if ip == "203.0.113.27" && protocol == "smtp"));
    }

    #[test]
    fn dovecot_failed_and_login() {
        let l = "Oct 24 13:41:45 imap-login: Info: Disconnected: Connection closed (auth failed, 3 attempts in 2 secs): user=<info@example.la>, method=PLAIN, rip=203.0.113.82, lip=198.51.100.112, TLS, session=<x>";
        assert!(matches!(parse_line(l, now()), Some(Event::Failed { attempts: 3, ref ip, .. }) if ip == "203.0.113.82"));
        let l = "Oct 11 16:43:06 imap-login: Info: Login: user=<a@b.la>, method=PLAIN, rip=203.0.113.27, lip=198.51.100.112, mpid=544963, TLS, session=<z>";
        assert!(matches!(parse_line(l, now()), Some(Event::Login { ref protocol, .. }) if protocol == "imap"));
        let l = "Oct 11 16:43:06 imap-login: Info: Login: user=<a@b.la>, method=PLAIN, rip=127.0.0.2, lip=127.0.0.1, mpid=5, session=<z>";
        assert!(matches!(parse_line(l, now()), Some(Event::Login { ref protocol, .. }) if protocol == "webmail"));
        assert_eq!(parse_line("Oct 11 16:43:06 imap(a@b.la)<1><x>: Info: Logged out in=1 out=2", now()), None);
    }

    #[test]
    fn webmail_master_logins_are_the_mailbox_via_webmail() {
        // The webmail passes the visitor's IP with IMAP ID, so rip is public.
        let l = "Oct 11 16:43:06 imap-login: Info: Login: user=<a@b.la*amira-webmail>, method=PLAIN, rip=203.0.113.9, lip=127.0.0.1, mpid=5, session=<z>";
        assert!(matches!(parse_line(l, now()),
            Some(Event::Login { ref user, ref protocol, ref ip, .. }) if user == "a@b.la" && protocol == "webmail" && ip == "203.0.113.9"));
        let l = "Oct 11 16:43:06 imap-login: Info: Disconnected (auth failed, 1 attempts in 2 secs): user=<a@b.la*amira-webmail>, method=PLAIN, rip=203.0.113.9, lip=127.0.0.1";
        assert_eq!(parse_line(l, now()), None);
    }

    #[test]
    fn hash_formats_the_libraries_refuse_are_cannot_tell() {
        // Dovecot (libxcrypt) takes these; the panel cannot check them, so
        // it must not call a right password wrong.
        let low_rounds = "$6$rounds=500$saltsalt$Ug2D4bAJ5IZh5WMRSGq7hQp0sMDLcUf1hIMWiZEgZ0tC4Qo9yJR5JzFxBuJmZ8dKw8iN2V2dJ0YQ7Yh5P1bX9.";
        assert_eq!(stored_password_matches("anything", low_rounds), None);
        let good = bcrypt::hash_with_salt("secret", 4, *b"0123456789abcdef").unwrap().format_for_version(bcrypt::Version::TwoY);
        assert_eq!(stored_password_matches("secret", &good), Some(true));
        assert_eq!(stored_password_matches("wrong", &good), Some(false));
        // The same hash with non-zero unused bits in its last character.
        let mut odd = good.clone();
        let last = odd.pop().unwrap();
        let alphabet = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let i = alphabet.find(last).unwrap();
        odd.push(alphabet.as_bytes()[(i & !3) | 1] as char);
        assert_ne!(stored_password_matches("wrong", &odd), Some(true));
        assert_ne!(stored_password_matches("secret", &odd), Some(false), "{odd}");
        assert_eq!(stored_password_matches("x", "$1$salt$abc"), None);
    }

    #[test]
    fn tally_counts_only_known_mailboxes() {
        let text = "Oct 26 11:10:00 imap-login: Info: Disconnected (auth failed, 2 attempts in 2 secs): user=<a@b.la>, method=PLAIN, rip=1.1.1.1, lip=2.2.2.2\n\
                    Oct 26 11:20:00 imap-login: Info: Disconnected (auth failed, 1 attempts in 2 secs): user=<A@B.la>, method=PLAIN, rip=1.1.1.2, lip=2.2.2.2\n\
                    Oct 26 11:20:00 imap-login: Info: Disconnected (auth failed, 9 attempts in 2 secs): user=<nobody@b.la>, method=PLAIN, rip=1.1.1.3, lip=2.2.2.2\n";
        let boxes: HashSet<String> = ["a@b.la".to_owned()].into_iter().collect();
        let (f, l) = tally(text, &boxes, now(), &[]);
        assert!(l.is_empty());
        assert_eq!(f.len(), 1);
        let (count, ips) = f.values().next().unwrap();
        assert_eq!(*count, 3);
        assert_eq!(ips.len(), 2);
        // Failures from an uncounted network (the paired MiraMail peer) are
        // left out; the rest still counts.
        let peer: Vec<ipnetwork::IpNetwork> = vec!["1.1.1.2/32".parse().unwrap()];
        let (f, _) = tally(text, &boxes, now(), &peer);
        let (count, ips) = f.values().next().unwrap();
        assert_eq!(*count, 2);
        assert_eq!(ips.len(), 1);
        assert!(uncounted(&peer, "1.1.1.2"));
        assert!(uncounted(&peer, "::ffff:1.1.1.2"));
        assert!(!uncounted(&peer, "1.1.1.3"));
        assert!(!uncounted(&[], "1.1.1.2"));
    }

    #[test]
    fn year_less_timestamps_never_land_in_the_future() {
        let t = line_time("Dec 31 23:00:00 imap-login: x", now()).unwrap();
        assert_eq!(t.year(), 2025);
        let t = line_time("Oct 26 11:00:00 imap-login: x", now()).unwrap();
        assert_eq!(t.year(), 2026);
    }

    #[test]
    fn candidates_cover_address_variants() {
        let c = candidates("info@exampletravel.com");
        for p in ["info123", "Info@2025", "exampletravel", "Exampletravel123", "123456", "info@exampletravel.com"] {
            assert!(c.iter().any(|x| x == p), "{p}");
        }
        assert_eq!(c.len(), c.iter().collect::<HashSet<_>>().len());
    }

    #[test]
    fn verify_known_hashes() {
        let h = sha_crypt::sha512_simple("info123", &sha_crypt::Sha512Params::new(5000).unwrap()).unwrap();
        assert!(verify("info123", &h));
        assert!(!verify("info124", &h));
        let b = bcrypt::hash("Welcome1", 4).unwrap();
        assert!(verify("Welcome1", &format!("{{BLF-CRYPT}}{b}")));
    }

    #[test]
    fn auto_lock_modes() {
        assert!(should_lock("always", None));
        assert!(should_lock("weak", Some(true)));
        assert!(!should_lock("weak", Some(false)));
        assert!(!should_lock("weak", None));
        assert!(!should_lock("off", Some(true)));
    }

    #[test]
    fn settings_are_bounded() {
        assert!(validate_settings(&Settings::default()).is_ok());
        assert!(validate_settings(&Settings { failures: 2, ..Settings::default() }).is_err());
        assert!(validate_settings(&Settings { ips: 0, ..Settings::default() }).is_err());
        assert!(validate_settings(&Settings { auto_lock: "sometimes".into(), ..Settings::default() }).is_err());
        assert!(validate_settings(&Settings { lock_hours: 721, ..Settings::default() }).is_err());
    }
}
