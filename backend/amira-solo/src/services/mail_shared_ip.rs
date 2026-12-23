//! Shared addresses in mail login protection (ported from Amira Pro
//! `services::mail_shared_ip`; basic protection, every Solo edition).
//!
//! Offices, schools, hotels, ministries and mobile carriers (CGNAT) put many
//! people behind one public address. fail2ban counts failed logins per
//! address, so one misconfigured device there — a phone signing in hourly
//! with the server name instead of a mailbox — got the whole address banned
//! from IMAP and SMTP for 24 hours, although the same address had hundreds of
//! successful logins (panel.example-hosting.net, 2026-10-30).
//!
//! Per source address, over a window (default 6 h), the panel counts
//! successful mail logins (IMAP, POP3, ManageSieve, SMTP AUTH, webmail — from
//! the Dovecot and Postfix logs that services::mail_login_guard reads every
//! two minutes) and failed ones, split into "username is not a mailbox here"
//! and "wrong password for a real mailbox". Then [`decide`]:
//!
//! * no (or too few) successful logins → `not_shared`: fail2ban exactly as
//!   before;
//! * at least `logins` successful logins by at least `mailboxes` different
//!   mailboxes → a trusted shared address (`shared`): fail2ban does not count
//!   its failures. Unknown usernames → the admin gets one notice per address
//!   and username per day ("probably a mistyped setup"). Wrong passwords for
//!   one or two real mailboxes → only that mailbox is locked for that address
//!   (Dovecot `allow_real_nets` without it), the mailbox and the admin are told;
//! * wrong passwords for 3+ different mailboxes, or more than 5 different
//!   unknown usernames, from a shared address → `spraying`: an attack even
//!   from a good address; banned in the mail jails right away and counted by
//!   fail2ban as before.
//!
//! Successful logins cannot be faked without a correct password, so an
//! attacker's own address never becomes "shared".
//!
//! fail2ban asks `ignorecommand` (installer/solo/lib/mail_protection.sh,
//! `/usr/local/lib/amira-solo/mail-shared-address <ip> <file>`) before it counts a
//! failure. The script answers "ignore" only when `<ip>` is listed in
//! [`STATE_FILE`] and the file is fresh (rewritten every round, at most 15
//! minutes old). Panel down, file missing, stale or unreadable, script
//! missing: fail2ban counts the failure — exactly the old behaviour
//! (fail-closed).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, Duration as ChronoDuration, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;

use crate::error::AppError;
use crate::services::mail_login_guard::{parse_line, Event};
use crate::config::EmailConfig;
use crate::services::security_alerts;

/// Addresses fail2ban must not count failures for (one per line), read by the
/// ignorecommand script as root. Written by the panel user every round.
pub const STATE_FILE: &str = "/opt/amira-solo/data/mail-shared-addresses";
/// Event type (Security → Notifications filters).
pub const EVENT_SHARED_ADDRESS: &str = "mail_shared_address";
/// Wrong passwords for this many different mailboxes from one address is
/// password spraying, even from a shared address.
const SPRAY_MAILBOXES: usize = 3;
/// More different unknown usernames than this from one address is someone
/// guessing addresses, not a mistyped setup.
const MAX_UNKNOWN_USERNAMES: usize = 5;
/// Address locks per mailbox at most (each one is ~32 or ~128 Dovecot
/// network entries); a mailbox guessed from more places is handled by the
/// per-mailbox attack detection (services::mail_login_guard).
pub const MAX_LOCKS_PER_MAILBOX: usize = 16;
/// Failures are only stored for addresses with a successful login within
/// this long (the largest window allowed).
const MAX_WINDOW_HOURS: i64 = 72;

// ── Settings ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Settings {
    /// On by default.
    pub enabled: bool,
    /// Successful logins within the window that make an address trusted (N).
    pub logins: i64,
    /// ...by at least this many different mailboxes (M).
    pub mailboxes: i64,
    /// The window, in hours.
    pub window_hours: i64,
    /// Failures (per username or mailbox, within the window) before the panel
    /// notifies or locks the mailbox for the address.
    pub failures: i64,
    /// How long a mailbox stays locked for the address.
    pub lock_hours: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Self { enabled: true, logins: 3, mailboxes: 2, window_hours: 6, failures: 5, lock_hours: 24 }
    }
}

pub fn validate_settings(s: &Settings) -> Result<(), AppError> {
    let check = |v: i64, lo: i64, hi: i64, what: &str| {
        if (lo..=hi).contains(&v) { Ok(()) } else { Err(AppError::Validation(format!("{what} must be between {lo} and {hi}"))) }
    };
    check(s.logins, 1, 1000, "logins")?;
    check(s.mailboxes, 1, 100, "mailboxes")?;
    check(s.window_hours, 1, MAX_WINDOW_HOURS, "window_hours")?;
    check(s.failures, 2, 100, "failures")?;
    check(s.lock_hours, 1, 720, "lock_hours")
}

// ── Observations ────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    UnknownUser,
    WrongPassword,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::UnknownUser => "unknown_user",
            Self::WrongPassword => "wrong_password",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ok" => Some(Self::Ok),
            "unknown_user" => Some(Self::UnknownUser),
            "wrong_password" => Some(Self::WrongPassword),
            _ => None,
        }
    }
}

/// One login (or failed attempts) from a source address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub ip: String,
    pub user: String,
    pub outcome: Outcome,
    pub protocol: String,
    pub at: DateTime<Utc>,
    pub count: i32,
}

/// The canonical text of an address as fail2ban passes it (`::ffff:1.2.3.4`
/// → `1.2.3.4`, IPv6 compressed lowercase); None for loopback (the panel's
/// own webmail connections, never banned), unspecified or not an address.
pub fn normalize_ip(s: &str) -> Option<String> {
    let ip: IpAddr = s.trim().parse().ok()?;
    let ip = ip.to_canonical();
    (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
}

/// The protocol a log line is about: `smtp` for Postfix, otherwise the word
/// before `-login:` (`imap`, `pop3`, `managesieve`).
fn line_protocol(line: &str) -> String {
    if line.contains("postfix/") {
        return "smtp".to_owned();
    }
    line.find("-login: ")
        .and_then(|i| line[..i].rsplit(|c: char| c.is_whitespace()).next())
        .filter(|p| !p.is_empty())
        .map_or_else(|| "imap".to_owned(), str::to_owned)
}

/// The observation of one log line, given the mailboxes that exist here
/// (lowercase). The webmail opens mailboxes as `<mailbox>*amira-webmail`
/// (Dovecot master user) after it checked the password itself: a success is
/// the mailbox's, a failure is the panel's own and is skipped.
pub fn observe(line: &str, mailboxes: &HashSet<String>, now: DateTime<Utc>) -> Option<Observation> {
    let event = parse_line(line, now)?;
    let (user, ip, at, ok, count, protocol) = match event {
        Event::Login { user, ip, protocol, at } => (user, ip, at, true, 1, protocol),
        Event::Failed { user, ip, attempts, at } => (user, ip, at, false, attempts.max(1), line_protocol(line)),
    };
    let ip = normalize_ip(&ip)?;
    let (user, via_master) = match user.split_once('*') {
        Some((u, _)) => (u.to_owned(), true),
        None => (user, false),
    };
    if user.is_empty() || (via_master && !ok) {
        return None;
    }
    let outcome = if ok {
        Outcome::Ok
    } else if mailboxes.contains(&user) {
        Outcome::WrongPassword
    } else {
        Outcome::UnknownUser
    };
    let protocol = if via_master { "webmail".to_owned() } else { protocol };
    Some(Observation { ip, user, outcome, protocol, at, count })
}

// ── Tally and decision ──────────────────────────────────────────────

/// Failures of one username (or mailbox) from one address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Fail {
    pub count: i64,
    pub protocols: BTreeSet<String>,
}

/// Everything one address did within the window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Tally {
    pub good_logins: i64,
    /// Mailboxes with a successful login.
    pub mailboxes: BTreeSet<String>,
    /// Failed logins with a username that is not a mailbox here.
    pub unknown: BTreeMap<String, Fail>,
    /// Wrong passwords per real mailbox.
    pub wrong: BTreeMap<String, Fail>,
}

impl Tally {
    pub fn unknown_failures(&self) -> i64 {
        self.unknown.values().map(|f| f.count).sum()
    }

    pub fn wrong_failures(&self) -> i64 {
        self.wrong.values().map(|f| f.count).sum()
    }

    fn add(&mut self, user: &str, outcome: Outcome, protocol: &str, count: i64) {
        let slot = match outcome {
            Outcome::Ok => {
                self.good_logins += count;
                self.mailboxes.insert(user.to_owned());
                return;
            }
            Outcome::UnknownUser => self.unknown.entry(user.to_owned()).or_default(),
            Outcome::WrongPassword => self.wrong.entry(user.to_owned()).or_default(),
        };
        slot.count += count;
        slot.protocols.insert(protocol.to_owned());
    }
}

/// One stored row: (ip, hour, username, outcome, protocol, count).
pub type Row = (String, DateTime<Utc>, String, String, String, i64);

/// Tally the rows of the window (rows before `since` are ignored) per address.
pub fn tally(rows: &[Row], since: DateTime<Utc>) -> BTreeMap<String, Tally> {
    let mut out: BTreeMap<String, Tally> = BTreeMap::new();
    for (ip, hour, user, outcome, protocol, count) in rows {
        if *hour < since {
            continue;
        }
        if let Some(o) = Outcome::parse(outcome) {
            out.entry(ip.clone()).or_default().add(user, o, protocol, *count);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// fail2ban as before.
    NotShared,
    /// A trusted shared address: fail2ban does not count its failures.
    Shared,
    /// Password spraying from a shared address: banned as before.
    Spraying,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotShared => "not_shared",
            Self::Shared => "shared",
            Self::Spraying => "spraying",
        }
    }
}

/// Whether an address is trusted, and whether it is spraying.
pub fn decide(t: &Tally, s: &Settings) -> Decision {
    if !s.enabled || t.good_logins < s.logins || (t.mailboxes.len() as i64) < s.mailboxes {
        return Decision::NotShared;
    }
    if t.wrong.len() >= SPRAY_MAILBOXES || t.unknown.len() > MAX_UNKNOWN_USERNAMES {
        return Decision::Spraying;
    }
    Decision::Shared
}

/// What the panel does about a shared address's failures.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Actions {
    /// Unknown usernames with enough failures: (username, failures, protocols).
    pub notify_unknown: Vec<(String, i64, Vec<String>)>,
    /// Mailboxes to lock for this address: (mailbox, failures, protocols).
    pub lock: Vec<(String, i64, Vec<String>)>,
}

pub fn actions(t: &Tally, s: &Settings) -> Actions {
    let pick = |m: &BTreeMap<String, Fail>| {
        m.iter()
            .filter(|(_, f)| f.count >= s.failures)
            .map(|(u, f)| (u.clone(), f.count, f.protocols.iter().cloned().collect()))
            .collect()
    };
    Actions { notify_unknown: pick(&t.unknown), lock: pick(&t.wrong) }
}

/// The fail2ban jail that reads a protocol's failures.
pub fn jail_of(protocol: &str) -> &'static str {
    match protocol {
        "smtp" => "postfix-sasl",
        "webmail" => "amira-webmail",
        _ => "dovecot",
    }
}

fn jails_text(protocols: &[String]) -> String {
    let jails: BTreeSet<&str> = protocols.iter().map(|p| jail_of(p)).collect();
    jails.into_iter().collect::<Vec<_>>().join(", ")
}

pub fn unknown_user_message(ip: &str, user: &str, failures: i64, protocols: &[String], t: &Tally, s: &Settings) -> String {
    format!(
        "A device at {ip} keeps signing in with \"{user}\", which is not a mailbox here — probably a mistyped setup. \
         {failures} failed logins in the last {} hours ({}; fail2ban jail {}). The address was not banned: {} \
         successful logins by {} mailboxes come from it (a shared office, school or mobile network address).",
        s.window_hours,
        protocols.join(", "),
        jails_text(protocols),
        t.good_logins,
        t.mailboxes.len(),
    )
}

pub fn locked_message(ip: &str, email: &str, failures: i64, protocols: &[String], t: &Tally, s: &Settings) -> String {
    format!(
        "Wrong passwords for {email} from {ip}: {failures} failed logins in the last {} hours ({}; fail2ban jail {}). \
         {ip} is shared — {} successful logins by {} mailboxes — so the address was not banned: only {email} is locked \
         for {ip}, for {} hours. Everyone else there keeps working. Probably a phone or computer with an old password; \
         unlock it under Email Admin → Login Protection.",
        s.window_hours,
        protocols.join(", "),
        jails_text(protocols),
        t.good_logins,
        t.mailboxes.len(),
        s.lock_hours,
    )
}

pub fn owner_message(ip: &str, email: &str, failures: i64, s: &Settings) -> String {
    format!(
        "Your mailbox {email} had {failures} sign-ins with a wrong password from the address {ip} in the last {} hours — \
         probably a phone or computer that still uses an old password.\n\n\
         To protect the mailbox, sign-ins to {email} from {ip} are blocked for {} hours. Other addresses (and \
         other people at {ip}) are not affected.\n\n\
         Update the password in that device's mail settings, or ask your administrator to unlock it sooner. If you \
         did not try this, change your password now.",
        s.window_hours, s.lock_hours,
    )
}

pub fn spraying_message(ip: &str, t: &Tally, s: &Settings) -> String {
    let wrong: Vec<&str> = t.wrong.keys().map(String::as_str).take(10).collect();
    format!(
        "Password guessing from {ip}: wrong passwords for {} different mailboxes ({}) and {} unknown usernames in the \
         last {} hours, although the address also has {} successful logins. Guessing several mailboxes is an attack \
         even from a shared address: it is banned in the mail jails as usual.",
        t.wrong.len(),
        wrong.join(", "),
        t.unknown.len(),
        s.window_hours,
        t.good_logins,
    )
}

/// The text of [`STATE_FILE`].
pub fn allow_file(ips: &BTreeSet<String>, now: DateTime<Utc>) -> String {
    let mut out = format!(
        "# Amira: trusted shared mail addresses (services::mail_shared_ip), {}.\n\
         # fail2ban does not count their failed logins while this file is fresh.\n",
        now.to_rfc3339()
    );
    for ip in ips {
        out.push_str(ip);
        out.push('\n');
    }
    out
}

// ── Dovecot: every network but some addresses ───────────────────────

fn cover(prefix: u128, len: u32, width: u32, blocked: &[u128], out: &mut Vec<(u128, u32)>) {
    // The last address of the block (a /0 of IPv6 spans all 128 bits).
    let host_bits = width - len;
    let end = prefix | if host_bits >= 128 { u128::MAX } else { (1u128 << host_bits) - 1 };
    let first = blocked.partition_point(|b| *b < prefix);
    if blocked.get(first).is_none_or(|b| *b > end) {
        out.push((prefix, len));
        return;
    }
    if len == width {
        return;
    }
    cover(prefix, len + 1, width, blocked, out);
    cover(prefix | (1u128 << (width - len - 1)), len + 1, width, blocked, out);
}

/// Dovecot networks that cover every IPv4 and IPv6 address except `blocked`
/// (the fewest CIDR blocks: 32 per blocked IPv4 address, 128 per IPv6 one).
/// Loopback stays covered, so the panel's own webmail keeps working.
pub fn nets_excluding(blocked: &[IpAddr]) -> Vec<String> {
    let mut v4: Vec<u128> = Vec::new();
    let mut v6: Vec<u128> = Vec::new();
    for ip in blocked {
        match ip.to_canonical() {
            IpAddr::V4(a) => v4.push(u128::from(u32::from(a))),
            IpAddr::V6(a) => v6.push(u128::from(a)),
        }
    }
    v4.sort_unstable();
    v4.dedup();
    v6.sort_unstable();
    v6.dedup();
    let mut out = Vec::new();
    let mut nets = Vec::new();
    cover(0, 0, 32, &v4, &mut nets);
    for (p, l) in nets.drain(..) {
        out.push(format!("{}/{l}", Ipv4Addr::from(u32::try_from(p).unwrap_or(0))));
    }
    cover(0, 0, 128, &v6, &mut nets);
    for (p, l) in nets {
        out.push(format!("{}/{l}", Ipv6Addr::from(p)));
    }
    out
}

// ── Settings storage ────────────────────────────────────────────────

const KEYS: [&str; 6] = [
    "mail_shared_enabled",
    "mail_shared_logins",
    "mail_shared_mailboxes",
    "mail_shared_window_hours",
    "mail_shared_failures",
    "mail_shared_lock_hours",
];

pub async fn settings(db: &PgPool) -> Settings {
    let rows: HashMap<String, String> =
        sqlx::query_as::<_, (String, String)>("SELECT key, value FROM panel_settings WHERE key = ANY($1)")
            .bind(&KEYS[..])
            .fetch_all(db)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
    let d = Settings::default();
    let num = |k: &str, def: i64| rows.get(k).and_then(|v| v.parse().ok()).unwrap_or(def);
    Settings {
        enabled: rows.get(KEYS[0]).map_or(d.enabled, |v| v != "false"),
        logins: num(KEYS[1], d.logins),
        mailboxes: num(KEYS[2], d.mailboxes),
        window_hours: num(KEYS[3], d.window_hours),
        failures: num(KEYS[4], d.failures),
        lock_hours: num(KEYS[5], d.lock_hours),
    }
}

pub async fn save_settings(db: &PgPool, s: &Settings) -> Result<Settings, AppError> {
    validate_settings(s)?;
    let values = [
        s.enabled.to_string(),
        s.logins.to_string(),
        s.mailboxes.to_string(),
        s.window_hours.to_string(),
        s.failures.to_string(),
        s.lock_hours.to_string(),
    ];
    for (k, v) in KEYS.iter().zip(values.iter()) {
        sqlx::query(
            "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'email', NOW()) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
        )
        .bind(k)
        .bind(v)
        .execute(db)
        .await?;
    }
    Ok(settings(db).await)
}

// ── Recording ───────────────────────────────────────────────────────

fn hour_of(t: DateTime<Utc>) -> DateTime<Utc> {
    t.with_minute(0).and_then(|t| t.with_second(0)).and_then(|t| t.with_nanosecond(0)).unwrap_or(t)
}

/// Count the logins of new log text (the text services::mail_login_guard read
/// this round). Failures are kept only for addresses with a successful login
/// in the last [`MAX_WINDOW_HOURS`] or in this text.
pub async fn record(db: &PgPool, text: &str) -> Result<(), AppError> {
    let now = Utc::now();
    let mailboxes: HashSet<String> = sqlx::query_scalar::<_, String>("SELECT lower(email) FROM email_accounts")
        .fetch_all(db)
        .await?
        .into_iter()
        .collect();
    // The paired MiraMail peer signs in for many mailboxes from one address,
    // and each grant that ended fails once: never a shared address to ban.
    let peer = crate::services::mail_login_guard::uncounted_nets(db).await;
    let seen: Vec<Observation> = text
        .lines()
        .filter_map(|l| observe(l, &mailboxes, now))
        .filter(|o| !crate::services::mail_login_guard::uncounted(&peer, &o.ip))
        // The link's own check sign-ins (the exchange's equal-time login for
        // a mailbox that cannot sign in, the passdb check): the exchange
        // counts those attempts itself, per address and per mailbox.
        .filter(|o| !crate::services::mail_login_guard::link_check_user(&o.user))
        .collect();
    if seen.is_empty() {
        return Ok(());
    }
    let mut good: HashSet<String> = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT ip FROM mail_ip_logins WHERE outcome = 'ok' AND hour >= NOW() - make_interval(hours => $1::int)",
    )
    .bind(i32::try_from(MAX_WINDOW_HOURS).unwrap_or(72))
    .fetch_all(db)
    .await?
    .into_iter()
    .collect();
    good.extend(seen.iter().filter(|o| o.outcome == Outcome::Ok).map(|o| o.ip.clone()));
    let mut rows: HashMap<(String, DateTime<Utc>, String, Outcome, String), i64> = HashMap::new();
    for o in seen {
        if o.outcome != Outcome::Ok && !good.contains(&o.ip) {
            continue;
        }
        *rows.entry((o.ip, hour_of(o.at), o.user.chars().take(200).collect(), o.outcome, o.protocol)).or_default() +=
            i64::from(o.count);
    }
    for ((ip, hour, user, outcome, protocol), count) in rows {
        sqlx::query(
            "INSERT INTO mail_ip_logins (ip, hour, username, outcome, protocol, count) VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (ip, hour, username, outcome, protocol) DO UPDATE SET count = mail_ip_logins.count + EXCLUDED.count",
        )
        .bind(&ip)
        .bind(hour)
        .bind(&user)
        .bind(outcome.as_str())
        .bind(&protocol)
        .bind(i32::try_from(count).unwrap_or(i32::MAX))
        .execute(db)
        .await?;
    }
    Ok(())
}

// ── Evaluation ──────────────────────────────────────────────────────

/// A notice once per address, subject and kind per day; true when new.
async fn notice_once(db: &PgPool, ip: &str, subject: &str, kind: &str, failures: i64, message: &str) -> Result<bool, AppError> {
    let inserted = sqlx::query(
        "INSERT INTO mail_shared_notices (ip, subject, kind, day, failures, message) VALUES ($1, $2, $3, CURRENT_DATE, $4, $5) \
         ON CONFLICT DO NOTHING",
    )
    .bind(ip)
    .bind(subject)
    .bind(kind)
    .bind(i32::try_from(failures).unwrap_or(i32::MAX))
    .bind(message)
    .execute(db)
    .await?
    .rows_affected();
    Ok(inserted > 0)
}

async fn event(
    db: &PgPool,
    severity: &'static str,
    account_id: Option<uuid::Uuid>,
    subject: String,
    message: &str,
    details: serde_json::Value,
) {
    security_alerts::raise_or_log(
        db,
        &security_alerts::Alert {
            event_type: EVENT_SHARED_ADDRESS,
            severity,
            source: "mail_shared_ip",
            account_id,
            details,
            subject,
            body: message.to_owned(),
        },
    )
    .await;
}

async fn audit(db: &PgPool, action: &str, details: serde_json::Value) {
    crate::services::audit::log_action(db, None, action, Some("mail_shared_address"), None, Some(details), None, None).await;
}

/// Write [`STATE_FILE`] atomically (temp file + rename in the same folder).
fn write_state(text: &str) -> std::io::Result<()> {
    let tmp = format!("{STATE_FILE}.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, STATE_FILE)
}

async fn rebuild_dovecot(db: &PgPool, email: Option<&EmailConfig>) -> Result<(), AppError> {
    let cfg = email.ok_or_else(|| AppError::Validation("Email is not configured on this server".to_owned()))?;
    crate::services::dovecot::rebuild_and_reload(db, cfg).await
}

/// Lock `email` for `ip` (a new lock only; an active one is left as is).
/// True when a lock was added.
async fn lock_for_address(db: &PgPool, email: &str, ip: &str, failures: i64, s: &Settings, reason: &str) -> Result<bool, AppError> {
    let active: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mail_address_locks WHERE email = $1 AND locked_until > NOW()")
        .bind(email)
        .fetch_one(db)
        .await?;
    if active >= MAX_LOCKS_PER_MAILBOX as i64 {
        tracing::warn!(email, ip, "mail shared address: too many address locks on one mailbox; not adding another");
        return Ok(false);
    }
    let added = sqlx::query(
        "INSERT INTO mail_address_locks (email, ip, locked_until, failures, reason) \
         VALUES ($1, $2, NOW() + make_interval(hours => $3::int), $4, $5) \
         ON CONFLICT (email, ip) DO UPDATE SET locked_until = EXCLUDED.locked_until, failures = EXCLUDED.failures, \
             reason = EXCLUDED.reason, created_at = NOW() \
         WHERE mail_address_locks.locked_until <= NOW()",
    )
    .bind(email)
    .bind(ip)
    .bind(i32::try_from(s.lock_hours).unwrap_or(24))
    .bind(i32::try_from(failures).unwrap_or(i32::MAX))
    .bind(reason)
    .execute(db)
    .await?
    .rows_affected();
    Ok(added > 0)
}

/// Decide every address with successful logins in the window, act, and
/// write the fail2ban file. Returns whether Dovecot's users file changed.
async fn evaluate(db: &PgPool) -> Result<bool, AppError> {
    let s = settings(db).await;
    let now = Utc::now();
    let since = hour_of(now) - ChronoDuration::hours(s.window_hours);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT ip, hour, username, outcome, protocol, count::bigint FROM mail_ip_logins WHERE hour >= $1",
    )
    .bind(since)
    .fetch_all(db)
    .await?;
    let tallies = tally(&rows, since);
    let previous: HashMap<String, String> =
        sqlx::query_as::<_, (String, String)>("SELECT ip, decision FROM mail_shared_addresses")
            .fetch_all(db)
            .await?
            .into_iter()
            .collect();
    let mut allowed: BTreeSet<String> = BTreeSet::new();
    let mut dovecot_changed = false;

    for (ip, t) in tallies.iter().filter(|(_, t)| t.good_logins > 0) {
        let decision = decide(t, &s);
        let protocols: BTreeSet<&String> = t.unknown.values().chain(t.wrong.values()).flat_map(|f| f.protocols.iter()).collect();
        let detail = json!({
            "unknown": t.unknown.iter().map(|(k, f)| (k.clone(), f.count)).collect::<BTreeMap<_, _>>(),
            "wrong": t.wrong.iter().map(|(k, f)| (k.clone(), f.count)).collect::<BTreeMap<_, _>>(),
            "protocols": protocols,
        });
        let changed = previous.get(ip).map(String::as_str) != Some(decision.as_str());
        sqlx::query(
            "INSERT INTO mail_shared_addresses (ip, decision, good_logins, mailboxes, unknown_user_failures, \
                 wrong_password_failures, failing_mailboxes, detail, decided_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), NOW()) \
             ON CONFLICT (ip) DO UPDATE SET good_logins = EXCLUDED.good_logins, mailboxes = EXCLUDED.mailboxes, \
                 unknown_user_failures = EXCLUDED.unknown_user_failures, wrong_password_failures = EXCLUDED.wrong_password_failures, \
                 failing_mailboxes = EXCLUDED.failing_mailboxes, detail = EXCLUDED.detail, updated_at = NOW(), \
                 decided_at = CASE WHEN mail_shared_addresses.decision = EXCLUDED.decision THEN mail_shared_addresses.decided_at ELSE NOW() END, \
                 decision = EXCLUDED.decision",
        )
        .bind(ip)
        .bind(decision.as_str())
        .bind(i32::try_from(t.good_logins).unwrap_or(i32::MAX))
        .bind(t.mailboxes.len() as i32)
        .bind(i32::try_from(t.unknown_failures()).unwrap_or(i32::MAX))
        .bind(i32::try_from(t.wrong_failures()).unwrap_or(i32::MAX))
        .bind(t.wrong.len() as i32)
        .bind(&detail)
        .execute(db)
        .await?;
        if changed && (decision != Decision::NotShared || previous.contains_key(ip)) {
            audit(
                db,
                &format!("mail_shared_address_{}", decision.as_str()),
                json!({ "ip": ip, "good_logins": t.good_logins, "mailboxes": t.mailboxes.len(),
                        "unknown_user_failures": t.unknown_failures(), "wrong_password_failures": t.wrong_failures(),
                        "failing_mailboxes": t.wrong.len() }),
            )
            .await;
        }

        match decision {
            Decision::NotShared => {}
            Decision::Spraying => {
                let message = spraying_message(ip, t, &s);
                if notice_once(db, ip, "*", "spraying", t.wrong_failures(), &message).await? {
                    for jail in ["dovecot", "postfix-sasl"] {
                        if let Err(e) = crate::services::fail2ban::ban_ip(jail, ip).await {
                            tracing::warn!(jail, ip, error = %e, "mail shared address: could not ban a spraying address");
                        }
                    }
                    event(db, "high", None, format!("Password guessing from shared address {ip}"), &message, json!({ "message": message, "ip": ip, "decision": "spraying",
                        "mailboxes": t.wrong.keys().collect::<Vec<_>>() })).await;
                    tracing::warn!(message, "mail shared address: spraying");
                }
            }
            Decision::Shared => {
                allowed.insert(ip.clone());
                let a = actions(t, &s);
                for (user, failures, protocols) in &a.notify_unknown {
                    let message = unknown_user_message(ip, user, *failures, protocols, t, &s);
                    if notice_once(db, ip, user, "unknown_user", *failures, &message).await? {
                        event(db, "low", None, format!("Mistyped mail login from {ip}: {user}"), &message, json!({ "message": message, "ip": ip, "username": user,
                            "failures": failures, "protocols": protocols, "decision": "shared" })).await;
                        audit(db, "mail_shared_address_unknown_user", json!({ "ip": ip, "username": user, "failures": failures })).await;
                    }
                }
                for (email, failures, protocols) in &a.lock {
                    let reason = format!("Automatic: {failures} wrong passwords from shared address {ip}");
                    if !lock_for_address(db, email, ip, *failures, &s, &reason).await? {
                        continue;
                    }
                    dovecot_changed = true;
                    let message = locked_message(ip, email, *failures, protocols, t, &s);
                    notice_once(db, ip, email, "mailbox_locked", *failures, &message).await?;
                    let account_id: Option<uuid::Uuid> =
                        sqlx::query_scalar("SELECT account_id FROM email_accounts WHERE lower(email) = $1")
                            .bind(email)
                            .fetch_optional(db)
                            .await?;
                    event(db, "medium", account_id, format!("{email} locked for {ip} (wrong passwords)"), &message, json!({ "message": message, "ip": ip, "email": email,
                        "failures": failures, "protocols": protocols, "locked_hours": s.lock_hours })).await;
                    audit(db, "mail_address_locked", json!({ "ip": ip, "email": email, "failures": failures,
                        "hours": s.lock_hours, "automatic": true })).await;
                    let body = owner_message(ip, email, *failures, &s);
                    if let Err(e) = crate::services::notifications::send_email(email, "Sign-ins to your mailbox were blocked from one address", &body).await {
                        tracing::warn!(email, error = %e, "mail shared address: could not tell the mailbox");
                    }
                }
            }
        }
    }

    // Addresses whose successful logins left the window.
    sqlx::query("DELETE FROM mail_shared_addresses WHERE updated_at < NOW() - INTERVAL '10 minutes'").execute(db).await?;
    let expired = sqlx::query("DELETE FROM mail_address_locks WHERE locked_until <= NOW()").execute(db).await?.rows_affected();
    sqlx::query("DELETE FROM mail_ip_logins WHERE hour < NOW() - INTERVAL '4 days'").execute(db).await?;
    sqlx::query("DELETE FROM mail_shared_notices WHERE created_at < NOW() - INTERVAL '30 days'").execute(db).await?;

    let text = allow_file(&allowed, now);
    if let Err(e) = tokio::task::spawn_blocking(move || write_state(&text))
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))
        .and_then(|r| r)
    {
        // fail2ban then counts every failure after 15 minutes (as before).
        tracing::warn!(path = STATE_FILE, error = %e, "mail shared address: could not write the fail2ban file");
    }
    Ok(dovecot_changed || expired > 0)
}

/// One round, after services::mail_login_guard read `text` from the logs.
pub async fn round(db: &PgPool, email: Option<&EmailConfig>, text: &str) -> Result<(), AppError> {
    record(db, text).await?;
    if evaluate(db).await? {
        rebuild_dovecot(db, email).await?;
    }
    Ok(())
}

// ── Views and admin actions ─────────────────────────────────────────

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct AddressRow {
    pub ip: String,
    pub decision: String,
    pub good_logins: i32,
    pub mailboxes: i32,
    pub unknown_user_failures: i32,
    pub wrong_password_failures: i32,
    pub failing_mailboxes: i32,
    pub detail: serde_json::Value,
    pub decided_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct NoticeRow {
    pub ip: String,
    pub subject: String,
    pub kind: String,
    pub failures: i32,
    pub message: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct AddressLock {
    pub email: String,
    pub ip: String,
    pub locked_until: DateTime<Utc>,
    pub failures: i32,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub settings: Settings,
    /// Addresses with successful logins in the window; shared and spraying first.
    pub addresses: Vec<AddressRow>,
    /// Mailboxes locked for one address.
    pub locks: Vec<AddressLock>,
    /// Admin notifications of the last 7 days, newest first.
    pub notices: Vec<NoticeRow>,
    /// When the fail2ban file was last written (None: never / not readable).
    pub state_file_updated: Option<DateTime<Utc>>,
}

pub async fn locks(db: &PgPool, email: Option<&str>) -> Result<Vec<AddressLock>, AppError> {
    Ok(sqlx::query_as::<_, AddressLock>(
        "SELECT email, ip, locked_until, failures, reason, created_at FROM mail_address_locks \
         WHERE locked_until > NOW() AND ($1::text IS NULL OR email = lower($1)) ORDER BY created_at DESC LIMIT 500",
    )
    .bind(email)
    .fetch_all(db)
    .await?)
}

pub async fn status(db: &PgPool) -> Result<Status, AppError> {
    let addresses = sqlx::query_as::<_, AddressRow>(
        "SELECT ip, decision, good_logins, mailboxes, unknown_user_failures, wrong_password_failures, failing_mailboxes, \
                detail, decided_at, updated_at FROM mail_shared_addresses \
         ORDER BY CASE decision WHEN 'spraying' THEN 0 WHEN 'shared' THEN 1 ELSE 2 END, \
                  (unknown_user_failures + wrong_password_failures) DESC, good_logins DESC LIMIT 500",
    )
    .fetch_all(db)
    .await?;
    let notices = sqlx::query_as::<_, NoticeRow>(
        "SELECT ip, subject, kind, failures, message, created_at FROM mail_shared_notices \
         WHERE created_at > NOW() - INTERVAL '7 days' ORDER BY created_at DESC LIMIT 200",
    )
    .fetch_all(db)
    .await?;
    let state_file_updated = std::fs::metadata(STATE_FILE)
        .and_then(|m| m.modified())
        .ok()
        .map(DateTime::<Utc>::from);
    Ok(Status { settings: settings(db).await, addresses, locks: locks(db, None).await?, notices, state_file_updated })
}

/// Lift address locks of a mailbox (all of them, or the one for `ip`).
/// Returns how many were lifted.
pub async fn unlock(db: &PgPool, email_config: Option<&EmailConfig>, email: &str, ip: Option<&str>) -> Result<u64, AppError> {
    let n = sqlx::query("DELETE FROM mail_address_locks WHERE email = lower($1) AND ($2::text IS NULL OR ip = $2)")
        .bind(email.trim())
        .bind(ip.and_then(normalize_ip))
        .execute(db)
        .await?
        .rows_affected();
    if n > 0 {
        rebuild_dovecot(db, email_config).await?;
    }
    Ok(n)
}

/// Active address locks per mailbox (lowercase), for services::dovecot.
pub async fn blocked_by_mailbox(db: &PgPool) -> Result<HashMap<String, Vec<IpAddr>>, AppError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT lower(email), ip FROM mail_address_locks WHERE locked_until > NOW() ORDER BY created_at DESC",
    )
    .fetch_all(db)
    .await?;
    let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
    for (email, ip) in rows {
        if let Ok(ip) = ip.parse::<IpAddr>() {
            let list = map.entry(email).or_default();
            if list.len() < MAX_LOCKS_PER_MAILBOX {
                list.push(ip);
            }
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 10, 30, 12, 0, 0).unwrap()
    }

    fn boxes() -> HashSet<String> {
        ["x@example.org.la", "y@example.org.la", "z@example.org.la", "w@example.org.la"].iter().map(|s| (*s).to_owned()).collect()
    }

    // The 2026-10-30 incident (panel.example-hosting.net), real line formats.
    const OK_IMAP: &str = "Oct 30 09:12:01 imap-login: Info: Login: user=<x@example.org.la>, method=PLAIN, rip=192.0.2.64, lip=198.51.100.10, mpid=812, TLS, session=<a>";
    const BAD_SERVER_NAME: &str = "Oct 30 09:15:44 imap-login: Info: Disconnected: Connection closed (auth failed, 2 attempts in 8 secs): user=<mail.example.or.la>, method=PLAIN, rip=192.0.2.64, lip=198.51.100.10, TLS";
    const OK_SMTP: &str = "2026-10-30T09:20:00.123456+07:00 panel postfix/submission/smtpd[4411]: 4XyZ: client=unknown[192.0.2.64], sasl_method=PLAIN, sasl_username=y@example.org.la";
    const BAD_SMTP: &str = "2026-10-30T09:21:00.000000+07:00 panel postfix/submission/smtpd[4412]: warning: unknown[192.0.2.64]: SASL LOGIN authentication failed: (reason unavailable), sasl_username=z@example.org.la";
    const OK_WEBMAIL: &str = "Oct 30 09:30:00 imap-login: Info: Login: user=<w@example.org.la*amira-webmail>, method=PLAIN, rip=192.0.2.64, lip=127.0.0.1, mpid=9, session=<w>";
    const BAD_WEBMAIL_MASTER: &str = "Oct 30 09:31:00 imap-login: Info: Disconnected (auth failed, 1 attempts in 2 secs): user=<w@example.org.la*amira-webmail>, method=PLAIN, rip=192.0.2.64, lip=127.0.0.1";

    #[test]
    fn observes_the_real_lines() {
        let b = boxes();
        let o = observe(OK_IMAP, &b, now()).unwrap();
        assert_eq!((o.ip.as_str(), o.user.as_str(), o.outcome, o.protocol.as_str(), o.count), ("192.0.2.64", "x@example.org.la", Outcome::Ok, "imap", 1));
        let o = observe(BAD_SERVER_NAME, &b, now()).unwrap();
        assert_eq!((o.user.as_str(), o.outcome, o.protocol.as_str(), o.count), ("mail.example.or.la", Outcome::UnknownUser, "imap", 2));
        let o = observe(OK_SMTP, &b, now()).unwrap();
        assert_eq!((o.user.as_str(), o.outcome, o.protocol.as_str()), ("y@example.org.la", Outcome::Ok, "smtp"));
        let o = observe(BAD_SMTP, &b, now()).unwrap();
        assert_eq!((o.user.as_str(), o.outcome, o.protocol.as_str()), ("z@example.org.la", Outcome::WrongPassword, "smtp"));
        let o = observe(OK_WEBMAIL, &b, now()).unwrap();
        assert_eq!((o.user.as_str(), o.outcome, o.protocol.as_str()), ("w@example.org.la", Outcome::Ok, "webmail"));
        assert_eq!(observe(BAD_WEBMAIL_MASTER, &b, now()), None, "the panel's own master login is not a guess");
        let pop = "Oct 30 09:40:00 pop3-login: Info: Disconnected (auth failed, 1 attempts in 3 secs): user=<x@example.org.la>, method=PLAIN, rip=192.0.2.64, lip=1.2.3.4";
        let o = observe(pop, &b, now()).unwrap();
        assert_eq!((o.outcome, o.protocol.as_str()), (Outcome::WrongPassword, "pop3"));
    }

    #[test]
    fn loopback_and_mapped_addresses() {
        let b = boxes();
        let l = "Oct 30 09:12:01 imap-login: Info: Login: user=<x@example.org.la>, method=PLAIN, rip=127.0.0.2, lip=127.0.0.1, mpid=1, session=<a>";
        assert_eq!(observe(l, &b, now()), None);
        assert_eq!(normalize_ip("::ffff:192.0.2.64").as_deref(), Some("192.0.2.64"));
        assert_eq!(normalize_ip("2001:db8:0002:111C:0000:0000:0000:0001").as_deref(), Some("2001:db8:2:111c::1"));
        assert_eq!(normalize_ip("::1"), None);
        assert_eq!(normalize_ip("mail.example.or.la"), None);
    }

    #[test]
    fn ipv6_lines() {
        let b = boxes();
        let l = "Oct 30 09:12:01 imap-login: Info: Login: user=<x@example.org.la>, method=PLAIN, rip=2001:db8:2:111c::99, lip=2001:db8:2:111c::1, mpid=1, TLS, session=<a>";
        assert_eq!(observe(l, &b, now()).unwrap().ip, "2001:db8:2:111c::99");
        let l = "2026-10-30T09:21:00+07:00 panel postfix/submission/smtpd[1]: warning: unknown[2001:db8:2:111c::99]: SASL PLAIN authentication failed: (reason unavailable), sasl_username=nobody@example.org.la";
        let o = observe(l, &b, now()).unwrap();
        assert_eq!((o.ip.as_str(), o.outcome), ("2001:db8:2:111c::99", Outcome::UnknownUser));
    }

    fn row(ip: &str, h: i64, user: &str, outcome: Outcome, protocol: &str, count: i64) -> Row {
        (ip.to_owned(), now() - ChronoDuration::hours(h), user.to_owned(), outcome.as_str().to_owned(), protocol.to_owned(), count)
    }

    fn office() -> Vec<Row> {
        vec![
            row("192.0.2.64", 1, "x@example.org.la", Outcome::Ok, "imap", 300),
            row("192.0.2.64", 2, "y@example.org.la", Outcome::Ok, "smtp", 40),
        ]
    }

    fn decide_rows(rows: &[Row]) -> (Decision, Tally) {
        let t = tally(rows, now() - ChronoDuration::hours(6)).remove("192.0.2.64").unwrap_or_default();
        (decide(&t, &Settings::default()), t)
    }

    #[test]
    fn no_successful_logins_is_unchanged() {
        let rows = vec![row("192.0.2.64", 1, "mail.example.or.la", Outcome::UnknownUser, "imap", 50)];
        assert_eq!(decide_rows(&rows).0, Decision::NotShared);
        let rows = vec![row("1.2.3.4", 1, "x@example.org.la", Outcome::WrongPassword, "imap", 50)];
        assert_eq!(decide(&tally(&rows, now() - ChronoDuration::hours(6))["1.2.3.4"], &Settings::default()), Decision::NotShared);
    }

    #[test]
    fn too_few_logins_or_mailboxes_is_unchanged() {
        // N = 3 logins, but only by one mailbox (M = 2).
        let rows = vec![row("192.0.2.64", 1, "x@example.org.la", Outcome::Ok, "imap", 300)];
        assert_eq!(decide_rows(&rows).0, Decision::NotShared);
        // Two mailboxes, but only 2 logins (N = 3).
        let rows = vec![
            row("192.0.2.64", 1, "x@example.org.la", Outcome::Ok, "imap", 1),
            row("192.0.2.64", 1, "y@example.org.la", Outcome::Ok, "imap", 1),
        ];
        assert_eq!(decide_rows(&rows).0, Decision::NotShared);
    }

    #[test]
    fn mistyped_server_name_is_not_banned_but_noticed() {
        let mut rows = office();
        rows.push(row("192.0.2.64", 1, "mail.example.or.la", Outcome::UnknownUser, "imap", 12));
        let (d, t) = decide_rows(&rows);
        assert_eq!(d, Decision::Shared);
        let a = actions(&t, &Settings::default());
        assert_eq!(a.notify_unknown, vec![("mail.example.or.la".to_owned(), 12, vec!["imap".to_owned()])]);
        assert!(a.lock.is_empty());
        let m = unknown_user_message("192.0.2.64", "mail.example.or.la", 12, &["imap".to_owned()], &t, &Settings::default());
        assert!(m.starts_with("A device at 192.0.2.64 keeps signing in with \"mail.example.or.la\", which is not a mailbox here — probably a mistyped setup."), "{m}");
        assert!(m.contains("fail2ban jail dovecot"), "{m}");
    }

    #[test]
    fn below_the_failure_threshold_nothing_happens() {
        let mut rows = office();
        rows.push(row("192.0.2.64", 1, "mail.example.or.la", Outcome::UnknownUser, "imap", 4));
        rows.push(row("192.0.2.64", 1, "z@example.org.la", Outcome::WrongPassword, "imap", 4));
        let (d, t) = decide_rows(&rows);
        assert_eq!(d, Decision::Shared);
        assert_eq!(actions(&t, &Settings::default()), Actions::default());
    }

    #[test]
    fn wrong_password_on_one_or_two_mailboxes_locks_only_them() {
        let mut rows = office();
        rows.push(row("192.0.2.64", 1, "z@example.org.la", Outcome::WrongPassword, "smtp", 7));
        rows.push(row("192.0.2.64", 2, "w@example.org.la", Outcome::WrongPassword, "imap", 5));
        let (d, t) = decide_rows(&rows);
        assert_eq!(d, Decision::Shared);
        let a = actions(&t, &Settings::default());
        assert_eq!(
            a.lock.iter().map(|(m, n, _)| (m.as_str(), *n)).collect::<Vec<_>>(),
            vec![("w@example.org.la", 5), ("z@example.org.la", 7)]
        );
        let m = locked_message("192.0.2.64", "z@example.org.la", 7, &["smtp".to_owned()], &t, &Settings::default());
        assert!(m.contains("only z@example.org.la is locked for 192.0.2.64") && m.contains("postfix-sasl"), "{m}");
    }

    #[test]
    fn spraying_three_mailboxes_is_banned() {
        let mut rows = office();
        for m in ["z@example.org.la", "w@example.org.la", "x@example.org.la"] {
            rows.push(row("192.0.2.64", 1, m, Outcome::WrongPassword, "imap", 1));
        }
        assert_eq!(decide_rows(&rows).0, Decision::Spraying);
    }

    #[test]
    fn guessing_many_usernames_is_banned() {
        let mut rows = office();
        for u in ["admin", "info", "test", "root", "sales"] {
            rows.push(row("192.0.2.64", 1, u, Outcome::UnknownUser, "imap", 1));
        }
        assert_eq!(decide_rows(&rows).0, Decision::Shared, "5 unknown usernames are still a setup problem");
        rows.push(row("192.0.2.64", 1, "office", Outcome::UnknownUser, "imap", 1));
        assert_eq!(decide_rows(&rows).0, Decision::Spraying);
    }

    #[test]
    fn disabled_is_unchanged() {
        let mut rows = office();
        rows.push(row("192.0.2.64", 1, "mail.example.or.la", Outcome::UnknownUser, "imap", 12));
        let t = tally(&rows, now() - ChronoDuration::hours(6)).remove("192.0.2.64").unwrap();
        assert_eq!(decide(&t, &Settings { enabled: false, ..Settings::default() }), Decision::NotShared);
    }

    #[test]
    fn window_expiry() {
        // The good logins are 7 and 8 hours old: outside a 6 h window.
        let rows = vec![
            row("192.0.2.64", 7, "x@example.org.la", Outcome::Ok, "imap", 300),
            row("192.0.2.64", 8, "y@example.org.la", Outcome::Ok, "smtp", 40),
            row("192.0.2.64", 1, "mail.example.or.la", Outcome::UnknownUser, "imap", 12),
        ];
        assert_eq!(decide_rows(&rows).0, Decision::NotShared);
        // Failures that left the window no longer count towards spraying.
        let mut rows = office();
        for m in ["z@example.org.la", "w@example.org.la"] {
            rows.push(row("192.0.2.64", 1, m, Outcome::WrongPassword, "imap", 1));
        }
        rows.push(row("192.0.2.64", 9, "x@example.org.la", Outcome::WrongPassword, "imap", 1));
        assert_eq!(decide_rows(&rows).0, Decision::Shared);
    }

    #[test]
    fn ipv6_shared_address() {
        let ip = "2001:db8:2:111c::99";
        let rows = vec![
            row(ip, 1, "x@example.org.la", Outcome::Ok, "imap", 3),
            row(ip, 1, "y@example.org.la", Outcome::Ok, "imap", 3),
            row(ip, 1, "mail.example.or.la", Outcome::UnknownUser, "imap", 9),
        ];
        let t = &tally(&rows, now() - ChronoDuration::hours(6))[ip];
        assert_eq!(decide(t, &Settings::default()), Decision::Shared);
        assert_eq!(allow_file(&[ip.to_owned()].into_iter().collect(), now()).lines().last(), Some(ip));
    }

    #[test]
    fn allow_file_lists_only_addresses() {
        let f = allow_file(&["192.0.2.64".to_owned(), "2001:db8::1".to_owned()].into_iter().collect(), now());
        let lines: Vec<&str> = f.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(lines, vec!["192.0.2.64", "2001:db8::1"]);
    }

    #[test]
    fn settings_are_bounded() {
        assert!(validate_settings(&Settings::default()).is_ok());
        assert!(validate_settings(&Settings { logins: 0, ..Settings::default() }).is_err());
        assert!(validate_settings(&Settings { mailboxes: 0, ..Settings::default() }).is_err());
        assert!(validate_settings(&Settings { window_hours: 73, ..Settings::default() }).is_err());
        assert!(validate_settings(&Settings { failures: 1, ..Settings::default() }).is_err());
        assert!(validate_settings(&Settings { lock_hours: 721, ..Settings::default() }).is_err());
    }

    fn contains(net: &str, ip: IpAddr) -> bool {
        let (base, len) = net.split_once('/').unwrap();
        let len: u32 = len.parse().unwrap();
        match (base.parse::<IpAddr>().unwrap(), ip) {
            (IpAddr::V4(b), IpAddr::V4(a)) => {
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                u32::from(b) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(b), IpAddr::V6(a)) => {
                let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
                u128::from(b) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }

    #[test]
    fn nets_exclude_exactly_the_blocked_addresses() {
        assert_eq!(nets_excluding(&[]), vec!["0.0.0.0/0", "::/0"]);
        let blocked: IpAddr = "192.0.2.64".parse().unwrap();
        let v6: IpAddr = "2001:db8:2:111c::99".parse().unwrap();
        let nets = nets_excluding(&[blocked, v6]);
        assert_eq!(nets.len(), 32 + 128);
        assert!(!nets.iter().any(|n| contains(n, blocked)));
        assert!(!nets.iter().any(|n| contains(n, v6)));
        for other in ["192.0.2.65", "192.0.2.63", "127.0.0.1", "8.8.8.8", "0.0.0.0", "255.255.255.255", "::1", "2001:db8:2:111c::98"] {
            let a: IpAddr = other.parse().unwrap();
            assert_eq!(nets.iter().filter(|n| contains(n, a)).count(), 1, "{other}");
        }
        // The v4 blocks cover 2^32 - 1 addresses.
        let total: u64 = nets.iter().filter(|n| !n.contains(':')).map(|n| 1u64 << (32 - n.split_once('/').unwrap().1.parse::<u32>().unwrap())).sum();
        assert_eq!(total, (1u64 << 32) - 1);
        // Mapped IPv6 is the IPv4 address.
        let mapped: IpAddr = "::ffff:192.0.2.64".parse().unwrap();
        assert_eq!(nets_excluding(&[mapped]), nets_excluding(&[blocked]));
    }

    #[test]
    fn jails_per_protocol() {
        assert_eq!(jail_of("imap"), "dovecot");
        assert_eq!(jail_of("pop3"), "dovecot");
        assert_eq!(jail_of("smtp"), "postfix-sasl");
        assert_eq!(jail_of("webmail"), "amira-webmail");
    }
}
