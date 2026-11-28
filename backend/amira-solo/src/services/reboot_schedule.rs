//! Server → Reboot → Scheduled reboot: a graceful reboot at a quiet hour,
//! once or every week, that stays clear of the backups.
//!
//! - **A setting, off by default** (table `server_reboot_schedule`, one row):
//!   enabled, time (HH:MM, server time), repeat = once | weekly (+ weekday).
//!   `once` turns itself off after it ran or was skipped.
//! - **The panel runs it** ([`spawn`], in the Solo binary; restores have no
//!   status row and are tracked in memory, see [`track_job`]).
//!   Every minute it looks for a due slot; it records the slot as handled
//!   BEFORE it reboots ([`claim_slot`] is a compare-and-set on `last_slot`), so
//!   a slot never fires twice, also not after the reboot.
//! - **Backups are respected twice.** Saving refuses a time that falls in a
//!   backup's window (start − 30 min .. start + the longest of its last runs
//!   + 30 min, see [`find_conflict`]). When the reboot is due and a backup,
//!   restore, cPanel import or panel upgrade is running ([`running_jobs`]),
//!   it waits (re-checks every 5 minutes, up to
//!   2 hours) and then skips that slot, writes it to the audit log and tells
//!   the notification channels. A running job is never killed.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, NaiveTime, TimeZone, Utc, Weekday};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::{audit, notifications, server_reboot};
use crate::state::AppState;

/// Keep this far from every backup window, on both sides (minutes).
pub const MARGIN_MIN: i64 = 30;
/// A backup with no finished run yet is expected to take this long (minutes).
pub const DEFAULT_BACKUP_MIN: i64 = 60;
/// The expected duration is the longest of this many latest finished runs.
pub const HISTORY_RUNS: i64 = 5;
/// A due reboot waits at most this long for running jobs (minutes).
pub const POSTPONE_MAX_MIN: i64 = 120;
/// While it waits, it looks again this often (minutes).
pub const RECHECK_MIN: i64 = 5;
/// A weekly schedule is checked against the backups this many weeks ahead
/// (30-day schedules drift through every weekday within a year).
const WEEKS_CHECKED: usize = 53;

// ── The setting ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Repeat {
    Once,
    Weekly,
}

impl Repeat {
    pub fn parse(s: &str) -> Result<Self, AppError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "once" | "" => Ok(Self::Once),
            "weekly" | "week" => Ok(Self::Weekly),
            other => Err(AppError::Validation(format!("repeat must be once or weekly, not '{other}'"))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Weekly => "weekly",
        }
    }
}

/// `mon`, `Monday`, `sun` … → the weekday.
pub fn parse_weekday(s: &str) -> Result<Weekday, AppError> {
    let l = s.trim().to_ascii_lowercase();
    let wd = match l.get(..3).unwrap_or(&l) {
        "mon" => Weekday::Mon,
        "tue" => Weekday::Tue,
        "wed" => Weekday::Wed,
        "thu" => Weekday::Thu,
        "fri" => Weekday::Fri,
        "sat" => Weekday::Sat,
        "sun" => Weekday::Sun,
        _ => return Err(AppError::Validation(format!("'{s}' is not a weekday (use mon, tue, wed, thu, fri, sat or sun)"))),
    };
    // "monkey" is not a weekday: past three letters it must spell the name.
    if l.len() > 3 && !weekday_name(wd).eq_ignore_ascii_case(&l) {
        return Err(AppError::Validation(format!("'{s}' is not a weekday (use mon, tue, wed, thu, fri, sat or sun)")));
    }
    Ok(wd)
}

pub fn weekday_code(wd: Weekday) -> &'static str {
    match wd {
        Weekday::Mon => "mon",
        Weekday::Tue => "tue",
        Weekday::Wed => "wed",
        Weekday::Thu => "thu",
        Weekday::Fri => "fri",
        Weekday::Sat => "sat",
        Weekday::Sun => "sun",
    }
}

fn weekday_name(wd: Weekday) -> &'static str {
    match wd {
        Weekday::Mon => "Monday",
        Weekday::Tue => "Tuesday",
        Weekday::Wed => "Wednesday",
        Weekday::Thu => "Thursday",
        Weekday::Fri => "Friday",
        Weekday::Sat => "Saturday",
        Weekday::Sun => "Sunday",
    }
}

/// The stored setting.
#[derive(Debug, Clone, PartialEq)]
pub struct Setting {
    pub enabled: bool,
    pub time: NaiveTime,
    pub repeat: Repeat,
    pub weekday: Option<Weekday>,
    pub once_at: Option<DateTime<Utc>>,
    pub armed_at: Option<DateTime<Utc>>,
    pub last_slot: Option<DateTime<Utc>>,
    pub last_result: Option<String>,
    pub last_result_reason: Option<String>,
    pub last_result_at: Option<DateTime<Utc>>,
    pub postponed_reason: Option<String>,
    pub updated_at: DateTime<Utc>,
}

impl Default for Setting {
    fn default() -> Self {
        Self {
            enabled: false,
            time: NaiveTime::from_hms_opt(3, 0, 0).unwrap_or_default(),
            repeat: Repeat::Once,
            weekday: None,
            once_at: None,
            armed_at: None,
            last_slot: None,
            last_result: None,
            last_result_reason: None,
            last_result_at: None,
            postponed_reason: None,
            updated_at: DateTime::<Utc>::UNIX_EPOCH,
        }
    }
}

/// A change from the page or the MCP tool.
#[derive(Debug, Clone, Deserialize)]
pub struct ScheduleRequest {
    pub enabled: bool,
    /// HH:MM, server time. Kept from the current setting when left out.
    #[serde(default)]
    pub time: Option<String>,
    #[serde(default)]
    pub repeat: Option<String>,
    /// mon..sun (weekly only).
    #[serde(default)]
    pub weekday: Option<String>,
}

/// The validated request: `(enabled, time, repeat, weekday)`.
pub fn validate(req: &ScheduleRequest, current: &Setting) -> Result<(bool, NaiveTime, Repeat, Option<Weekday>), AppError> {
    let time = match req.time.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => server_reboot::parse_hhmm(t)?,
        None => current.time,
    };
    let repeat = match req.repeat.as_deref() {
        Some(r) => Repeat::parse(r)?,
        None => current.repeat,
    };
    let weekday = match repeat {
        Repeat::Once => None,
        Repeat::Weekly => match req.weekday.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(w) => Some(parse_weekday(w)?),
            None => match current.weekday {
                Some(w) => Some(w),
                None if req.enabled => {
                    return Err(AppError::Validation("Choose the weekday of the weekly reboot.".into()));
                }
                None => Some(Weekday::Sun),
            },
        },
    };
    Ok((req.enabled, time, repeat, weekday))
}

// ── When it is due ──────────────────────────────────────────────────────

/// `day` at `t` in `tz`; a time skipped by a DST change runs an hour later
/// (as the backup schedules do).
fn local_at<Tz: TimeZone>(tz: &Tz, day: NaiveDate, t: NaiveTime) -> Option<DateTime<Tz>> {
    let naive = day.and_time(t);
    tz.from_local_datetime(&naive)
        .earliest()
        .or_else(|| tz.from_local_datetime(&(naive + Duration::hours(1))).earliest())
}

/// The first `wd` at `t` strictly after `after`.
pub fn next_weekly<Tz: TimeZone>(after: &DateTime<Tz>, wd: Weekday, t: NaiveTime) -> DateTime<Tz> {
    let tz = after.timezone();
    let mut day = after.date_naive();
    for _ in 0..15 {
        if day.weekday() == wd {
            if let Some(at) = local_at(&tz, day, t) {
                if at > *after {
                    return at;
                }
            }
        }
        day = day.succ_opt().unwrap_or(day);
    }
    after.clone() + Duration::weeks(1)
}

/// The latest `wd` at `t` at or before `now`.
pub fn latest_weekly<Tz: TimeZone>(now: &DateTime<Tz>, wd: Weekday, t: NaiveTime) -> Option<DateTime<Tz>> {
    let tz = now.timezone();
    let mut day = now.date_naive();
    for _ in 0..15 {
        if day.weekday() == wd {
            if let Some(at) = local_at(&tz, day, t) {
                if at <= *now {
                    return Some(at);
                }
            }
        }
        day = day.pred_opt()?;
    }
    None
}

/// The slot that has to be handled now (run, wait or skip): due, armed after
/// the schedule was saved, and not handled before. `None` = nothing to do.
pub fn due_slot<Tz: TimeZone>(s: &Setting, now: &DateTime<Tz>) -> Option<DateTime<Utc>> {
    if !s.enabled {
        return None;
    }
    let slot = match s.repeat {
        Repeat::Once => s.once_at?,
        Repeat::Weekly => latest_weekly(now, s.weekday?, s.time)?.with_timezone(&Utc),
    };
    let now = now.with_timezone(&Utc);
    if slot > now {
        return None;
    }
    if s.armed_at.is_some_and(|a| slot < a) || s.last_slot.is_some_and(|l| slot <= l) {
        return None;
    }
    Some(slot)
}

/// The next reboot to show: a due (waiting) one, else the next future slot.
pub fn next_slot<Tz: TimeZone>(s: &Setting, now: &DateTime<Tz>) -> Option<DateTime<Utc>> {
    if !s.enabled {
        return None;
    }
    if let Some(due) = due_slot(s, now) {
        return Some(due);
    }
    match s.repeat {
        Repeat::Once => s.once_at.filter(|at| *at > now.with_timezone(&Utc)),
        Repeat::Weekly => Some(next_weekly(now, s.weekday?, s.time).with_timezone(&Utc)),
    }
}

/// The reboot moments a save is checked against: the one `once` moment, or
/// the next [`WEEKS_CHECKED`] weekly ones.
pub fn slots_to_check<Tz: TimeZone>(repeat: Repeat, time: NaiveTime, weekday: Option<Weekday>, now: &DateTime<Tz>) -> Vec<DateTime<Utc>> {
    match (repeat, weekday) {
        (Repeat::Weekly, Some(wd)) => {
            let mut out = Vec::with_capacity(WEEKS_CHECKED);
            let mut at = next_weekly(now, wd, time);
            for _ in 0..WEEKS_CHECKED {
                out.push(at.with_timezone(&Utc));
                at = next_weekly(&at, wd, time);
            }
            out
        }
        _ => vec![server_reboot::next_occurrence(now, time).with_timezone(&Utc)],
    }
}

/// What to do with a due slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Run,
    /// Jobs are running: look again in [`RECHECK_MIN`] minutes.
    Wait,
    /// Give up on this slot, with the reason.
    Skip(String),
}

pub fn decide(now: DateTime<Utc>, slot: DateTime<Utc>, busy: &[RunningJob]) -> Decision {
    let late = now - slot;
    let limit = Duration::minutes(POSTPONE_MAX_MIN);
    if busy.is_empty() {
        if late <= limit {
            Decision::Run
        } else {
            Decision::Skip(format!(
                "the panel was not running at the reboot time or in the {} hours after it",
                POSTPONE_MAX_MIN / 60
            ))
        }
    } else if late < limit {
        Decision::Wait
    } else {
        Decision::Skip(format!("{} still running after waiting {} hours", describe_jobs(busy), POSTPONE_MAX_MIN / 60))
    }
}

/// Whether to look at a waiting slot again: a new slot always, the same one
/// [`RECHECK_MIN`] minutes after the last look.
pub fn should_check(now: DateTime<Utc>, slot: DateTime<Utc>, last_check: Option<(DateTime<Utc>, DateTime<Utc>)>) -> bool {
    match last_check {
        Some((s, at)) if s == slot => now - at >= Duration::minutes(RECHECK_MIN),
        _ => true,
    }
}

// ── Backup windows ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Frequency {
    Hourly,
    Daily,
    Weekly,
    /// Every 30 days (how the backup schedulers count a month).
    Monthly,
}

impl Frequency {
    /// The backup schedules' own names; anything unknown runs daily there too.
    pub fn parse(s: &str) -> Self {
        match s {
            "hourly" => Self::Hourly,
            "weekly" => Self::Weekly,
            "monthly" => Self::Monthly,
            _ => Self::Daily,
        }
    }

    pub fn period(self) -> Duration {
        match self {
            Self::Hourly => Duration::hours(1),
            Self::Daily => Duration::days(1),
            Self::Weekly => Duration::weeks(1),
            Self::Monthly => Duration::days(30),
        }
    }
}

/// One backup schedule, as the reboot sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct BackupWindow {
    pub name: String,
    pub frequency: Frequency,
    /// One start of the schedule (its stored next run); the others are a
    /// whole number of periods away.
    pub anchor: DateTime<Utc>,
    pub expected_minutes: i64,
    /// false: no finished run yet, [`DEFAULT_BACKUP_MIN`] assumed.
    pub from_history: bool,
}

impl BackupWindow {
    fn before(&self) -> Duration {
        Duration::minutes(MARGIN_MIN)
    }
    fn after(&self) -> Duration {
        Duration::minutes(self.expected_minutes + MARGIN_MIN)
    }
    /// The window is as long as the period: no time is free.
    pub fn always_busy(&self) -> bool {
        self.before() + self.after() >= self.frequency.period()
    }
    /// Hourly backups leave no hour free; they are not checked when saving
    /// (the reboot waits for a running one instead).
    pub fn checked_on_save(&self) -> bool {
        self.frequency != Frequency::Hourly
    }

    /// The start whose window holds `r` (start − margin ..= start + expected + margin).
    pub fn start_covering(&self, r: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let period = self.frequency.period().num_seconds();
        let offset = (r - self.anchor).num_seconds() + self.before().num_seconds();
        let k = offset.div_euclid(period);
        let start = self.anchor + Duration::seconds(k * period);
        if self.always_busy() || r - start <= self.after() {
            Some(start)
        } else {
            None
        }
    }

    /// The next start whose window has not ended yet (a running backup counts).
    pub fn next_start(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        let period = self.frequency.period().num_seconds();
        let from = now - self.after();
        let k = (from - self.anchor).num_seconds().div_euclid(period) + 1;
        self.anchor + Duration::seconds(k * period)
    }
}

/// The longest of the latest runs (seconds), in whole minutes; the default
/// when there is none. Returns `(minutes, from_history)`.
pub fn expected_minutes(durations_secs: &[i64]) -> (i64, bool) {
    match durations_secs.iter().copied().filter(|d| *d >= 0).max() {
        Some(max) => (((max + 59) / 60).max(1), true),
        None => (DEFAULT_BACKUP_MIN, false),
    }
}

/// The first backup window one of `slots` falls into, with that backup start.
pub fn find_conflict<'a>(slots: &[DateTime<Utc>], windows: &'a [BackupWindow]) -> Option<(&'a BackupWindow, DateTime<Utc>)> {
    for r in slots {
        for w in windows.iter().filter(|w| w.checked_on_save()) {
            if let Some(start) = w.start_covering(*r) {
                return Some((w, start));
            }
        }
    }
    None
}

fn hhmm<Tz: TimeZone>(at: DateTime<Utc>, tz: &Tz) -> String
where
    Tz::Offset: Display,
{
    at.with_timezone(tz).format("%H:%M").to_string()
}

/// When the backup starts, in words ("at 02:00", "on Sundays at 02:00").
fn starts_phrase<Tz: TimeZone>(w: &BackupWindow, start: DateTime<Utc>, tz: &Tz) -> String
where
    Tz::Offset: Display,
{
    let local = start.with_timezone(tz);
    match w.frequency {
        Frequency::Hourly => format!("every hour at :{}", local.format("%M")),
        Frequency::Daily => format!("at {}", local.format("%H:%M")),
        Frequency::Weekly => format!("on {}s at {}", weekday_name(local.weekday()), local.format("%H:%M")),
        Frequency::Monthly => format!("at {} on {} (every 30 days)", local.format("%H:%M"), local.format("%a %Y-%m-%d")),
    }
}

fn took_phrase(w: &BackupWindow) -> String {
    if w.from_history {
        format!("recently took up to {} min", w.expected_minutes)
    } else {
        format!("have no finished run yet, so {} min are assumed", w.expected_minutes)
    }
}

/// The refusal shown when the reboot falls in `w`'s window around `start`.
pub fn conflict_message<Tz: TimeZone>(w: &BackupWindow, start: DateTime<Utc>, tz: &Tz) -> String
where
    Tz::Offset: Display,
{
    if w.always_busy() {
        return format!(
            "Backups '{}' start {} and {}, which leaves no free time for a reboot. Shorten or move that backup \
             schedule first.",
            w.name,
            starts_phrase(w, start, tz),
            took_phrase(w)
        );
    }
    conflict_message_free(w, start, tz, start - w.before(), start + w.after(), &[])
}

/// [`conflict_message`] with the free time around the refused slot already
/// widened over neighbouring backup windows ([`free_bounds`]); `others`
/// names the other backups that touch it.
pub fn conflict_message_free<Tz: TimeZone>(
    w: &BackupWindow,
    start: DateTime<Utc>,
    tz: &Tz,
    free_before: DateTime<Utc>,
    free_after: DateTime<Utc>,
    others: &[&str],
) -> String
where
    Tz::Offset: Display,
{
    let also = match others {
        [] => String::new(),
        [one] => format!(" ('{one}' runs right next to it)"),
        many => format!(" ({} run right next to it)", many.iter().map(|n| format!("'{n}'")).collect::<Vec<_>>().join(", ")),
    };
    format!(
        "Backups '{}' start {} and {}{also} — choose a time before {} or after {}.",
        w.name,
        starts_phrase(w, start, tz),
        took_phrase(w),
        hhmm(free_before, tz),
        hhmm(free_after, tz)
    )
}

/// The busy stretch around `w`'s window at `start`, widened while its edges
/// fall in another checked window (a suggestion of "after 03:05" must not
/// land in the next backup). Returns its first and last minute and the names
/// of the other windows merged in.
pub fn free_bounds<'a>(
    w: &BackupWindow,
    start: DateTime<Utc>,
    windows: &'a [BackupWindow],
) -> (DateTime<Utc>, DateTime<Utc>, Vec<&'a str>) {
    let (mut lo, mut hi) = (start - w.before(), start + w.after());
    let mut others: Vec<&str> = Vec::new();
    let one = Duration::minutes(1);
    for _ in 0..48 {
        let mut grew = false;
        for w2 in windows.iter().filter(|w2| w2.checked_on_save()) {
            for edge in [lo - one, hi + one] {
                if let Some(s2) = w2.start_covering(edge) {
                    let (l2, h2) = (s2 - w2.before(), s2 + w2.after());
                    if l2 < lo {
                        lo = l2;
                        grew = true;
                    }
                    if h2 > hi {
                        hi = h2;
                        grew = true;
                    }
                    if w2.name != w.name && !others.contains(&w2.name.as_str()) {
                        others.push(&w2.name);
                    }
                }
            }
        }
        if !grew {
            break;
        }
    }
    (lo, hi, others)
}

/// A backup window for the page.
#[derive(Debug, Clone, Serialize)]
pub struct WindowView {
    pub name: String,
    pub frequency: Frequency,
    pub next_start: DateTime<Utc>,
    /// "Sat 2026-10-31 02:00", server time.
    pub next_start_server_time: String,
    /// "at 02:00", "on Sundays at 02:00", …
    pub starts: String,
    pub expected_minutes: i64,
    pub from_history: bool,
    /// Keep the reboot out of avoid_from .. avoid_to (HH:MM, server time).
    pub avoid_from: String,
    pub avoid_to: String,
    pub always_busy: bool,
    /// false for hourly backups (the reboot waits for them instead).
    pub checked_on_save: bool,
}

pub fn window_views<Tz: TimeZone>(windows: &[BackupWindow], now: DateTime<Utc>, tz: &Tz) -> Vec<WindowView>
where
    Tz::Offset: Display,
{
    let mut out: Vec<(String, WindowView)> = windows
        .iter()
        .map(|w| {
            let start = w.next_start(now);
            let from = start - w.before();
            let view = WindowView {
                name: w.name.clone(),
                frequency: w.frequency,
                next_start: start,
                next_start_server_time: start.with_timezone(tz).format("%a %Y-%m-%d %H:%M").to_string(),
                starts: starts_phrase(w, start, tz),
                expected_minutes: w.expected_minutes,
                from_history: w.from_history,
                avoid_from: hhmm(from, tz),
                avoid_to: hhmm(start + w.after(), tz),
                always_busy: w.always_busy(),
                checked_on_save: w.checked_on_save(),
            };
            (hhmm(from, tz), view)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
    out.into_iter().map(|(_, v)| v).collect()
}

// ── Running jobs ────────────────────────────────────────────────────────

/// Something a reboot would interrupt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunningJob {
    /// backup | panel_backup | restore | migration | upgrade | unknown
    pub kind: &'static str,
    pub name: String,
    pub since: Option<DateTime<Utc>>,
}

impl RunningJob {
    fn new(kind: &'static str, name: impl Into<String>, since: Option<DateTime<Utc>>) -> Self {
        Self { kind, name: name.into(), since }
    }
}

/// "backup 'Backup of alice (full)' and restore 'Restore of bob'".
pub fn describe_jobs(jobs: &[RunningJob]) -> String {
    let names: Vec<String> = jobs.iter().take(3).map(|j| j.name.clone()).collect();
    let mut s = names.join(", ");
    if jobs.len() > 3 {
        s.push_str(&format!(" and {} more", jobs.len() - 3));
    }
    s
}

static NEXT_JOB: AtomicU64 = AtomicU64::new(1);
static JOBS: Mutex<Option<HashMap<u64, RunningJob>>> = Mutex::new(None);

/// Marks work that runs inside this process and has no status row (a
/// restore) as running until the guard is dropped.
pub struct JobGuard(u64);

impl Drop for JobGuard {
    fn drop(&mut self) {
        if let Some(map) = JOBS.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            map.remove(&self.0);
        }
    }
}

pub fn track_job(kind: &'static str, name: impl Into<String>) -> JobGuard {
    let id = NEXT_JOB.fetch_add(1, AtomicOrdering::Relaxed);
    JOBS.lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(id, RunningJob::new(kind, name, Some(Utc::now())));
    JobGuard(id)
}

fn tracked_jobs() -> Vec<RunningJob> {
    let mut jobs: Vec<RunningJob> =
        JOBS.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|m| m.values().cloned().collect()).unwrap_or_default();
    jobs.sort_by(|a, b| a.since.cmp(&b.since));
    jobs
}

/// An upgrade started over SSH (`sudo amira-upgrade`, `bash upgrade.sh`).
pub fn is_upgrade_cmdline(args: &[&str]) -> bool {
    let base = |a: &str| a.rsplit('/').next().unwrap_or(a).to_owned();
    let Some(first) = args.first() else { return false };
    let shell = matches!(base(first).as_str(), "bash" | "sh" | "dash");
    args.iter().enumerate().any(|(i, a)| {
        let b = base(a);
        b == "amira-upgrade" && (i == 0 || shell) || b == "upgrade.sh" && (i == 0 || (shell && i == 1))
    })
}

fn upgrade_running_over_ssh() -> bool {
    let Ok(dir) = std::fs::read_dir("/proc") else { return false };
    let me = std::process::id().to_string();
    dir.flatten().any(|e| {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if !name.bytes().all(|b| b.is_ascii_digit()) || name == me {
            return false;
        }
        let Ok(raw) = std::fs::read(e.path().join("cmdline")) else { return false };
        let args: Vec<String> =
            raw.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        is_upgrade_cmdline(&args.iter().map(String::as_str).collect::<Vec<_>>())
    })
}

/// A query failed: count it as busy, so a reboot never starts blind.
fn unknown(what: &str, e: &sqlx::Error) -> RunningJob {
    tracing::warn!(error = %e, what, "reboot: could not check running jobs");
    RunningJob::new("unknown", format!("Could not check {what} (database error)"), None)
}

/// Everything that is running now and that a reboot would interrupt:
/// backups (`backups`, `panel_backups`), restores (in this process),
/// cPanel imports (`cpanel_imports`), an upgrade (started over SSH; Solo
/// has no one-click upgrade), a web-server switch and Compose deploys.
pub async fn running_jobs(db: &PgPool) -> Vec<RunningJob> {
    let mut jobs = Vec::new();

    // Rows a crash left "in progress" must not block reboots for ever.
    match sqlx::query_as::<_, (String, String, Option<DateTime<Utc>>)>(
        "SELECT a.username, b.backup_type, COALESCE(b.started_at, b.created_at) FROM backups b \
         JOIN accounts a ON a.id = b.account_id \
         WHERE b.status = 'in_progress' AND COALESCE(b.started_at, b.created_at) > NOW() - INTERVAL '24 hours' \
         ORDER BY 3",
    )
    .fetch_all(db)
    .await
    {
        Ok(rows) => jobs.extend(
            rows.into_iter().map(|(u, t, s)| RunningJob::new("backup", format!("Backup of {u} ({t})"), s)),
        ),
        Err(e) => jobs.push(unknown("backups", &e)),
    }
    match sqlx::query_scalar::<_, DateTime<Utc>>(
        "SELECT started_at FROM panel_backups WHERE status = 'in_progress' AND started_at > NOW() - INTERVAL '24 hours'",
    )
    .fetch_all(db)
    .await
    {
        Ok(rows) => jobs.extend(rows.into_iter().map(|s| RunningJob::new("panel_backup", "Panel self-backup", Some(s)))),
        Err(e) => jobs.push(unknown("the panel self-backup", &e)),
    }
    jobs.extend(tracked_jobs());
    match sqlx::query_as::<_, (String, String, Option<DateTime<Utc>>)>(
        "SELECT CASE WHEN source_filename = '' THEN 'an account' ELSE source_filename END, status, \
                COALESCE(started_at, updated_at) \
         FROM cpanel_imports WHERE status IN ('downloading', 'extracting', 'importing') ORDER BY 3",
    )
    .fetch_all(db)
    .await
    {
        Ok(rows) => jobs.extend(
            rows.into_iter().map(|(f, st, s)| RunningJob::new("migration", format!("cPanel import of {f} ({st})"), s)),
        ),
        Err(e) => jobs.push(unknown("cPanel imports", &e)),
    }
    if tokio::task::spawn_blocking(upgrade_running_over_ssh).await.unwrap_or(false) {
        jobs.push(RunningJob::new("upgrade", "Panel upgrade (started over SSH)", None));
    }
    // A web-server switch (its roll back at shutdown
    // usually cannot finish) and Compose deploys of this process (a mark of
    // another process is stale; compose_stacks::marker_busy).
    if tokio::task::spawn_blocking(crate::services::webserver::switch_in_progress).await.unwrap_or(false) {
        jobs.push(RunningJob::new("web_server_switch", "Web server switch", None));
    }
    match crate::services::compose_stacks::busy_stacks(db).await {
        Ok(rows) => jobs.extend(rows.into_iter().map(|(p, s)| RunningJob::new("compose_deploy", format!("Docker Compose deploy of {p}"), Some(s)))),
        Err(e) => jobs.push(unknown("Docker Compose deploys", &e)),
    }
    jobs
}

/// Every active backup schedule with its expected duration: the hosting
/// accounts' (`backup_schedules`, durations from `backups`) and the daily
/// panel self-backup at 03:00 UTC (tasks::panel_backup, durations from
/// `panel_backups`). A schedule's `next_run` already sits at its time of day.
pub async fn backup_windows(db: &PgPool) -> Result<Vec<BackupWindow>, AppError> {
    let now = Utc::now();
    let schedules: Vec<(Uuid, String, String, String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT s.id, a.username, s.backup_type, s.schedule, s.next_run FROM backup_schedules s \
         JOIN accounts a ON a.id = s.account_id WHERE s.is_active = TRUE ORDER BY a.username, s.created_at",
    )
    .fetch_all(db)
    .await?;
    let runs: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT schedule_id, secs FROM ( \
            SELECT schedule_id, \
                   EXTRACT(EPOCH FROM (completed_at - COALESCE(started_at, created_at)))::BIGINT AS secs, \
                   ROW_NUMBER() OVER (PARTITION BY schedule_id ORDER BY completed_at DESC) AS n \
            FROM backups WHERE schedule_id IS NOT NULL AND status = 'completed' AND completed_at IS NOT NULL \
         ) r WHERE n <= $1",
    )
    .bind(HISTORY_RUNS)
    .fetch_all(db)
    .await?;
    let mut by_schedule: HashMap<Uuid, Vec<i64>> = HashMap::new();
    for (id, secs) in runs {
        by_schedule.entry(id).or_default().push(secs);
    }
    let mut out: Vec<BackupWindow> = schedules
        .into_iter()
        .map(|(id, user, kind, schedule, next_run)| {
            let (expected, from_history) = expected_minutes(by_schedule.get(&id).map(Vec::as_slice).unwrap_or(&[]));
            BackupWindow {
                name: format!("{} {kind} backup of {user}", capitalize(&schedule)),
                frequency: Frequency::parse(&schedule),
                anchor: next_run.unwrap_or(now),
                expected_minutes: expected,
                from_history,
            }
        })
        .collect();

    let panel_runs: Vec<i64> = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM (completed_at - started_at))::BIGINT FROM panel_backups \
         WHERE status = 'completed' AND completed_at IS NOT NULL ORDER BY completed_at DESC LIMIT $1",
    )
    .bind(HISTORY_RUNS)
    .fetch_all(db)
    .await?;
    let (expected, from_history) = expected_minutes(&panel_runs);
    out.push(BackupWindow {
        name: "Panel self-backup".into(),
        frequency: Frequency::Daily,
        anchor: Utc.from_utc_datetime(&now.date_naive().and_hms_opt(3, 0, 0).unwrap_or_default()),
        expected_minutes: expected,
        from_history,
    });
    Ok(out)
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

// ── Storage ─────────────────────────────────────────────────────────────

type Row = (
    bool,
    String,
    String,
    Option<String>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<String>,
    Option<String>,
    Option<DateTime<Utc>>,
    Option<String>,
    DateTime<Utc>,
);

pub async fn load(db: &PgPool) -> Result<Setting, AppError> {
    let row: Option<Row> = sqlx::query_as(
        "SELECT enabled, time_of_day, repeat, weekday, once_at, armed_at, last_slot, last_result, \
                last_result_reason, last_result_at, postponed_reason, updated_at \
         FROM server_reboot_schedule WHERE id = 1",
    )
    .fetch_optional(db)
    .await?;
    let Some(r) = row else { return Ok(Setting::default()) };
    Ok(Setting {
        enabled: r.0,
        time: server_reboot::parse_hhmm(&r.1).unwrap_or_else(|_| Setting::default().time),
        repeat: Repeat::parse(&r.2).unwrap_or(Repeat::Once),
        weekday: r.3.as_deref().and_then(|w| parse_weekday(w).ok()),
        once_at: r.4,
        armed_at: r.5,
        last_slot: r.6,
        last_result: r.7,
        last_result_reason: r.8,
        last_result_at: r.9,
        postponed_reason: r.10,
        updated_at: r.11,
    })
}

/// Mark `slot` handled (`ran`/`skipped`) — only if nobody did yet and the
/// setting is still the one `seen` was read from. A `once` schedule turns off.
/// true = this call claimed it (and may reboot).
pub async fn claim_slot(db: &PgPool, seen: &Setting, slot: DateTime<Utc>, result: &str, reason: Option<&str>) -> Result<bool, AppError> {
    let done = sqlx::query(
        "UPDATE server_reboot_schedule SET last_slot = $1, last_result = $2, last_result_reason = $3, \
                last_result_at = NOW(), postponed_reason = NULL, \
                enabled = CASE WHEN repeat = 'once' THEN FALSE ELSE enabled END \
         WHERE id = 1 AND enabled AND (last_slot IS NULL OR last_slot < $1) AND updated_at = $4",
    )
    .bind(slot)
    .bind(result)
    .bind(reason)
    .bind(seen.updated_at)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

// ── Page / MCP ──────────────────────────────────────────────────────────

/// The next scheduled reboot (for the Status card and the MCP status).
#[derive(Debug, Clone, Serialize)]
pub struct NextReboot {
    pub at: DateTime<Utc>,
    pub at_server_time: String,
    pub repeat: Repeat,
    /// Set while a due reboot waits for running jobs.
    pub postponed_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LastRun {
    /// ran | skipped | failed
    pub result: String,
    pub reason: Option<String>,
    pub slot: Option<DateTime<Utc>>,
    pub slot_server_time: Option<String>,
    pub at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScheduleView {
    pub enabled: bool,
    /// HH:MM, server time.
    pub time: String,
    pub repeat: Repeat,
    pub weekday: Option<&'static str>,
    pub next: Option<NextReboot>,
    pub last_run: Option<LastRun>,
    pub backup_windows: Vec<WindowView>,
    pub server_timezone: String,
    pub margin_minutes: i64,
    pub postpone_max_minutes: i64,
}

pub fn server_time(at: DateTime<Utc>) -> String {
    at.with_timezone(&Local).format("%a %Y-%m-%d %H:%M").to_string()
}

pub fn next_reboot(s: &Setting) -> Option<NextReboot> {
    let at = next_slot(s, &Local::now())?;
    let due = at <= Utc::now();
    Some(NextReboot {
        at,
        at_server_time: server_time(at),
        repeat: s.repeat,
        postponed_reason: if due { s.postponed_reason.clone() } else { None },
    })
}

pub async fn view(db: &PgPool) -> Result<ScheduleView, AppError> {
    let s = load(db).await?;
    let windows = backup_windows(db).await?;
    Ok(build_view(&s, &windows))
}

fn build_view(s: &Setting, windows: &[BackupWindow]) -> ScheduleView {
    ScheduleView {
        enabled: s.enabled,
        time: s.time.format("%H:%M").to_string(),
        repeat: s.repeat,
        weekday: s.weekday.map(weekday_code),
        next: next_reboot(s),
        last_run: s.last_result.as_ref().map(|r| LastRun {
            result: r.clone(),
            reason: s.last_result_reason.clone(),
            slot: s.last_slot,
            slot_server_time: s.last_slot.map(server_time),
            at: s.last_result_at,
        }),
        backup_windows: window_views(windows, Utc::now(), &Local),
        server_timezone: server_reboot::server_timezone(),
        margin_minutes: MARGIN_MIN,
        postpone_max_minutes: POSTPONE_MAX_MIN,
    }
}

/// What saving `req` does, in the words the MCP preview uses.
pub fn describe_request(enabled: bool, time: NaiveTime, repeat: Repeat, weekday: Option<Weekday>) -> String {
    if !enabled {
        return "Turns the scheduled reboot off.".into();
    }
    let when = match (repeat, weekday) {
        (Repeat::Weekly, Some(wd)) => format!("every {} at {} (server time)", weekday_name(wd), time.format("%H:%M")),
        _ => format!(
            "once, at {} (server time)",
            server_time(server_reboot::next_occurrence(&Local::now(), time).with_timezone(&Utc))
        ),
    };
    format!(
        "Reboots the server gracefully {when}. Websites, mail and the panel are offline for a minute or two then. \
         If a backup, restore, transfer, migration or panel upgrade is running, the reboot waits for it (up to \
         {} hours) or is skipped."
    , POSTPONE_MAX_MIN / 60)
}

/// Check and save the setting; record it in the audit log. Refuses a time
/// that falls in a backup window.
pub async fn save(
    db: &PgPool,
    user: &AuthUser,
    req: &ScheduleRequest,
    via: &str,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> Result<ScheduleView, AppError> {
    let current = load(db).await?;
    let (enabled, time, repeat, weekday) = validate(req, &current)?;
    let now = Local::now();
    let windows = backup_windows(db).await?;
    if enabled {
        let slots = slots_to_check(repeat, time, weekday, &now);
        if let Some((w, start)) = find_conflict(&slots, &windows) {
            if w.always_busy() {
                return Err(AppError::Validation(conflict_message(w, start, &Local)));
            }
            let (lo, hi, others) = free_bounds(w, start, &windows);
            return Err(AppError::Validation(conflict_message_free(w, start, &Local, lo, hi, &others)));
        }
    }
    let once_at = match repeat {
        Repeat::Once if enabled => Some(server_reboot::next_occurrence(&now, time).with_timezone(&Utc)),
        _ => None,
    };
    sqlx::query(
        "INSERT INTO server_reboot_schedule (id, enabled, time_of_day, repeat, weekday, once_at, armed_at, \
                postponed_reason, updated_by, updated_at) \
         VALUES (1, $1, $2, $3, $4, $5, NOW(), NULL, $6, NOW()) \
         ON CONFLICT (id) DO UPDATE SET enabled = $1, time_of_day = $2, repeat = $3, weekday = $4, once_at = $5, \
                armed_at = NOW(), postponed_reason = NULL, updated_by = $6, updated_at = NOW()",
    )
    .bind(enabled)
    .bind(time.format("%H:%M").to_string())
    .bind(repeat.as_str())
    .bind(weekday.map(weekday_code))
    .bind(once_at)
    .bind(user.id)
    .execute(db)
    .await?;

    let saved = load(db).await?;
    let next = next_reboot(&saved);
    audit::log_action(
        db,
        Some(user.id),
        "server_reboot_schedule",
        Some("server"),
        None,
        Some(json!({
            "enabled": enabled,
            "time": time.format("%H:%M").to_string(),
            "repeat": repeat.as_str(),
            "weekday": weekday.map(weekday_code),
            "next": next.as_ref().map(|n| n.at),
            "via": via,
        })),
        ip,
        user_agent,
    )
    .await;
    Ok(build_view(&saved, &windows))
}

// ── The scheduler ───────────────────────────────────────────────────────

/// Start the scheduler (once, from main).
pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut last_check: Option<(DateTime<Utc>, DateTime<Utc>)> = None;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            if let Err(e) = tick(&state, &mut last_check).await {
                tracing::warn!(error = %e, "scheduled reboot check failed");
            }
        }
    });
}

async fn tick(state: &Arc<AppState>, last_check: &mut Option<(DateTime<Utc>, DateTime<Utc>)>) -> Result<(), AppError> {
    let s = load(&state.db).await?;
    let Some(slot) = due_slot(&s, &Local::now()) else {
        return Ok(());
    };
    let now = Utc::now();
    if !should_check(now, slot, *last_check) {
        return Ok(());
    }
    *last_check = Some((slot, now));
    let jobs = running_jobs(&state.db).await;
    let host = server_reboot::hostname();
    match decide(now, slot, &jobs) {
        Decision::Wait => {
            let reason = format!("Waiting for {} to finish", describe_jobs(&jobs));
            if s.postponed_reason.is_none() {
                audit_system(&state.db, "server_reboot_postponed", json!({ "slot": slot, "running": jobs })).await;
                tracing::info!(%slot, reason, "scheduled reboot postponed");
            }
            sqlx::query("UPDATE server_reboot_schedule SET postponed_reason = $1 WHERE id = 1 AND updated_at = $2")
                .bind(&reason)
                .bind(s.updated_at)
                .execute(&state.db)
                .await?;
        }
        Decision::Skip(reason) => {
            if claim_slot(&state.db, &s, slot, "skipped", Some(&reason)).await? {
                audit_system(&state.db, "server_reboot_skipped", json!({ "slot": slot, "reason": reason, "running": jobs })).await;
                tracing::warn!(%slot, reason, "scheduled reboot skipped");
                notify(
                    state,
                    format!("[{host}] Scheduled reboot skipped"),
                    format!(
                        "Scheduled reboot skipped: {reason}. The reboot of {host} planned for {} did not happen{}.",
                        server_time(slot),
                        if s.repeat == Repeat::Weekly { "; the next weekly one is still on" } else { "" }
                    ),
                )
                .await;
            }
        }
        Decision::Run => {
            if !claim_slot(&state.db, &s, slot, "ran", None).await? {
                return Ok(());
            }
            audit_system(&state.db, "server_reboot_scheduled_run", json!({ "slot": slot, "mode": "graceful" })).await;
            tracing::warn!(%slot, "scheduled reboot starting");
            notify(
                state,
                format!("[{host}] Server is rebooting (scheduled)"),
                format!(
                    "{host} is rebooting now: the scheduled graceful reboot for {}. Websites, mail and the panel are \
                     offline for a minute or two.",
                    server_time(slot)
                ),
            )
            .await;
            if let Err(e) = server_reboot::start_graceful().await {
                let msg = e.to_string();
                tracing::error!(error = %msg, "scheduled reboot failed");
                let _ = sqlx::query(
                    "UPDATE server_reboot_schedule SET last_result = 'failed', last_result_reason = $1 WHERE id = 1 AND last_slot = $2",
                )
                .bind(&msg)
                .bind(slot)
                .execute(&state.db)
                .await;
                audit_system(&state.db, "server_reboot_scheduled_failed", json!({ "slot": slot, "error": msg })).await;
                notify(state, format!("[{host}] Scheduled reboot failed"), format!("The scheduled reboot of {host} did not start: {msg}")).await;
            }
        }
    }
    Ok(())
}

async fn audit_system(db: &PgPool, action: &str, details: serde_json::Value) {
    audit::log_action(db, None, action, Some("server"), None, Some(details), None, None).await;
}

/// Sent before the reboot (awaited, with a time limit), so it still leaves.
async fn notify(state: &Arc<AppState>, subject: String, body: String) {
    let key = state.config.backups.as_ref().and_then(|b| b.encryption_key.as_ref()).and_then(|k| crate::services::crypto::parse_encryption_key(k).ok());
    let send = notifications::send_to_active_channels(&state.db, &state.http_client, &subject, &body, key.as_ref());
    if tokio::time::timeout(std::time::Duration::from_secs(20), send).await.is_err() {
        tracing::warn!("reboot notification timed out");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::FixedOffset;

    fn tz() -> FixedOffset {
        FixedOffset::east_opt(7 * 3600).unwrap()
    }
    fn at(d: u32, h: u32, m: u32) -> DateTime<FixedOffset> {
        tz().with_ymd_and_hms(2026, 10, d, h, m, 0).unwrap()
    }
    fn t(h: u32, m: u32) -> NaiveTime {
        NaiveTime::from_hms_opt(h, m, 0).unwrap()
    }
    fn utc(d: DateTime<FixedOffset>) -> DateTime<Utc> {
        d.with_timezone(&Utc)
    }
    fn window(freq: Frequency, anchor: DateTime<FixedOffset>, minutes: i64) -> BackupWindow {
        BackupWindow {
            name: "Daily full".into(),
            frequency: freq,
            anchor: utc(anchor),
            expected_minutes: minutes,
            from_history: true,
        }
    }
    fn weekly(wd: Weekday, time: NaiveTime, armed: DateTime<FixedOffset>) -> Setting {
        Setting {
            enabled: true,
            time,
            repeat: Repeat::Weekly,
            weekday: Some(wd),
            armed_at: Some(utc(armed)),
            ..Setting::default()
        }
    }

    // 2026-10-30 is a Friday; 2026-11-01 a Sunday.

    #[test]
    fn weekdays_parse() {
        assert_eq!(parse_weekday("sun").unwrap(), Weekday::Sun);
        assert_eq!(parse_weekday(" Sunday ").unwrap(), Weekday::Sun);
        assert_eq!(parse_weekday("THU").unwrap(), Weekday::Thu);
        assert!(parse_weekday("monkey").is_err());
        assert!(parse_weekday("7").is_err());
        assert!(parse_weekday("").is_err());
        assert_eq!(Repeat::parse("weekly").unwrap(), Repeat::Weekly);
        assert!(Repeat::parse("daily").is_err());
    }

    #[test]
    fn validation_keeps_or_requires_fields() {
        let cur = Setting::default();
        let req = ScheduleRequest { enabled: true, time: Some("4:30".into()), repeat: Some("weekly".into()), weekday: None };
        assert!(validate(&req, &cur).is_err(), "weekly needs a weekday");
        let req = ScheduleRequest { weekday: Some("sun".into()), ..req };
        assert_eq!(validate(&req, &cur).unwrap(), (true, t(4, 30), Repeat::Weekly, Some(Weekday::Sun)));
        let off = ScheduleRequest { enabled: false, time: None, repeat: None, weekday: None };
        assert_eq!(validate(&off, &cur).unwrap(), (false, t(3, 0), Repeat::Once, None));
        let bad = ScheduleRequest { enabled: true, time: Some("25:00".into()), repeat: None, weekday: None };
        assert!(validate(&bad, &cur).is_err());
    }

    #[test]
    fn weekly_occurrences() {
        let now = at(30, 14, 0); // Fri
        assert_eq!(next_weekly(&now, Weekday::Sun, t(3, 0)), tz().with_ymd_and_hms(2026, 11, 1, 3, 0, 0).unwrap());
        // Same weekday, later today; and exactly now has passed → next week.
        assert_eq!(next_weekly(&now, Weekday::Fri, t(22, 0)), at(30, 22, 0));
        assert_eq!(next_weekly(&now, Weekday::Fri, t(14, 0)), tz().with_ymd_and_hms(2026, 11, 6, 14, 0, 0).unwrap());
        assert_eq!(latest_weekly(&now, Weekday::Fri, t(14, 0)), Some(at(30, 14, 0)));
        assert_eq!(latest_weekly(&now, Weekday::Fri, t(14, 1)), Some(at(23, 14, 1)));
        assert_eq!(latest_weekly(&now, Weekday::Sun, t(3, 0)), Some(at(25, 3, 0)));
    }

    #[test]
    fn due_slot_respects_arming_and_the_last_slot() {
        let s = weekly(Weekday::Fri, t(14, 0), at(29, 9, 0));
        // Before the time: nothing; at and after it: the slot.
        assert_eq!(due_slot(&s, &at(30, 13, 59)), None);
        assert_eq!(due_slot(&s, &at(30, 14, 0)), Some(utc(at(30, 14, 0))));
        assert_eq!(due_slot(&s, &at(30, 15, 30)), Some(utc(at(30, 14, 0))));
        // Saved after this week's slot: it does not fire for it.
        let late = weekly(Weekday::Fri, t(14, 0), at(30, 14, 0) + Duration::seconds(30));
        assert_eq!(due_slot(&late, &at(30, 14, 5)), None);
        // Handled: never again — also not after the reboot (clock moved on).
        let done = Setting { last_slot: Some(utc(at(30, 14, 0))), ..s.clone() };
        assert_eq!(due_slot(&done, &at(30, 14, 3)), None);
        assert_eq!(due_slot(&done, &at(30, 23, 0)), None);
        // …but the next week's slot does fire.
        let next_week = tz().with_ymd_and_hms(2026, 11, 6, 14, 0, 0).unwrap();
        assert_eq!(due_slot(&done, &next_week), Some(utc(next_week)));
        // Off: nothing.
        assert_eq!(due_slot(&Setting { enabled: false, ..s }, &at(30, 14, 0)), None);
    }

    #[test]
    fn once_fires_once() {
        let s = Setting {
            enabled: true,
            time: t(3, 0),
            repeat: Repeat::Once,
            once_at: Some(utc(at(31, 3, 0))),
            armed_at: Some(utc(at(30, 14, 0))),
            ..Setting::default()
        };
        assert_eq!(next_slot(&s, &at(30, 14, 0)), Some(utc(at(31, 3, 0))));
        assert_eq!(due_slot(&s, &at(31, 2, 59)), None);
        assert_eq!(due_slot(&s, &at(31, 3, 1)), Some(utc(at(31, 3, 0))));
        let done = Setting { last_slot: Some(utc(at(31, 3, 0))), ..s.clone() };
        assert_eq!(due_slot(&done, &at(31, 3, 2)), None);
        assert_eq!(next_slot(&done, &at(31, 3, 2)), None);
    }

    #[test]
    fn decisions_wait_then_skip() {
        let slot = utc(at(31, 3, 0));
        let busy = vec![RunningJob::new("backup", "Backup of alice (full)", None)];
        assert_eq!(decide(slot, slot, &[]), Decision::Run);
        assert_eq!(decide(slot, slot, &busy), Decision::Wait);
        assert_eq!(decide(slot + Duration::minutes(119), slot, &busy), Decision::Wait);
        // Jobs finished within the two hours: run late.
        assert_eq!(decide(slot + Duration::minutes(115), slot, &[]), Decision::Run);
        match decide(slot + Duration::minutes(120), slot, &busy) {
            Decision::Skip(r) => assert!(r.contains("Backup of alice (full) still running"), "{r}"),
            d => panic!("{d:?}"),
        }
        // The panel was down for the whole window: skipped, not run hours late.
        assert!(matches!(decide(slot + Duration::hours(5), slot, &[]), Decision::Skip(_)));
    }

    #[test]
    fn rechecks_every_five_minutes() {
        let slot = utc(at(31, 3, 0));
        assert!(should_check(slot, slot, None));
        assert!(!should_check(slot + Duration::minutes(4), slot, Some((slot, slot))));
        assert!(should_check(slot + Duration::minutes(5), slot, Some((slot, slot))));
        // A different slot is looked at at once.
        assert!(should_check(slot, slot, Some((slot - Duration::weeks(1), slot))));
    }

    #[test]
    fn durations_are_estimated_from_history() {
        assert_eq!(expected_minutes(&[]), (DEFAULT_BACKUP_MIN, false));
        assert_eq!(expected_minutes(&[600, 2880, 1200]), (48, true));
        assert_eq!(expected_minutes(&[61]), (2, true));
        assert_eq!(expected_minutes(&[0]), (1, true));
        assert_eq!(expected_minutes(&[-5]), (DEFAULT_BACKUP_MIN, false));
    }

    #[test]
    fn daily_window_and_message() {
        // Daily full at 02:00, took up to 48 min: keep out of 01:30 ..= 03:18.
        let w = window(Frequency::Daily, at(31, 2, 0), 48);
        assert_eq!(w.start_covering(utc(at(30, 1, 30))), Some(utc(at(30, 2, 0))));
        assert_eq!(w.start_covering(utc(at(31, 3, 18))), Some(utc(at(31, 2, 0))));
        assert_eq!(w.start_covering(utc(at(31, 1, 29))), None);
        assert_eq!(w.start_covering(utc(at(31, 3, 19))), None);
        // Far in the future and in the past it repeats every day.
        assert!(w.start_covering(utc(at(12, 2, 30))).is_some());
        let (cw, start) = find_conflict(&[utc(at(31, 2, 30))], std::slice::from_ref(&w)).unwrap();
        assert_eq!(
            conflict_message(cw, start, &tz()),
            "Backups 'Daily full' start at 02:00 and recently took up to 48 min — choose a time before 01:30 or after 03:18."
        );
    }

    #[test]
    fn windows_wrap_past_midnight() {
        // 23:50 + 40 min + 30 min margin ends at 01:00 the next day.
        let w = window(Frequency::Daily, at(30, 23, 50), 40);
        assert!(w.start_covering(utc(at(31, 0, 45))).is_some());
        assert!(w.start_covering(utc(at(31, 1, 0))).is_some());
        assert!(w.start_covering(utc(at(31, 1, 1))).is_none());
        assert!(w.start_covering(utc(at(31, 23, 20))).is_some());
        assert!(w.start_covering(utc(at(31, 23, 19))).is_none());
        let start = w.start_covering(utc(at(31, 0, 10))).unwrap();
        assert!(conflict_message(&w, start, &tz()).ends_with("choose a time before 23:20 or after 01:00."));
        // A backup at 00:10 blocks a reboot the evening before (margin).
        let early = window(Frequency::Daily, at(31, 0, 10), 5);
        assert!(early.start_covering(utc(at(30, 23, 45))).is_some());
        assert!(early.start_covering(utc(at(30, 23, 39))).is_none());
    }

    #[test]
    fn weekly_and_monthly_backups() {
        // Weekly on Sunday 02:00, 20 min.
        let w = window(Frequency::Weekly, tz().with_ymd_and_hms(2026, 11, 1, 2, 0, 0).unwrap(), 20);
        let sun = |h, m| utc(tz().with_ymd_and_hms(2026, 11, 8, h, m, 0).unwrap());
        assert!(w.start_covering(sun(2, 30)).is_some());
        assert!(w.start_covering(utc(at(31, 2, 30))).is_none(), "a Saturday is free");
        let (_, start) = find_conflict(&[sun(1, 45)], std::slice::from_ref(&w)).unwrap();
        assert_eq!(
            conflict_message(&w, start, &tz()),
            "Backups 'Daily full' start on Sundays at 02:00 and recently took up to 20 min — choose a time before 01:30 or after 02:50."
        );
        // A weekly Saturday reboot at 02:30 never meets it…
        let slots = slots_to_check(Repeat::Weekly, t(2, 30), Some(Weekday::Sat), &at(30, 12, 0));
        assert_eq!(slots.len(), WEEKS_CHECKED);
        assert!(find_conflict(&slots, std::slice::from_ref(&w)).is_none());
        // …but a 30-day backup drifts onto a Saturday within the year.
        let m = window(Frequency::Monthly, tz().with_ymd_and_hms(2026, 11, 2, 2, 0, 0).unwrap(), 20);
        let (_, start) = find_conflict(&slots, std::slice::from_ref(&m)).expect("monthly meets Saturday");
        assert_eq!(start.with_timezone(&tz()).weekday(), Weekday::Sat);
        assert!(conflict_message(&m, start, &tz()).contains("(every 30 days)"));
        // A once reboot only meets the monthly backup on its own day.
        let once = slots_to_check(Repeat::Once, t(2, 15), None, &at(30, 12, 0));
        assert_eq!(once, vec![utc(at(31, 2, 15))]);
        assert!(find_conflict(&once, std::slice::from_ref(&m)).is_none());
        let once_on_day = slots_to_check(Repeat::Once, t(2, 15), None, &tz().with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap());
        assert!(find_conflict(&once_on_day, std::slice::from_ref(&m)).is_some());
    }

    #[test]
    fn hourly_and_endless_backups() {
        let h = window(Frequency::Hourly, at(30, 0, 15), 5);
        assert!(h.always_busy());
        assert!(!h.checked_on_save());
        assert!(find_conflict(&[utc(at(31, 3, 0))], std::slice::from_ref(&h)).is_none());
        let long = window(Frequency::Daily, at(30, 1, 0), 23 * 60);
        assert!(long.always_busy());
        let (w, start) = find_conflict(&[utc(at(31, 13, 0))], std::slice::from_ref(&long)).unwrap();
        assert!(conflict_message(w, start, &tz()).contains("leaves no free time"));
    }

    #[test]
    fn no_history_says_so() {
        let w = BackupWindow { from_history: false, expected_minutes: DEFAULT_BACKUP_MIN, ..window(Frequency::Daily, at(31, 2, 0), 0) };
        let msg = conflict_message(&w, utc(at(31, 2, 0)), &tz());
        assert!(msg.contains("no finished run yet, so 60 min are assumed"), "{msg}");
        assert!(msg.ends_with("before 01:30 or after 03:30."), "{msg}");
    }

    #[test]
    fn window_views_show_the_next_start_and_sort() {
        let a = window(Frequency::Daily, at(30, 2, 0), 48);
        let b = BackupWindow { name: "Panel self-backup".into(), ..window(Frequency::Daily, at(30, 1, 0), 10) };
        let views = window_views(&[a, b], utc(at(30, 14, 0)), &tz());
        assert_eq!(views[0].name, "Panel self-backup");
        assert_eq!((views[0].avoid_from.as_str(), views[0].avoid_to.as_str()), ("00:30", "01:40"));
        assert_eq!(views[1].next_start, utc(at(31, 2, 0)));
        assert_eq!(views[1].next_start_server_time, "Sat 2026-10-31 02:00");
        // While it runs, the running one is "next".
        let running = window(Frequency::Daily, at(30, 2, 0), 48);
        assert_eq!(running.next_start(utc(at(30, 2, 40))), utc(at(30, 2, 0)));
    }

    #[test]
    fn running_jobs_are_tracked_and_described() {
        let before = tracked_jobs().len();
        let g = track_job("restore", "Restore of alice's backup");
        assert!(tracked_jobs().iter().any(|j| j.name == "Restore of alice's backup"));
        drop(g);
        assert_eq!(tracked_jobs().len(), before);
        let jobs: Vec<RunningJob> = (1..=5).map(|i| RunningJob::new("backup", format!("b{i}"), None)).collect();
        assert_eq!(describe_jobs(&jobs), "b1, b2, b3 and 2 more");
    }

    #[test]
    fn upgrades_started_over_ssh_are_seen() {
        assert!(is_upgrade_cmdline(&["/bin/bash", "/usr/local/sbin/amira-upgrade", "--yes"]));
        assert!(is_upgrade_cmdline(&["/usr/local/sbin/amira-upgrade"]));
        assert!(is_upgrade_cmdline(&["bash", "upgrade.sh"]));
        assert!(is_upgrade_cmdline(&["bash", "/tmp/amira-solo-1.16.0/installer/solo/upgrade.sh", "--yes"]));
        assert!(!is_upgrade_cmdline(&["vim", "upgrade.sh"]));
        assert!(!is_upgrade_cmdline(&["grep", "amira-upgrade", "/var/log/syslog"]));
        assert!(!is_upgrade_cmdline(&["/opt/amira/bin/amira-api"]));
        assert!(!is_upgrade_cmdline(&[]));
    }

    #[test]
    fn suggestion_skips_neighbouring_windows() {
        // pro-test on 2026-10-30: account backup 02:34 (1 min), panel
        // self-backup 03:00 (1 min) -> windows 02:04-03:05 and 02:30-03:31.
        let a = BackupWindow { name: "Daily full backup of admin".into(), ..window(Frequency::Daily, at(31, 2, 34), 1) };
        let b = BackupWindow { name: "Panel self-backup".into(), ..window(Frequency::Daily, at(31, 3, 0), 1) };
        let windows = vec![a.clone(), b];
        let start = utc(at(31, 2, 34));
        let (lo, hi, others) = free_bounds(&a, start, &windows);
        assert_eq!(lo.with_timezone(&tz()).format("%H:%M").to_string(), "02:04");
        assert_eq!(hi.with_timezone(&tz()).format("%H:%M").to_string(), "03:31");
        assert_eq!(others, ["Panel self-backup"]);
        let msg = conflict_message_free(&a, start, &tz(), lo, hi, &others);
        assert!(msg.ends_with("('Panel self-backup' runs right next to it) — choose a time before 02:04 or after 03:31."), "{msg}");
        // A lone window keeps its own bounds.
        let (lo, hi, others) = free_bounds(&a, start, std::slice::from_ref(&a));
        assert_eq!((lo, hi), (start - a.before(), start + a.after()));
        assert!(others.is_empty());
    }
}
