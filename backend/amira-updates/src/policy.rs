//! Per-server settings, the clocks (maintenance window, checks, automatic
//! runs, digest) and the kernel-reboot rule.
//!
//! All times are the server's local time (the products pass
//! `chrono::Local::now().naive_local()`), as for backups and the scheduled
//! reboot.

use std::cmp::Ordering;

use amira_guard::severity::Severity;
use amira_guard::vulnfeed::Advisory;
use chrono::{DateTime, Datelike, Duration, NaiveDateTime, NaiveTime, Utc, Weekday};
use serde::{Deserialize, Serialize};

use crate::dpkg_cmp;

/// Default window start (server time).
pub const DEFAULT_WINDOW_START: &str = "04:00";
/// Default window length (minutes).
pub const DEFAULT_WINDOW_MINUTES: u32 = 120;
/// Shortest / longest window the owner may set (minutes).
pub const MIN_WINDOW_MINUTES: u32 = 30;
pub const MAX_WINDOW_MINUTES: u32 = 480;
/// A window run starts only when at least this much of the window is left.
pub const MIN_REMAINING_MINUTES: i64 = 15;
/// apt's package lists are refreshed and re-read at most this often.
pub const CHECK_EVERY_MINUTES: i64 = 60;
/// Automatic-class runs happen at most this often.
pub const AUTO_EVERY_MINUTES: i64 = 60;
/// The digest goes out after this hour (server time).
pub const DIGEST_HOUR: u32 = 8;

/// `critical_kernel` (default): reboot in the window only for a pending
/// kernel that fixes a known exploited or critical advisory; `never`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RebootPolicy {
    #[default]
    CriticalKernel,
    Never,
}

impl RebootPolicy {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RebootPolicy::CriticalKernel => "critical_kernel",
            RebootPolicy::Never => "never",
        }
    }
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "critical_kernel" => Some(RebootPolicy::CriticalKernel),
            "never" => Some(RebootPolicy::Never),
            _ => None,
        }
    }
}

/// How often the digest goes to the admins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Digest {
    #[default]
    Daily,
    Weekly,
    Off,
}

impl Digest {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Digest::Daily => "daily",
            Digest::Weekly => "weekly",
            Digest::Off => "off",
        }
    }
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "daily" => Some(Digest::Daily),
            "weekly" => Some(Digest::Weekly),
            "off" => Some(Digest::Off),
            _ => None,
        }
    }
}

/// The owner's settings (one per server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// `HH:MM`, server time.
    pub window_start: String,
    pub window_minutes: u32,
    /// Apply the automatic class as soon as it is found.
    pub automatic_enabled: bool,
    /// Apply the window class inside the maintenance window.
    pub window_enabled: bool,
    /// Tell the admins about ask-first updates (they are never applied by
    /// themselves either way).
    pub ask_first_notify: bool,
    pub reboot_policy: RebootPolicy,
    pub digest: Digest,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            window_start: DEFAULT_WINDOW_START.to_owned(),
            window_minutes: DEFAULT_WINDOW_MINUTES,
            automatic_enabled: true,
            window_enabled: true,
            ask_first_notify: true,
            reboot_policy: RebootPolicy::CriticalKernel,
            digest: Digest::Daily,
        }
    }
}

/// A change from the page or MCP: only the fields given.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsPatch {
    #[serde(default)]
    pub window_start: Option<String>,
    #[serde(default)]
    pub window_minutes: Option<u32>,
    #[serde(default)]
    pub automatic_enabled: Option<bool>,
    #[serde(default)]
    pub window_enabled: Option<bool>,
    #[serde(default)]
    pub ask_first_notify: Option<bool>,
    #[serde(default)]
    pub reboot_policy: Option<String>,
    #[serde(default)]
    pub digest: Option<String>,
}

impl SettingsPatch {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == SettingsPatch::default()
    }
}

/// `HH:MM` (24-hour; `4:00` is accepted and becomes `04:00`).
#[must_use]
pub fn parse_hhmm(s: &str) -> Option<NaiveTime> {
    let (h, m) = s.trim().split_once(':')?;
    if h.is_empty() || h.len() > 2 || m.len() != 2 || !h.chars().chain(m.chars()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    NaiveTime::from_hms_opt(h.parse().ok()?, m.parse().ok()?, 0)
}

/// Apply a patch to the current settings, validating every field.
///
/// # Errors
/// A plain message naming the first invalid field.
pub fn apply_patch(current: &Settings, p: &SettingsPatch) -> Result<Settings, String> {
    let mut s = current.clone();
    if let Some(t) = &p.window_start {
        let t = parse_hhmm(t).ok_or("window_start must be HH:MM (24-hour, e.g. 04:00)")?;
        s.window_start = t.format("%H:%M").to_string();
    }
    if let Some(m) = p.window_minutes {
        if !(MIN_WINDOW_MINUTES..=MAX_WINDOW_MINUTES).contains(&m) {
            return Err(format!("window_minutes must be between {MIN_WINDOW_MINUTES} and {MAX_WINDOW_MINUTES}"));
        }
        s.window_minutes = m;
    }
    if let Some(v) = p.automatic_enabled {
        s.automatic_enabled = v;
    }
    if let Some(v) = p.window_enabled {
        s.window_enabled = v;
    }
    if let Some(v) = p.ask_first_notify {
        s.ask_first_notify = v;
    }
    if let Some(r) = &p.reboot_policy {
        s.reboot_policy = RebootPolicy::parse(r.trim()).ok_or("reboot_policy must be critical_kernel or never")?;
    }
    if let Some(d) = &p.digest {
        s.digest = Digest::parse(d.trim()).ok_or("digest must be daily, weekly or off")?;
    }
    Ok(s)
}

/// What changes, in plain words (for the confirmation preview and audit).
#[must_use]
pub fn describe_changes(old: &Settings, new: &Settings) -> Vec<String> {
    let mut v = Vec::new();
    if old.window_start != new.window_start || old.window_minutes != new.window_minutes {
        v.push(format!(
            "Maintenance window: {} for {} min → {} for {} min",
            old.window_start, old.window_minutes, new.window_start, new.window_minutes
        ));
    }
    let onoff = |b: bool| if b { "on" } else { "off" };
    if old.automatic_enabled != new.automatic_enabled {
        v.push(format!("Automatic patches: {} → {}", onoff(old.automatic_enabled), onoff(new.automatic_enabled)));
    }
    if old.window_enabled != new.window_enabled {
        v.push(format!("Window updates: {} → {}", onoff(old.window_enabled), onoff(new.window_enabled)));
    }
    if old.ask_first_notify != new.ask_first_notify {
        v.push(format!("Notify about ask-first updates: {} → {}", onoff(old.ask_first_notify), onoff(new.ask_first_notify)));
    }
    if old.reboot_policy != new.reboot_policy {
        v.push(format!("Automatic reboot: {} → {}", reboot_words(old.reboot_policy), reboot_words(new.reboot_policy)));
    }
    if old.digest != new.digest {
        v.push(format!("Digest: {} → {}", old.digest.as_str(), new.digest.as_str()));
    }
    v
}

/// The reboot setting in plain words.
#[must_use]
pub fn reboot_words(p: RebootPolicy) -> &'static str {
    match p {
        RebootPolicy::CriticalKernel => "in the window, only for a kernel that fixes a known exploited or critical issue",
        RebootPolicy::Never => "never (the owner reboots)",
    }
}

// ── The maintenance window ──────────────────────────────────────────

/// Where the clock is relative to the window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WindowState {
    pub open: bool,
    /// The window instance now open or next (`start`..`end`).
    pub start: NaiveDateTime,
    pub end: NaiveDateTime,
    /// Identifies the open instance (its start, `2026-11-07T04:00`), so a
    /// window's updates run once.
    pub id: Option<String>,
    /// Minutes left in the open window.
    pub minutes_left: i64,
}

/// The window around `now` (a window may cross midnight).
#[must_use]
pub fn window_state(now: NaiveDateTime, start: NaiveTime, minutes: u32) -> WindowState {
    let len = Duration::minutes(i64::from(minutes));
    let today = now.date();
    for day in [today - Duration::days(1), today] {
        let s = day.and_time(start);
        let e = s + len;
        if s <= now && now < e {
            return WindowState {
                open: true,
                start: s,
                end: e,
                id: Some(s.format("%Y-%m-%dT%H:%M").to_string()),
                minutes_left: (e - now).num_minutes(),
            };
        }
    }
    let mut s = today.and_time(start);
    if s <= now {
        s += Duration::days(1);
    }
    WindowState { open: false, start: s, end: s + len, id: None, minutes_left: 0 }
}

/// A window run may start now: the window is open, has not had its run
/// yet (`last_window_id`) and enough of it is left.
#[must_use]
pub fn window_run_allowed(w: &WindowState, last_window_id: Option<&str>) -> bool {
    w.open && w.minutes_left >= MIN_REMAINING_MINUTES && w.id.as_deref() != last_window_id
}

// ── Clocks ──────────────────────────────────────────────────────────

/// `last` is at least `every_minutes` ago (or never).
#[must_use]
pub fn elapsed(last: Option<DateTime<Utc>>, now: DateTime<Utc>, every_minutes: i64) -> bool {
    last.is_none_or(|l| now - l >= Duration::minutes(every_minutes) || l > now + Duration::minutes(5))
}

/// The digest is due: after [`DIGEST_HOUR`] (server time), once a day, or
/// once a week from Monday.
#[must_use]
pub fn digest_due(freq: Digest, now: NaiveDateTime, last_sent: Option<NaiveDateTime>) -> bool {
    let slot_time = NaiveTime::from_hms_opt(DIGEST_HOUR, 0, 0).unwrap_or_default();
    let slot = match freq {
        Digest::Off => return false,
        Digest::Daily => now.date().and_time(slot_time),
        Digest::Weekly => {
            let back = i64::from(now.weekday().num_days_from_monday());
            let monday = now.date() - Duration::days(back);
            let s = monday.and_time(slot_time);
            if now.weekday() == Weekday::Mon && now < s {
                // Monday before 08:00: last week's slot.
                s - Duration::days(7)
            } else {
                s
            }
        }
    };
    if now < slot {
        return false;
    }
    last_sent.is_none_or(|l| l < slot)
}

/// How far back a digest looks (for its counts).
#[must_use]
pub fn digest_period_days(freq: Digest) -> i64 {
    match freq {
        Digest::Weekly => 7,
        _ => 1,
    }
}

// ── The kernel-reboot rule ──────────────────────────────────────────

/// Whether to reboot for the pending kernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RebootDecision {
    /// No reboot is pending.
    NotNeeded,
    /// Reboot in the window: the new kernel fixes this advisory.
    Allowed { advisory: String },
    /// A reboot is pending; the owner decides.
    WaitForOwner { reason: String },
}

/// The newest installed kernel image (`linux-image-<digit>…` packages, by
/// Debian version), from `(package, version)` pairs.
#[must_use]
pub fn newest_kernel(installed: &[(String, String)]) -> Option<String> {
    installed
        .iter()
        .filter(|(p, _)| p.strip_prefix("linux-image-").is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit())))
        .map(|(_, v)| v.clone())
        .max_by(|a, b| dpkg_cmp(a, b))
}

/// Kernel advisories that would justify a reboot: the running kernel's
/// package (`linux-image`, or a `linux-image*` pattern), known exploited or
/// critical, with a fixed version.
fn justifying(a: &Advisory) -> bool {
    (a.package == "linux-image" || a.package.starts_with("linux-image"))
        && (a.known_exploited || a.severity == Severity::Critical)
        && a.fixed_in.is_some()
}

/// The decision for a pending reboot.
///
/// - `reboot_required`: `/run/reboot-required` exists.
/// - `kernel_pending`: the newest installed kernel is newer than the
///   running one (the reboot is for a kernel, not only for libraries).
/// - `running` / `newest`: Debian versions of the running kernel's package
///   and of the newest installed kernel.
#[must_use]
pub fn reboot_decision(
    policy: RebootPolicy,
    reboot_required: bool,
    kernel_pending: bool,
    advisories: &[Advisory],
    running: Option<&str>,
    newest: Option<&str>,
) -> RebootDecision {
    if !reboot_required && !kernel_pending {
        return RebootDecision::NotNeeded;
    }
    if !kernel_pending {
        return RebootDecision::WaitForOwner {
            reason: "Updated system libraries take full effect after a reboot (no new kernel)".to_owned(),
        };
    }
    if policy == RebootPolicy::Never {
        return RebootDecision::WaitForOwner { reason: "A new kernel is installed; automatic reboots are off".to_owned() };
    }
    let (Some(running), Some(newest)) = (running, newest) else {
        return RebootDecision::WaitForOwner { reason: "A new kernel is installed; its version could not be read".to_owned() };
    };
    for a in advisories.iter().filter(|a| justifying(a)) {
        let Some(fixed) = a.fixed_in.as_deref() else { continue };
        if dpkg_cmp(running, fixed) == Ordering::Less && dpkg_cmp(newest, fixed) != Ordering::Less {
            return RebootDecision::Allowed { advisory: a.id.clone() };
        }
    }
    RebootDecision::WaitForOwner {
        reason: "A new kernel is installed; it does not fix a known exploited or critical issue, so the reboot waits for you"
            .to_owned(),
    }
}

/// A critical/exploited kernel advisory the running kernel is exposed to
/// and that no installed kernel fixes yet (for the immediate alert).
#[must_use]
pub fn unfixed_kernel_exposure<'a>(advisories: &'a [Advisory], running: Option<&str>, newest: Option<&str>) -> Option<&'a Advisory> {
    let running = running?;
    advisories.iter().find(|a| {
        (a.package == "linux-image" || a.package.starts_with("linux-image"))
            && (a.known_exploited || a.severity == Severity::Critical)
            && match a.fixed_in.as_deref() {
                None => true,
                Some(f) => dpkg_cmp(running, f) == Ordering::Less && newest.is_none_or(|n| dpkg_cmp(n, f) == Ordering::Less),
            }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn at(d: u32, h: u32, m: u32) -> NaiveDateTime {
        NaiveDate::from_ymd_opt(2026, 11, d).unwrap().and_hms_opt(h, m, 0).unwrap()
    }
    fn t(h: u32, m: u32) -> NaiveTime {
        NaiveTime::from_hms_opt(h, m, 0).unwrap()
    }
    fn adv(id: &str, pkg: &str, fixed: Option<&str>, sev: Severity, kev: bool) -> Advisory {
        Advisory { id: id.into(), package: pkg.into(), fixed_in: fixed.map(Into::into), severity: sev, known_exploited: kev, summary: String::new() }
    }

    #[test]
    fn defaults_match_the_design() {
        let s = Settings::default();
        assert_eq!(s.window_start, "04:00");
        assert_eq!(s.window_minutes, 120);
        assert!(s.automatic_enabled && s.window_enabled && s.ask_first_notify);
        assert_eq!(s.reboot_policy, RebootPolicy::CriticalKernel);
        assert_eq!(s.digest, Digest::Daily);
    }

    #[test]
    fn patches_are_validated() {
        let s = Settings::default();
        let p = SettingsPatch { window_start: Some("3:30".into()), window_minutes: Some(90), digest: Some("weekly".into()), ..Default::default() };
        let n = apply_patch(&s, &p).unwrap();
        assert_eq!((n.window_start.as_str(), n.window_minutes, n.digest), ("03:30", 90, Digest::Weekly));
        assert_eq!(describe_changes(&s, &n).len(), 2);
        for bad in ["25:00", "04:60", "4", "04:0", "aa:bb", "", "04:00:00", "-1:00"] {
            assert!(apply_patch(&s, &SettingsPatch { window_start: Some(bad.into()), ..Default::default() }).is_err(), "{bad}");
        }
        assert!(apply_patch(&s, &SettingsPatch { window_minutes: Some(10), ..Default::default() }).is_err());
        assert!(apply_patch(&s, &SettingsPatch { window_minutes: Some(481), ..Default::default() }).is_err());
        assert!(apply_patch(&s, &SettingsPatch { reboot_policy: Some("always".into()), ..Default::default() }).is_err());
        assert!(apply_patch(&s, &SettingsPatch { digest: Some("hourly".into()), ..Default::default() }).is_err());
        let off = apply_patch(&s, &SettingsPatch { reboot_policy: Some("never".into()), automatic_enabled: Some(false), ..Default::default() }).unwrap();
        assert_eq!(off.reboot_policy, RebootPolicy::Never);
        assert!(!off.automatic_enabled);
        assert!(SettingsPatch::default().is_empty());
    }

    #[test]
    fn window_open_and_next() {
        let w = window_state(at(7, 4, 30), t(4, 0), 120);
        assert!(w.open);
        assert_eq!(w.id.as_deref(), Some("2026-11-07T04:00"));
        assert_eq!(w.minutes_left, 90);
        let before = window_state(at(7, 3, 59), t(4, 0), 120);
        assert!(!before.open);
        assert_eq!(before.start, at(7, 4, 0));
        let after = window_state(at(7, 6, 0), t(4, 0), 120);
        assert!(!after.open, "the end is exclusive");
        assert_eq!(after.start, at(8, 4, 0));
    }

    #[test]
    fn window_across_midnight() {
        let w = window_state(at(8, 0, 30), t(23, 0), 120);
        assert!(w.open);
        assert_eq!(w.id.as_deref(), Some("2026-11-07T23:00"));
        assert_eq!(w.minutes_left, 30);
        let w2 = window_state(at(7, 23, 10), t(23, 0), 120);
        assert_eq!(w2.id.as_deref(), Some("2026-11-07T23:00"));
        assert!(!window_state(at(8, 1, 0), t(23, 0), 120).open);
    }

    #[test]
    fn a_window_runs_once_and_not_at_its_very_end() {
        let w = window_state(at(7, 4, 5), t(4, 0), 120);
        assert!(window_run_allowed(&w, None));
        assert!(window_run_allowed(&w, Some("2026-11-06T04:00")));
        assert!(!window_run_allowed(&w, Some("2026-11-07T04:00")));
        let late = window_state(at(7, 5, 50), t(4, 0), 120);
        assert!(!window_run_allowed(&late, None), "10 minutes left");
        assert!(!window_run_allowed(&window_state(at(7, 12, 0), t(4, 0), 120), None));
    }

    #[test]
    fn rate_limits() {
        let now = Utc::now();
        assert!(elapsed(None, now, 60));
        assert!(!elapsed(Some(now - Duration::minutes(30)), now, 60));
        assert!(elapsed(Some(now - Duration::minutes(61)), now, 60));
        // A clock that jumped back does not block for ever.
        assert!(elapsed(Some(now + Duration::hours(2)), now, 60));
    }

    #[test]
    fn digest_clock() {
        // 2026-11-09 is a Monday.
        assert!(!digest_due(Digest::Daily, at(7, 7, 59), None));
        assert!(digest_due(Digest::Daily, at(7, 8, 0), None));
        assert!(!digest_due(Digest::Daily, at(7, 9, 0), Some(at(7, 8, 1))));
        assert!(digest_due(Digest::Daily, at(8, 8, 1), Some(at(7, 8, 1))));
        assert!(!digest_due(Digest::Off, at(7, 9, 0), None));
        assert!(digest_due(Digest::Weekly, at(9, 8, 0), Some(at(2, 8, 0))));
        assert!(!digest_due(Digest::Weekly, at(10, 12, 0), Some(at(9, 8, 0))));
        // Monday early morning still belongs to last week's slot.
        assert!(!digest_due(Digest::Weekly, at(9, 7, 0), Some(at(2, 9, 0))));
        assert!(digest_due(Digest::Weekly, at(12, 10, 0), None));
        assert_eq!(digest_period_days(Digest::Weekly), 7);
    }

    #[test]
    fn newest_kernel_by_debian_version() {
        let installed = vec![
            ("linux-image-6.8.0-147-generic".to_owned(), "6.8.0-147.147".to_owned()),
            ("linux-image-6.8.0-149-generic".to_owned(), "6.8.0-149.149".to_owned()),
            ("linux-image-generic".to_owned(), "6.8.0-149.149".to_owned()),
            ("linux-image-6.8.0-31-generic".to_owned(), "6.8.0-31.31".to_owned()),
        ];
        assert_eq!(newest_kernel(&installed).as_deref(), Some("6.8.0-149.149"));
        assert_eq!(newest_kernel(&[]), None);
    }

    #[test]
    fn reboot_only_for_a_kernel_that_fixes_a_critical_issue() {
        let kev = vec![adv("CVE-2026-98432", "linux-image", Some("6.8.0-149.149"), Severity::High, true)];
        let run = Some("6.8.0-147.147");
        let new = Some("6.8.0-149.149");
        assert_eq!(
            reboot_decision(RebootPolicy::CriticalKernel, true, true, &kev, run, new),
            RebootDecision::Allowed { advisory: "CVE-2026-98432".into() }
        );
        // Owner said never.
        assert!(matches!(reboot_decision(RebootPolicy::Never, true, true, &kev, run, new), RebootDecision::WaitForOwner { .. }));
        // The installed kernel does not reach the fix yet.
        assert!(matches!(
            reboot_decision(RebootPolicy::CriticalKernel, true, true, &kev, run, Some("6.8.0-148.148")),
            RebootDecision::WaitForOwner { .. }
        ));
        // Already running the fixed kernel: the pending one is for something else.
        assert!(matches!(
            reboot_decision(RebootPolicy::CriticalKernel, true, true, &kev, Some("6.8.0-149.149"), Some("6.8.0-150.150")),
            RebootDecision::WaitForOwner { .. }
        ));
        // Medium, not exploited: no reboot.
        let medium = vec![adv("CVE-2026-1", "linux-image", Some("6.8.0-149.149"), Severity::Medium, false)];
        assert!(matches!(reboot_decision(RebootPolicy::CriticalKernel, true, true, &medium, run, new), RebootDecision::WaitForOwner { .. }));
        // Critical but no fixed version: no reboot (nothing to reboot into).
        let nofix = vec![adv("CVE-2026-2", "linux-image", None, Severity::Critical, false)];
        assert!(matches!(reboot_decision(RebootPolicy::CriticalKernel, true, true, &nofix, run, new), RebootDecision::WaitForOwner { .. }));
        // Critical (not exploited) with a fix counts.
        let crit = vec![adv("CVE-2026-3", "linux-image*", Some("6.8.0-149.149"), Severity::Critical, false)];
        assert!(matches!(reboot_decision(RebootPolicy::CriticalKernel, true, true, &crit, run, new), RebootDecision::Allowed { .. }));
        // Not a kernel advisory.
        let ssl = vec![adv("CVE-2026-4", "libssl3t64", Some("3.0.14"), Severity::Critical, true)];
        assert!(matches!(reboot_decision(RebootPolicy::CriticalKernel, true, true, &ssl, run, new), RebootDecision::WaitForOwner { .. }));
        // Libraries only: the owner decides.
        assert!(matches!(reboot_decision(RebootPolicy::CriticalKernel, true, false, &kev, run, new), RebootDecision::WaitForOwner { .. }));
        assert_eq!(reboot_decision(RebootPolicy::CriticalKernel, false, false, &kev, run, new), RebootDecision::NotNeeded);
        // Unknown versions: never reboot blind.
        assert!(matches!(reboot_decision(RebootPolicy::CriticalKernel, true, true, &kev, None, new), RebootDecision::WaitForOwner { .. }));
    }

    #[test]
    fn exposure_without_a_fix() {
        let none = vec![adv("CVE-2026-98432", "linux-image", None, Severity::Critical, true)];
        assert!(unfixed_kernel_exposure(&none, Some("6.8.0-147.147"), Some("6.8.0-147.147")).is_some());
        let fixed = vec![adv("CVE-2026-98432", "linux-image", Some("6.8.0-149.149"), Severity::High, true)];
        assert!(unfixed_kernel_exposure(&fixed, Some("6.8.0-147.147"), Some("6.8.0-147.147")).is_some());
        assert!(unfixed_kernel_exposure(&fixed, Some("6.8.0-147.147"), Some("6.8.0-149.149")).is_none(), "fix installed, reboot pending");
        assert!(unfixed_kernel_exposure(&fixed, Some("6.8.0-149.149"), Some("6.8.0-149.149")).is_none());
        let low = vec![adv("CVE-2026-5", "linux-image", None, Severity::Low, false)];
        assert!(unfixed_kernel_exposure(&low, Some("6.8.0-147.147"), None).is_none());
    }
}
