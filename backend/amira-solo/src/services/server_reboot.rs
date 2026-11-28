//! Server → Reboot (admin only): restart the whole server from the panel,
//! WHM-style — gracefully (services stop cleanly) or forcefully (when a
//! graceful reboot hangs) — plus what the admin needs to decide: uptime,
//! running vs newest installed kernel, pending reboot, running jobs.
//!
//! The panel user cannot reboot by itself. installer/solo/lib/sudoers.sh grants
//! exactly the commands built by [`reboot_argv`]; no other arguments pass.
//!
//! - Graceful: handed to a transient systemd timer [`REBOOT_DELAY_SECS`] out,
//!   so the HTTP response and the audit entry are written before anything
//!   stops, and the reboot happens even if the panel restarts in between.
//! - Forceful (`systemctl reboot --force`: services are killed, disks are
//!   still synced and unmounted): run directly by the panel after the same
//!   delay. It needs no systemd job, so it works while a hung graceful
//!   shutdown blocks the job queue — which is when it is used.
//! - Scheduled: the panel's own setting and scheduler
//!   (services::reboot_schedule), which runs the same graceful reboot and
//!   keeps clear of backups.
//!
//! A reboot now is refused (409) while a backup, restore, transfer, migration
//! or panel upgrade runs ([`reboot_schedule::running_jobs`]) unless the admin
//! chose "Reboot anyway".

use std::cmp::Ordering;
use std::sync::Arc;

use chrono::{DateTime, Duration, Local, NaiveTime, TimeZone, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use tokio::process::Command;

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::reboot_schedule::{self, NextReboot, RunningJob};
use crate::services::{audit, notifications};
use crate::state::AppState;

/// Seconds between the request and a graceful or forceful reboot.
pub const REBOOT_DELAY_SECS: u64 = 5;

/// What to tell the admin when sudo refuses: the box predates these rules.
const SUDO_HINT: &str = "The panel is not allowed to reboot this server yet. Run the Amira Solo upgrade \
     once over SSH so it installs the reboot permission.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RebootMode {
    Graceful,
    Force,
}

impl RebootMode {
    /// `graceful` or `force`.
    pub fn parse(mode: &str) -> Result<Self, AppError> {
        match mode.trim() {
            "graceful" => Ok(Self::Graceful),
            "force" | "forceful" => Ok(Self::Force),
            "schedule" | "cancel" => Err(AppError::Validation(
                "A scheduled reboot is a setting now: Server -> Reboot -> Scheduled reboot \
                 (PUT /admin/server/reboot/schedule, or server_reboot action=schedule_set)."
                    .into(),
            )),
            other => Err(AppError::Validation(format!("unknown mode '{other}' (use graceful or force)"))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Graceful => "graceful",
            Self::Force => "force",
        }
    }
}

/// `sudo` argv of an immediate reboot. The graceful one starts in
/// [`REBOOT_DELAY_SECS`] (the timer); the forceful one is delayed by the caller.
pub fn reboot_argv(mode: RebootMode) -> &'static [&'static str] {
    match mode {
        RebootMode::Graceful => &[
            "-n",
            "/usr/bin/systemd-run",
            "--on-active=5",
            "--timer-property=AccuracySec=1s",
            "--unit=amira-reboot",
            "--collect",
            "/usr/bin/systemctl",
            "reboot",
        ],
        RebootMode::Force => &["-n", "/usr/bin/systemctl", "reboot", "--force"],
    }
}

/// `03:00`, `3:00` or `23:59` → that time; anything else is refused.
pub fn parse_hhmm(s: &str) -> Result<NaiveTime, AppError> {
    let bad = || AppError::Validation(format!("'{s}' is not a time: use HH:MM (24-hour, server time), e.g. 03:00"));
    let (h, m) = s.trim().split_once(':').ok_or_else(bad)?;
    if h.is_empty() || h.len() > 2 || m.len() != 2 || !h.chars().chain(m.chars()).all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    NaiveTime::from_hms_opt(h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?, 0).ok_or_else(bad)
}

/// The next time it is `t`: today at that time, or tomorrow when it has
/// passed (a `once` scheduled reboot).
pub fn next_occurrence<Tz: TimeZone>(now: &DateTime<Tz>, t: NaiveTime) -> DateTime<Tz> {
    let tz = now.timezone();
    let mut day = now.date_naive();
    for _ in 0..3 {
        // A time skipped by a DST change has no local instant: try the next day.
        if let Some(at) = tz.from_local_datetime(&day.and_time(t)).earliest() {
            if at > *now {
                return at;
            }
        }
        day = day.succ_opt().unwrap_or(day);
    }
    now.clone() + Duration::days(1)
}

/// Updates that need a reboot (`/run/reboot-required`, written by apt).
#[derive(Debug, Clone, Serialize)]
pub struct PendingReboot {
    pub since: Option<DateTime<Utc>>,
    /// From `/run/reboot-required.pkgs`, sorted, without repeats.
    pub packages: Vec<String>,
}

/// `None` when no reboot is pending.
pub fn pending_reboot() -> Option<PendingReboot> {
    let meta = std::fs::metadata("/run/reboot-required").ok()?;
    let since = meta.modified().ok().map(DateTime::<Utc>::from);
    let mut packages: Vec<String> = std::fs::read_to_string("/run/reboot-required.pkgs")
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    packages.sort();
    packages.dedup();
    Some(PendingReboot { since, packages })
}

/// Compare kernel release strings (`6.8.0-110-generic` > `6.8.0-90-generic`):
/// runs of digits compare as numbers, everything else as text.
pub fn compare_kernel_versions(a: &str, b: &str) -> Ordering {
    fn parts(s: &str) -> Vec<(bool, &str)> {
        let mut out = Vec::new();
        let mut start = 0;
        let bytes = s.as_bytes();
        for i in 1..=bytes.len() {
            if i == bytes.len() || bytes[i].is_ascii_digit() != bytes[start].is_ascii_digit() {
                out.push((bytes[start].is_ascii_digit(), &s[start..i]));
                start = i;
            }
        }
        out
    }
    let (pa, pb) = (parts(a), parts(b));
    for (x, y) in pa.iter().zip(pb.iter()) {
        let ord = match (x, y) {
            ((true, x), (true, y)) => {
                let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                x.len().cmp(&y.len()).then_with(|| x.cmp(y))
            }
            ((_, x), (_, y)) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    pa.len().cmp(&pb.len())
}

/// The newest kernel among `/boot` file names (`vmlinuz-<release>`).
pub fn newest_kernel<'a>(boot_files: impl IntoIterator<Item = &'a str>) -> Option<String> {
    boot_files
        .into_iter()
        .filter_map(|f| f.strip_prefix("vmlinuz-"))
        .filter(|r| !r.is_empty() && !r.ends_with(".old"))
        .max_by(|a, b| compare_kernel_versions(a, b))
        .map(str::to_owned)
}

fn server_time(at: DateTime<Utc>) -> String {
    at.with_timezone(&Local).format("%Y-%m-%d %H:%M %Z").to_string()
}

/// The server's time zone name (`Asia/Vientiane`), or its UTC offset.
pub fn server_timezone() -> String {
    std::fs::read_to_string("/etc/timezone")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_link("/etc/localtime").ok().and_then(|p| {
                let p = p.to_string_lossy().into_owned();
                p.split_once("zoneinfo/").map(|(_, z)| z.to_owned())
            })
        })
        .unwrap_or_else(|| Local::now().format("UTC%:z").to_string())
}

/// The server's hostname (what the admin types to confirm a reboot).
pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

#[derive(Debug, Clone, Serialize)]
pub struct RebootStatus {
    pub hostname: String,
    pub booted_at: Option<DateTime<Utc>>,
    pub uptime_seconds: Option<u64>,
    /// `uname -r`
    pub running_kernel: String,
    /// The newest `vmlinuz-*` in /boot.
    pub newest_kernel: Option<String>,
    /// A newer kernel is installed than the one running: a reboot loads it.
    pub newer_kernel_installed: bool,
    pub reboot_required: bool,
    pub reboot_required_since: Option<DateTime<Utc>>,
    pub reboot_required_packages: Vec<String>,
    /// The next scheduled reboot (Server → Reboot → Scheduled reboot), if on.
    pub scheduled: Option<NextReboot>,
    /// What a reboot now would interrupt.
    pub running_jobs: Vec<RunningJob>,
    /// Now, in the server's own time zone (scheduled times are server time).
    pub server_time: String,
    pub server_timezone: String,
    pub delay_seconds: u64,
}

pub async fn status(db: &sqlx::PgPool) -> RebootStatus {
    let booted_at = tokio::fs::read_to_string("/proc/stat")
        .await
        .ok()
        .as_deref()
        .and_then(crate::services::apps::parse_btime)
        .and_then(|t| DateTime::<Utc>::from_timestamp(t, 0));
    let uptime_seconds = tokio::fs::read_to_string("/proc/uptime")
        .await
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .map(|v| v as u64);
    let running_kernel = tokio::fs::read_to_string("/proc/sys/kernel/osrelease")
        .await
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let mut boot_files = Vec::new();
    if let Ok(mut dir) = tokio::fs::read_dir("/boot").await {
        while let Ok(Some(e)) = dir.next_entry().await {
            boot_files.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    let newest_kernel = newest_kernel(boot_files.iter().map(String::as_str));
    let newer_kernel_installed = newest_kernel
        .as_deref()
        .is_some_and(|n| !running_kernel.is_empty() && compare_kernel_versions(n, &running_kernel) == Ordering::Greater);
    let pending = pending_reboot();
    RebootStatus {
        hostname: hostname(),
        booted_at,
        uptime_seconds,
        running_kernel,
        newest_kernel,
        newer_kernel_installed,
        reboot_required: pending.is_some(),
        reboot_required_since: pending.as_ref().and_then(|p| p.since),
        reboot_required_packages: pending.map(|p| p.packages).unwrap_or_default(),
        scheduled: match reboot_schedule::load(db).await {
            Ok(s) => reboot_schedule::next_reboot(&s),
            Err(e) => {
                tracing::warn!(error = %e, "could not read the scheduled reboot");
                None
            }
        },
        running_jobs: reboot_schedule::running_jobs(db).await,
        server_time: server_time(Utc::now()),
        server_timezone: server_timezone(),
        delay_seconds: REBOOT_DELAY_SECS,
    }
}

async fn sudo(argv: &[&str]) -> Result<(), AppError> {
    let out = crate::sudo::Sudo::new()
        .args(argv)
        .output()
        .await
        .map_err(|e| AppError::Internal(format!("could not run sudo: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if err.contains("password is required") || err.contains("not allowed") || err.contains("may not run") {
        return Err(AppError::Validation(SUDO_HINT.into()));
    }
    if err.contains("already") {
        return Err(AppError::Validation("A reboot is already starting.".into()));
    }
    Err(AppError::Internal(format!("the reboot command failed: {err}")))
}

/// Start a graceful reboot ([`REBOOT_DELAY_SECS`] out); also what the
/// scheduled reboot runs.
pub async fn start_graceful() -> Result<(), AppError> {
    sudo(reboot_argv(RebootMode::Graceful)).await
}

/// Start the reboot; it happens in [`REBOOT_DELAY_SECS`], this returns at once.
async fn execute(mode: RebootMode) -> Result<(), AppError> {
    match mode {
        RebootMode::Graceful => start_graceful().await,
        RebootMode::Force => {
            // `sudo -l <command>` says whether the rule is there without running
            // it, so a refused forceful reboot is reported, not silently lost.
            let mut check = vec!["-n", "-l"];
            check.extend_from_slice(&reboot_argv(RebootMode::Force)[1..]);
            sudo(&check).await.map_err(|_| AppError::Validation(SUDO_HINT.into()))?;
            tokio::spawn(async {
                tokio::time::sleep(std::time::Duration::from_secs(REBOOT_DELAY_SECS)).await;
                if let Err(e) = sudo(reboot_argv(RebootMode::Force)).await {
                    tracing::error!(error = %e, "forceful reboot failed");
                }
            });
            Ok(())
        }
    }
}

/// What the reboot does, in the words the page and the MCP preview use.
pub fn what_happens(mode: RebootMode) -> String {
    match mode {
        RebootMode::Graceful => format!(
            "Reboots the server in {REBOOT_DELAY_SECS} seconds: every service stops cleanly, then the server \
             restarts. Websites, mail and the panel are offline for a minute or two."
        ),
        RebootMode::Force => format!(
            "FORCEFULLY reboots the server in {REBOOT_DELAY_SECS} seconds: services are killed instead of stopped \
             (disks are still synced). Unsaved data in databases and mail being delivered may be lost. Use it only \
             when a graceful reboot did not work. Websites, mail and the panel are offline for a minute or two."
        ),
    }
}

/// Reboot now for `user`, then record it in the audit log and tell the
/// notification channels. `via` is `panel` or `mcp`. The caller checks
/// [`reboot_schedule::running_jobs`] first; `running` is what it found and
/// the admin chose to interrupt (for the audit entry and the message).
pub async fn perform(
    state: &Arc<AppState>,
    user: &AuthUser,
    mode: RebootMode,
    running: &[RunningJob],
    via: &str,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> Result<Value, AppError> {
    execute(mode).await?;
    let host = hostname();
    audit::log_action(
        &state.db,
        Some(user.id),
        "server_reboot",
        Some("server"),
        None,
        Some(json!({
            "mode": mode.as_str(),
            "hostname": host,
            "interrupted": running,
            "via": via,
        })),
        ip,
        user_agent,
    )
    .await;
    tracing::warn!(mode = mode.as_str(), by = %user.email, ?ip, "server reboot requested");

    let who = format!("{}{}", user.email, ip.map(|i| format!(" from {i}")).unwrap_or_default());
    let interrupted = if running.is_empty() {
        String::new()
    } else {
        format!(" It interrupts: {}.", reboot_schedule::describe_jobs(running))
    };
    let subject = format!("[{host}] Server is rebooting ({})", mode.as_str());
    let body = format!(
        "{host} is rebooting now ({} reboot), requested by {who} ({via}). Websites, mail and the \
         panel are offline for a minute or two.{interrupted}",
        if mode == RebootMode::Force { "forceful" } else { "graceful" }
    );
    // Best effort, while the server is still up (the reboot is seconds away).
    let (db, http) = (state.db.clone(), state.http_client.clone());
    let key = state.config.backups.as_ref().and_then(|b| b.encryption_key.as_ref()).and_then(|k| crate::services::crypto::parse_encryption_key(k).ok());
    tokio::spawn(async move {
        notifications::send_to_active_channels(&db, &http, &subject, &body, key.as_ref()).await;
    });

    Ok(json!({
        "status": "rebooting",
        "mode": mode.as_str(),
        "starts_in_seconds": REBOOT_DELAY_SECS,
        "hostname": host,
    }))
}

/// The typed hostname must match (case-insensitive, surrounding spaces ignored).
pub fn hostname_matches(typed: &str, host: &str) -> bool {
    !host.is_empty() && typed.trim().eq_ignore_ascii_case(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::FixedOffset;

    #[test]
    fn graceful_delay_matches_the_constant() {
        let argv = reboot_argv(RebootMode::Graceful);
        assert!(argv.contains(&format!("--on-active={REBOOT_DELAY_SECS}").as_str()));
        assert_eq!(&argv[argv.len() - 2..], &["/usr/bin/systemctl", "reboot"]);
        // A single --force: kill services, but still sync and unmount.
        assert_eq!(reboot_argv(RebootMode::Force), &["-n", "/usr/bin/systemctl", "reboot", "--force"]);
        assert_eq!(reboot_argv(RebootMode::Force).iter().filter(|a| **a == "--force").count(), 1);
    }

    #[test]
    fn times_are_strict_hh_mm() {
        assert_eq!(parse_hhmm("03:00").unwrap(), NaiveTime::from_hms_opt(3, 0, 0).unwrap());
        assert_eq!(parse_hhmm(" 3:05 ").unwrap(), NaiveTime::from_hms_opt(3, 5, 0).unwrap());
        assert_eq!(parse_hhmm("23:59").unwrap(), NaiveTime::from_hms_opt(23, 59, 0).unwrap());
        for bad in ["24:00", "12:60", "now", "+5", "3", "03:0", "003:00", "03:00 x", "-1:00", "03:00;id", ""] {
            assert!(parse_hhmm(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn modes_parse() {
        assert_eq!(RebootMode::parse("graceful").unwrap(), RebootMode::Graceful);
        assert_eq!(RebootMode::parse(" force ").unwrap(), RebootMode::Force);
        // Scheduling is the setting now, not a reboot mode.
        assert!(RebootMode::parse("schedule").is_err());
        assert!(RebootMode::parse("cancel").is_err());
        assert!(RebootMode::parse("halt").is_err());
    }

    #[test]
    fn next_occurrence_is_today_or_tomorrow() {
        let tz = FixedOffset::east_opt(7 * 3600).unwrap();
        let now = tz.with_ymd_and_hms(2026, 10, 30, 14, 0, 0).unwrap();
        let three = NaiveTime::from_hms_opt(3, 0, 0).unwrap();
        assert_eq!(next_occurrence(&now, three), tz.with_ymd_and_hms(2026, 10, 31, 3, 0, 0).unwrap());
        let evening = NaiveTime::from_hms_opt(22, 30, 0).unwrap();
        assert_eq!(next_occurrence(&now, evening), tz.with_ymd_and_hms(2026, 10, 30, 22, 30, 0).unwrap());
        // Exactly now has passed: tomorrow.
        assert_eq!(
            next_occurrence(&now, NaiveTime::from_hms_opt(14, 0, 0).unwrap()),
            tz.with_ymd_and_hms(2026, 10, 31, 14, 0, 0).unwrap()
        );
    }

    #[test]
    fn kernel_versions_compare_numerically() {
        assert_eq!(compare_kernel_versions("6.8.0-110-generic", "6.8.0-90-generic"), Ordering::Greater);
        assert_eq!(compare_kernel_versions("6.8.0-90-generic", "6.11.0-9-generic"), Ordering::Less);
        assert_eq!(compare_kernel_versions("6.8.0-90-generic", "6.8.0-90-generic"), Ordering::Equal);
        let files = ["vmlinuz", "vmlinuz.old", "vmlinuz-6.8.0-90-generic", "vmlinuz-6.8.0-110-generic", "initrd.img-6.8.0-110-generic", "config-7.0.0"];
        assert_eq!(newest_kernel(files).as_deref(), Some("6.8.0-110-generic"));
        assert_eq!(newest_kernel(["grub", "initrd.img"]), None);
    }

    #[test]
    fn hostname_confirmation() {
        assert!(hostname_matches(" Pro.Example.com ", "pro.example.com"));
        assert!(!hostname_matches("pro", "pro.example.com"));
        assert!(!hostname_matches("", ""));
    }
}
