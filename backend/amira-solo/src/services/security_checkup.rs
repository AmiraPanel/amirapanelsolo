//! Security Checkup: a catalogue of Amira-specific security checks with
//! plain-language findings, recommendations and — where it is safe and
//! reversible — a one-click fix.
//!
//! * The catalogue lives in [`checks`]; every check is read-only and bounded
//!   by its own timeout. Privileged reads go through the root helper
//!   `installer/security-checkup.sh` (installed at [`HELPER`] by
//!   installer/solo/lib/sudoers.sh, one anchored sudo rule per subcommand) or
//!   existing sudo rules.
//! * A run stores one row per check (`security_checkup_results`) under a run
//!   row (`security_checkup_runs`), so the owner sees history, the score trend
//!   and what is new since the previous run. At most one run at a time (a
//!   partial unique index). Ported from Amira Pro; Solo is one process, so
//!   every run is owned by `api`.
//! * `tasks::security_checkup_task` runs it every day (`security_checkup_enabled`,
//!   `security_checkup_time` in `panel_settings`) and records a
//!   `security_checkup` security event — which the notification dispatcher
//!   delivers — when a scheduled run finds NEW critical/high findings or the
//!   score drops. Fixes are never applied by the schedule.
//! * Fixes ([`fixes`]) run only on an admin's request (UI or MCP with a
//!   confirmation), are audit-logged by the caller and re-run their check.
//! * An admin can accept a finding as a known risk (reason required, optional
//!   expiry); accepted findings do not count against the score until the
//!   acceptance expires.

pub mod checks;
pub mod fixes;
pub mod parse;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use futures_util::FutureExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::services::security_events;

/// Root-owned copy of installer/security-checkup.sh (installer/lib/sudoers.sh).
pub const HELPER: &str = "/usr/local/lib/amira-solo/security-checkup.sh";

/// How many checks run at the same time.
const CONCURRENCY: usize = 4;
/// A whole run never takes longer than this.
const RUN_TIMEOUT: Duration = Duration::from_secs(20 * 60);
/// A `running` row older than this belongs to a process that died.
const STALE_RUN_MINUTES: i32 = 30;
/// Score drop (points) between two scheduled runs that alerts the admins.
const SCORE_DROP_ALERT: i32 = 5;

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

/// How much a finding matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "info" => Self::Info,
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => return None,
        })
    }

    /// Points a failed check of this severity takes off the score.
    #[must_use]
    pub const fn weight(self) -> i32 {
        match self {
            Self::Info => 0,
            Self::Low => 3,
            Self::Medium => 7,
            Self::High => 15,
            Self::Critical => 30,
        }
    }
}

/// The outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Nothing to do.
    Pass,
    /// A problem to fix.
    Fail,
    /// Worth a look; counts half.
    Warn,
    /// The check itself could not run (no score effect).
    Error,
    /// Does not apply to this server.
    Skipped,
}

impl Status {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Skipped => "skipped",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pass" => Self::Pass,
            "fail" => Self::Fail,
            "warn" => Self::Warn,
            "error" => Self::Error,
            "skipped" => Self::Skipped,
            _ => return None,
        })
    }

    /// A finding the admin should act on.
    #[must_use]
    pub const fn is_finding(self) -> bool {
        matches!(self, Self::Fail | Self::Warn)
    }
}

/// What started a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    Scheduled,
    Manual,
    Mcp,
}

impl Trigger {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
            Self::Mcp => "mcp",
        }
    }
}

/// The process running a checkup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    Api,
    /// Amira Pro's daemon (kept so the table and JSON match Pro).
    #[allow(dead_code)]
    Daemon,
}

impl Owner {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Daemon => "daemon",
        }
    }
}

/// A fix the admin can apply to a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixOffer {
    /// Fix id (see [`fixes::apply`]).
    pub id: String,
    /// Button label.
    pub label: String,
    /// Exactly what will change — shown in the confirmation.
    pub description: String,
    /// Its preconditions hold right now.
    pub available: bool,
    /// Why it cannot be applied (when not available).
    pub blocked_reason: Option<String>,
}

impl FixOffer {
    #[must_use]
    pub fn new(id: &str, label: &str, description: impl Into<String>) -> Self {
        Self {
            id: id.to_owned(),
            label: label.to_owned(),
            description: description.into(),
            available: true,
            blocked_reason: None,
        }
    }

    #[must_use]
    pub fn blocked(mut self, reason: impl Into<String>) -> Self {
        self.available = false;
        self.blocked_reason = Some(reason.into());
        self
    }
}

/// What a check found.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub status: Status,
    pub severity: Severity,
    pub finding: String,
    pub recommendation: String,
    /// The affected things (ports, accounts, domains); part of the
    /// fingerprint, so a new affected item makes the finding new.
    pub items: Vec<String>,
    pub details: serde_json::Map<String, serde_json::Value>,
    pub fix: Option<FixOffer>,
}

const NO_ACTION: &str = "No action needed.";

impl Outcome {
    fn base(
        status: Status,
        severity: Severity,
        finding: impl Into<String>,
        recommendation: impl Into<String>,
    ) -> Self {
        Self {
            status,
            severity,
            finding: finding.into(),
            recommendation: recommendation.into(),
            items: Vec::new(),
            details: serde_json::Map::new(),
            fix: None,
        }
    }

    #[must_use]
    pub fn pass(finding: impl Into<String>) -> Self {
        Self::base(Status::Pass, Severity::Info, finding, NO_ACTION)
    }

    #[must_use]
    pub fn fail(
        severity: Severity,
        finding: impl Into<String>,
        recommendation: impl Into<String>,
    ) -> Self {
        Self::base(Status::Fail, severity, finding, recommendation)
    }

    #[must_use]
    pub fn warn(
        severity: Severity,
        finding: impl Into<String>,
        recommendation: impl Into<String>,
    ) -> Self {
        Self::base(Status::Warn, severity, finding, recommendation)
    }

    #[must_use]
    pub fn error(finding: impl Into<String>) -> Self {
        Self::base(
            Status::Error,
            Severity::Info,
            finding,
            "The check could not run. If this repeats, run the panel upgrade (sudo amira-upgrade) to reinstall the helper and its sudo rules.",
        )
    }

    #[must_use]
    pub fn skipped(finding: impl Into<String>) -> Self {
        Self::base(Status::Skipped, Severity::Info, finding, NO_ACTION)
    }

    #[must_use]
    pub fn items(mut self, items: Vec<String>) -> Self {
        self.items = items;
        self
    }

    #[must_use]
    pub fn detail(mut self, key: &str, value: impl Serialize) -> Self {
        self.details.insert(
            key.to_owned(),
            serde_json::to_value(value).unwrap_or(serde_json::Value::Null),
        );
        self
    }

    #[must_use]
    pub fn with_fix(mut self, fix: FixOffer) -> Self {
        self.fix = Some(fix);
        self
    }
}

/// A catalogue entry.
#[derive(Debug, Clone, Copy)]
pub struct CheckDef {
    /// Stable id, e.g. `ssh.root_login`.
    pub id: &'static str,
    /// `panel`, `system`, `network`, `protection`, `mail`, `hosting`.
    pub category: &'static str,
    pub title: &'static str,
    /// Severity when it fails (an outcome may set another).
    pub severity: Severity,
    /// Why it matters, in plain language.
    pub why: &'static str,
    pub timeout_secs: u64,
}

/// Everything a check may need.
#[derive(Debug, Clone)]
pub struct CheckupContext {
    pub db: PgPool,
    /// For fixes that rewrite nginx snippets (the WAF switch).
    pub paths: crate::config::PathsConfig,
    pub server_ipv4: Option<String>,
    /// `[ssl] renewal_days_before_expiry` (30 by default).
    pub renewal_days: u64,
    pub home_base: String,
    pub owner: Owner,
}

impl CheckupContext {
    /// Context for the API process.
    #[must_use]
    pub fn from_config(db: PgPool, config: &crate::config::Config, owner: Owner) -> Self {
        let mut ctx = Self::new(
            db,
            config.dns.as_ref(),
            config.ssl.as_ref(),
            &config.paths.home_base,
            owner,
        );
        ctx.paths = config.paths.clone();
        ctx
    }

    /// Context from the shared config sections (the daemon has its own
    /// `Config` with the same sections).
    #[must_use]
    pub fn new(
        db: PgPool,
        dns: Option<&crate::config::DnsConfig>,
        ssl: Option<&crate::config::SslConfig>,
        home_base: &str,
        owner: Owner,
    ) -> Self {
        Self {
            db,
            paths: crate::config::PathsConfig::default(),
            server_ipv4: dns
                .map(|d| d.server_ipv4.clone())
                .filter(|s| !s.trim().is_empty()),
            renewal_days: ssl.map_or(30, |s| s.renewal_days_before_expiry),
            home_base: home_base.trim_end_matches('/').to_owned(),
            owner,
        }
    }
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

/// A checkup run.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct RunRow {
    pub id: i64,
    pub trigger: String,
    pub owner: String,
    pub initiated_by: Option<Uuid>,
    pub status: String,
    pub score: Option<i32>,
    pub grade: Option<String>,
    pub counts: serde_json::Value,
    pub checks_total: i32,
    pub checks_done: i32,
    pub current_check: Option<String>,
    pub error: Option<String>,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

const RUN_COLUMNS: &str =
    "id, trigger, owner, initiated_by, status, score, grade, counts, checks_total, \
     checks_done, current_check, error, started_at, completed_at";

/// One check's result in a run.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ResultRow {
    pub run_id: i64,
    pub check_id: String,
    pub category: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub finding: String,
    pub why: String,
    pub recommendation: String,
    pub details: serde_json::Value,
    pub fix: Option<serde_json::Value>,
    pub fingerprint: String,
    pub is_new: bool,
    /// An active acceptance covered it (when the run, or the latest
    /// acceptance change, was recorded).
    pub accepted: bool,
    pub duration_ms: i32,
    pub checked_at: DateTime<Utc>,
}

const RESULT_COLUMNS: &str = "run_id, check_id, category, title, severity, status, finding, why, \
     recommendation, details, fix, fingerprint, is_new, accepted, duration_ms, checked_at";

/// An accepted risk.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Acceptance {
    pub check_id: String,
    pub reason: String,
    pub accepted_by: Option<Uuid>,
    pub accepted_by_email: Option<String>,
    pub accepted_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl Acceptance {
    /// Not expired at `now`.
    #[must_use]
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        acceptance_active(self.expires_at, now)
    }
}

/// An acceptance without expiry, or one that expires after `now`, is active.
#[must_use]
pub fn acceptance_active(expires_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    expires_at.is_none_or(|e| e > now)
}

/// Counts shown on the dashboard card.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub critical: i32,
    pub high: i32,
    pub medium: i32,
    pub low: i32,
    pub info: i32,
    pub passed: i32,
    pub accepted: i32,
    pub errors: i32,
    pub skipped: i32,
    pub new: i32,
}

// ---------------------------------------------------------------------------
// Scoring, alerts, schedule (pure)
// ---------------------------------------------------------------------------

/// The parts of a result that the score depends on.
#[derive(Debug, Clone, Copy)]
pub struct Scored {
    pub severity: Severity,
    pub status: Status,
    pub accepted: bool,
    pub is_new: bool,
}

/// Score 0–100, grade and counts. A failed check takes its severity's weight
/// off 100, a warning half of it; accepted findings, errors and skipped checks
/// take nothing. An unaccepted critical failure caps the score at 59 (F):
/// nothing else matters until it is fixed.
#[must_use]
pub fn score(items: &[Scored]) -> (i32, &'static str, Counts) {
    let mut counts = Counts::default();
    let mut penalty = 0;
    let mut critical_fail = false;
    for i in items {
        match i.status {
            Status::Pass => counts.passed += 1,
            Status::Error => counts.errors += 1,
            Status::Skipped => counts.skipped += 1,
            Status::Fail | Status::Warn if i.accepted => counts.accepted += 1,
            Status::Fail | Status::Warn => {
                match i.severity {
                    Severity::Critical => counts.critical += 1,
                    Severity::High => counts.high += 1,
                    Severity::Medium => counts.medium += 1,
                    Severity::Low => counts.low += 1,
                    Severity::Info => counts.info += 1,
                }
                if i.is_new {
                    counts.new += 1;
                }
                let w = i.severity.weight();
                penalty += if i.status == Status::Fail {
                    w
                } else {
                    (w + 1) / 2
                };
                critical_fail |= i.status == Status::Fail && i.severity == Severity::Critical;
            }
        }
    }
    let mut score = (100 - penalty).clamp(0, 100);
    if critical_fail {
        score = score.min(59);
    }
    (score, grade(score), counts)
}

/// Letter grade of a score.
#[must_use]
pub const fn grade(score: i32) -> &'static str {
    match score {
        90.. => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    }
}

/// Identifies "the same finding" across runs.
#[must_use]
pub fn fingerprint(check_id: &str, status: Status, severity: Severity, items: &[String]) -> String {
    let mut sorted: Vec<&str> = items.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut h = Sha256::new();
    h.update(check_id.as_bytes());
    h.update(b"|");
    h.update(status.as_str().as_bytes());
    h.update(b"|");
    h.update(severity.as_str().as_bytes());
    for i in sorted {
        h.update(b"\n");
        h.update(i.as_bytes());
    }
    hex::encode(h.finalize())
}

/// One result, as the alert decision sees it.
#[derive(Debug, Clone)]
pub struct AlertItem {
    pub fingerprint: String,
    pub title: String,
    pub severity: Severity,
    pub status: Status,
    pub accepted: bool,
}

/// What to tell the admins after a scheduled run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub severity: Severity,
    /// Titles of the new critical/high findings.
    pub new_findings: Vec<String>,
    pub score: i32,
    pub previous_score: Option<i32>,
}

/// Whether a scheduled run warrants a notification: a critical/high finding
/// that the previous scheduled run did not have (same fingerprint, not
/// accepted), or a score drop of [`SCORE_DROP_ALERT`] points or more.
/// Unchanged findings never alert again. `previous` is the previous scheduled
/// run's unaccepted finding fingerprints and its score (`None` on the first
/// run, when every critical/high finding is new).
#[must_use]
pub fn alert_decision(
    current: &[AlertItem],
    score: i32,
    previous: Option<(&HashSet<String>, i32)>,
) -> Option<Alert> {
    let new_findings: Vec<&AlertItem> = current
        .iter()
        .filter(|i| i.status.is_finding() && !i.accepted && i.severity >= Severity::High)
        .filter(|i| previous.is_none_or(|(prev, _)| !prev.contains(&i.fingerprint)))
        .collect();
    let previous_score = previous.map(|(_, s)| s);
    let dropped = previous_score.is_some_and(|p| p - score >= SCORE_DROP_ALERT);
    if new_findings.is_empty() && !dropped {
        return None;
    }
    let severity = new_findings
        .iter()
        .map(|i| i.severity)
        .max()
        .unwrap_or(Severity::Medium);
    Some(Alert {
        severity,
        new_findings: new_findings.iter().map(|i| i.title.clone()).collect(),
        score,
        previous_score,
    })
}

/// The daily schedule.
#[derive(Debug, Clone, Serialize)]
pub struct Schedule {
    pub enabled: bool,
    /// `HH:MM`, server time.
    pub time: String,
    /// Server time zone name (for the UI).
    pub timezone: String,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_scheduled_at: Option<DateTime<Utc>>,
}

/// Default daily run time.
pub const DEFAULT_TIME: &str = "03:30";

/// Is the scheduled run due? Once per server-local day, at or after `time`
/// (a server that was off at that moment runs it when it comes back).
#[must_use]
pub fn schedule_due(
    enabled: bool,
    time: NaiveTime,
    now: NaiveDateTime,
    last_scheduled: Option<NaiveDate>,
) -> bool {
    enabled && now.time() >= time && last_scheduled != Some(now.date())
}

/// When the next scheduled run will start (server-local time).
#[must_use]
pub fn next_run(
    enabled: bool,
    time: NaiveTime,
    now: NaiveDateTime,
    last_scheduled: Option<NaiveDate>,
) -> Option<NaiveDateTime> {
    if !enabled {
        return None;
    }
    let today = now.date().and_time(time);
    if last_scheduled == Some(now.date()) || now.time() > time {
        if schedule_due(enabled, time, now, last_scheduled) {
            // Due now (missed while the server was down): within a minute.
            return Some(now);
        }
        return today.checked_add_signed(chrono::Duration::days(1));
    }
    Some(today)
}

// ---------------------------------------------------------------------------
// Running a checkup
// ---------------------------------------------------------------------------

/// Starting a run.
#[derive(Debug)]
pub enum Start {
    Started(RunRow),
    /// Another run is in progress (returned instead of starting a second).
    AlreadyRunning(RunRow),
}

/// Insert a `running` run row. Only one run at a time: if one is running,
/// that one is returned (a stale one, from a process that died, is failed
/// first).
pub async fn start_run(
    db: &PgPool,
    trigger: Trigger,
    owner: Owner,
    initiated_by: Option<Uuid>,
) -> Result<Start, AppError> {
    sqlx::query(
        "UPDATE security_checkup_runs SET status = 'failed', completed_at = NOW(), \
         error = 'Interrupted: the run did not finish (the panel restarted or the run hung).' \
         WHERE status = 'running' AND started_at < NOW() - make_interval(mins => $1)",
    )
    .bind(STALE_RUN_MINUTES)
    .execute(db)
    .await?;

    let total = i32::try_from(checks::CATALOG.len()).unwrap_or(i32::MAX);
    let inserted = sqlx::query_as::<_, RunRow>(&format!(
        "INSERT INTO security_checkup_runs (trigger, owner, initiated_by, checks_total) \
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING {RUN_COLUMNS}"
    ))
    .bind(trigger.as_str())
    .bind(owner.as_str())
    .bind(initiated_by)
    .bind(total)
    .fetch_optional(db)
    .await?;
    if let Some(run) = inserted {
        return Ok(Start::Started(run));
    }
    match running_run(db).await? {
        Some(run) => Ok(Start::AlreadyRunning(run)),
        None => Err(AppError::Conflict(
            "A security checkup just finished; try again.".to_owned(),
        )),
    }
}

/// Run every check of `run_id` (a row from [`start_run`]) and record the
/// results, the score and the counts. The row ends `completed` or `failed`.
pub async fn execute_run(ctx: &CheckupContext, run_id: i64) -> Result<RunRow, AppError> {
    let result = tokio::time::timeout(RUN_TIMEOUT, run_all(ctx, run_id)).await;
    let error = match result {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => Some(format!(
            "The checkup did not finish within {} minutes.",
            RUN_TIMEOUT.as_secs() / 60
        )),
    };
    match error {
        None => {
            let run = recompute_run(&ctx.db, run_id).await?;
            sqlx::query(
                "UPDATE security_checkup_runs SET status = 'completed', completed_at = NOW(), current_check = NULL \
                 WHERE id = $1",
            )
            .bind(run_id)
            .execute(&ctx.db)
            .await?;
            tracing::info!(run_id, score = ?run.score, grade = ?run.grade, "security checkup completed");
            get_run(&ctx.db, run_id).await?.ok_or(AppError::NotFound)
        }
        Some(e) => {
            tracing::error!(run_id, error = %e, "security checkup failed");
            sqlx::query(
                "UPDATE security_checkup_runs SET status = 'failed', completed_at = NOW(), current_check = NULL, error = $2 \
                 WHERE id = $1",
            )
            .bind(run_id)
            .bind(&e)
            .execute(&ctx.db)
            .await?;
            Err(AppError::Internal(e))
        }
    }
}

/// Unaccepted finding fingerprints of a run.
async fn finding_fingerprints(db: &PgPool, run_id: i64) -> Result<HashSet<String>, AppError> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT fingerprint FROM security_checkup_results \
         WHERE run_id = $1 AND status IN ('fail', 'warn') AND NOT accepted",
    )
    .bind(run_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().collect())
}

/// The newest completed run before `run_id` (optionally only scheduled ones).
async fn previous_completed(
    db: &PgPool,
    run_id: i64,
    scheduled_only: bool,
) -> Result<Option<RunRow>, AppError> {
    Ok(sqlx::query_as::<_, RunRow>(&format!(
        "SELECT {RUN_COLUMNS} FROM security_checkup_runs \
         WHERE status = 'completed' AND id < $1 AND ($2 = FALSE OR trigger = 'scheduled') \
         ORDER BY id DESC LIMIT 1"
    ))
    .bind(run_id)
    .bind(scheduled_only)
    .fetch_optional(db)
    .await?)
}

/// One evaluated check, ready to store.
#[derive(Debug, Clone)]
pub struct Evaluated {
    pub def: CheckDef,
    pub outcome: Outcome,
    pub duration_ms: i32,
}

/// Run one check with its timeout; a panic or a timeout becomes an error
/// outcome.
async fn evaluate_one(
    def: &'static CheckDef,
    ctx: &CheckupContext,
    probes: &checks::Probes,
) -> Evaluated {
    let started = Instant::now();
    let fut = std::panic::AssertUnwindSafe(checks::evaluate(def, ctx, probes)).catch_unwind();
    let outcome = match tokio::time::timeout(Duration::from_secs(def.timeout_secs), fut).await {
        Ok(Ok(o)) => o,
        Ok(Err(_)) => Outcome::error("The check crashed; see the amira-solo log (journalctl -u amira-solo)."),
        Err(_) => Outcome::error(format!(
            "The check did not finish within {} seconds.",
            def.timeout_secs
        )),
    };
    Evaluated {
        def: *def,
        outcome,
        duration_ms: i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX),
    }
}

async fn run_all(ctx: &CheckupContext, run_id: i64) -> Result<(), AppError> {
    let previous = match previous_completed(&ctx.db, run_id, false).await? {
        Some(p) => finding_fingerprints(&ctx.db, p.id).await?,
        None => HashSet::new(),
    };
    let accepted = active_acceptances(&ctx.db).await?;
    let probes = Arc::new(checks::Probes::default());
    let permits = Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
    // Dropping the set (run timeout) aborts the checks still running.
    let mut set = tokio::task::JoinSet::new();
    for def in checks::CATALOG {
        let ctx = ctx.clone();
        let probes = probes.clone();
        let permits = permits.clone();
        set.spawn(async move {
            let _permit = permits.acquire_owned().await;
            evaluate_one(def, &ctx, &probes).await
        });
    }
    let mut done = 0_i32;
    while let Some(joined) = set.join_next().await {
        let ev = joined.map_err(|e| AppError::Internal(format!("a check task failed: {e}")))?;
        let is_accepted = accepted.contains(ev.def.id);
        store_result(&ctx.db, run_id, &ev, Some(&previous), is_accepted).await?;
        done += 1;
        sqlx::query(
            "UPDATE security_checkup_runs SET checks_done = $2, current_check = $3 WHERE id = $1",
        )
        .bind(run_id)
        .bind(done)
        .bind(ev.def.title)
        .execute(&ctx.db)
        .await?;
    }
    Ok(())
}

/// Insert or replace a check's result row in a run. `previous` (the previous
/// run's finding fingerprints) decides `is_new`; `None` keeps the row's
/// current flag unless the finding changed.
async fn store_result(
    db: &PgPool,
    run_id: i64,
    ev: &Evaluated,
    previous: Option<&HashSet<String>>,
    accepted: bool,
) -> Result<(), AppError> {
    let o = &ev.outcome;
    let fp = fingerprint(ev.def.id, o.status, o.severity, &o.items);
    let mut details = o.details.clone();
    if !o.items.is_empty() {
        details.insert("items".to_owned(), serde_json::json!(o.items));
    }
    let fix = o
        .fix
        .as_ref()
        .map(|f| serde_json::to_value(f).unwrap_or_default());
    let is_new = match previous {
        Some(prev) => o.status.is_finding() && !prev.contains(&fp),
        // A re-check: new only if it is a finding that differs from what
        // the row said before (decided in SQL below).
        None => false,
    };
    sqlx::query(
        r#"
        INSERT INTO security_checkup_results
            (run_id, check_id, category, title, severity, status, finding, why, recommendation,
             details, fix, fingerprint, is_new, accepted, duration_ms, checked_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NOW())
        ON CONFLICT (run_id, check_id) DO UPDATE SET
            severity = EXCLUDED.severity,
            status = EXCLUDED.status,
            finding = EXCLUDED.finding,
            recommendation = EXCLUDED.recommendation,
            details = EXCLUDED.details,
            fix = EXCLUDED.fix,
            is_new = CASE
                WHEN EXCLUDED.status NOT IN ('fail', 'warn') THEN FALSE
                WHEN security_checkup_results.fingerprint = EXCLUDED.fingerprint THEN security_checkup_results.is_new
                ELSE TRUE END,
            fingerprint = EXCLUDED.fingerprint,
            accepted = EXCLUDED.accepted,
            duration_ms = EXCLUDED.duration_ms,
            checked_at = NOW()
        "#,
    )
    .bind(run_id)
    .bind(ev.def.id)
    .bind(ev.def.category)
    .bind(ev.def.title)
    .bind(o.severity.as_str())
    .bind(o.status.as_str())
    .bind(&o.finding)
    .bind(ev.def.why)
    .bind(&o.recommendation)
    .bind(serde_json::Value::Object(details))
    .bind(fix)
    .bind(&fp)
    .bind(is_new)
    .bind(accepted)
    .bind(ev.duration_ms)
    .execute(db)
    .await?;
    Ok(())
}

/// Check ids with an active acceptance.
async fn active_acceptances(db: &PgPool) -> Result<HashSet<String>, AppError> {
    let now = Utc::now();
    Ok(list_acceptances(db)
        .await?
        .into_iter()
        .filter(|a| a.is_active(now))
        .map(|a| a.check_id)
        .collect())
}

/// Re-read a run's results and the current acceptances; store `accepted`
/// on each result and the run's score, grade and counts.
pub async fn recompute_run(db: &PgPool, run_id: i64) -> Result<RunRow, AppError> {
    let accepted = active_acceptances(db).await?;
    let rows = results(db, run_id).await?;
    let mut scored = Vec::with_capacity(rows.len());
    for r in &rows {
        let is_acc = accepted.contains(&r.check_id)
            && Status::parse(&r.status).is_some_and(Status::is_finding);
        if is_acc != r.accepted {
            sqlx::query("UPDATE security_checkup_results SET accepted = $3 WHERE run_id = $1 AND check_id = $2")
                .bind(run_id)
                .bind(&r.check_id)
                .bind(is_acc)
                .execute(db)
                .await?;
        }
        scored.push(Scored {
            severity: Severity::parse(&r.severity).unwrap_or(Severity::Info),
            status: Status::parse(&r.status).unwrap_or(Status::Error),
            accepted: is_acc,
            is_new: r.is_new,
        });
    }
    let (score, grade, counts) = score(&scored);
    sqlx::query(
        "UPDATE security_checkup_runs SET score = $2, grade = $3, counts = $4 WHERE id = $1",
    )
    .bind(run_id)
    .bind(score)
    .bind(grade)
    .bind(serde_json::to_value(counts).unwrap_or_default())
    .execute(db)
    .await?;
    get_run(db, run_id).await?.ok_or(AppError::NotFound)
}

/// Run one check now (after a fix, or on request) and store the result in
/// the latest completed run, whose score is recomputed. Returns the stored
/// result.
pub async fn recheck(ctx: &CheckupContext, check_id: &str) -> Result<ResultRow, AppError> {
    let def = checks::find(check_id).ok_or(AppError::NotFound)?;
    let run = latest_completed(&ctx.db)
        .await?
        .ok_or_else(|| AppError::Validation("Run a security checkup first.".to_owned()))?;
    let probes = checks::Probes::default();
    let ev = evaluate_one(def, ctx, &probes).await;
    let accepted = active_acceptances(&ctx.db).await?.contains(def.id);
    store_result(&ctx.db, run.id, &ev, None, accepted).await?;
    recompute_run(&ctx.db, run.id).await?;
    result(&ctx.db, run.id, check_id)
        .await?
        .ok_or(AppError::NotFound)
}

/// Mark this process's runs that were `running` when it stopped as failed.
pub async fn fail_interrupted(db: &PgPool, owner: Owner) {
    match sqlx::query(
        "UPDATE security_checkup_runs SET status = 'failed', completed_at = NOW(), current_check = NULL, \
         error = 'Interrupted: the panel service restarted while the checkup was running. Run it again.' \
         WHERE status = 'running' AND owner = $1",
    )
    .bind(owner.as_str())
    .execute(db)
    .await
    {
        Ok(r) if r.rows_affected() > 0 => tracing::warn!(rows = r.rows_affected(), ?owner, "marked interrupted security checkups as failed"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, ?owner, "could not mark interrupted security checkups"),
    }
}

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------

/// After a scheduled run: record a `security_checkup` security event (the
/// daemon's dispatcher sends it to the notification channels) when the run
/// found NEW critical/high findings or the score dropped, compared with the
/// previous scheduled run. Returns whether an event was recorded.
pub async fn notify_after_scheduled(db: &PgPool, run_id: i64) -> Result<bool, AppError> {
    let run = get_run(db, run_id).await?.ok_or(AppError::NotFound)?;
    let Some(score) = run.score else {
        return Ok(false);
    };
    let rows = results(db, run_id).await?;
    let items: Vec<AlertItem> = rows
        .iter()
        .map(|r| AlertItem {
            fingerprint: r.fingerprint.clone(),
            title: r.title.clone(),
            severity: Severity::parse(&r.severity).unwrap_or(Severity::Info),
            status: Status::parse(&r.status).unwrap_or(Status::Error),
            accepted: r.accepted,
        })
        .collect();
    let previous = match previous_completed(db, run_id, true).await? {
        Some(p) => Some((
            finding_fingerprints(db, p.id).await?,
            p.score.unwrap_or(score),
        )),
        None => None,
    };
    let decision = alert_decision(&items, score, previous.as_ref().map(|(set, s)| (set, *s)));
    sqlx::query("UPDATE security_checkup_runs SET notified = $2 WHERE id = $1")
        .bind(run_id)
        .bind(decision.is_some())
        .execute(db)
        .await?;
    let Some(alert) = decision else {
        return Ok(false);
    };
    let details = serde_json::json!({
        "run_id": run_id,
        "score": alert.score,
        "grade": grade(alert.score),
        "previous_score": alert.previous_score,
        "new_findings": alert.new_findings,
        "summary": alert_summary(&alert),
    });
    security_events::record(
        db,
        security_events::NewEvent {
            event_type: security_events::SECURITY_CHECKUP,
            severity: alert.severity.as_str(),
            source: "security_checkup",
            account_id: None,
            ip_address: None,
            details,
        },
    )
    .await?;
    Ok(true)
}

/// One line for the event list and the notification body.
#[must_use]
pub fn alert_summary(alert: &Alert) -> String {
    let mut parts = Vec::new();
    if !alert.new_findings.is_empty() {
        parts.push(format!(
            "{} new: {}",
            alert.new_findings.len(),
            alert.new_findings.join("; ")
        ));
    }
    if let Some(prev) = alert.previous_score {
        if prev > alert.score {
            parts.push(format!("score {} → {}", prev, alert.score));
        }
    }
    if parts.is_empty() {
        format!("score {}", alert.score)
    } else {
        parts.join(" · ")
    }
}

// ---------------------------------------------------------------------------
// Entry points for the API routes and the MCP tools
// ---------------------------------------------------------------------------

/// Start a run in the background (API process). Returns the new run, or the
/// one already in progress.
pub async fn start_background(
    ctx: CheckupContext,
    trigger: Trigger,
    initiated_by: Option<Uuid>,
) -> Result<Start, AppError> {
    let start = start_run(&ctx.db, trigger, ctx.owner, initiated_by).await?;
    if let Start::Started(run) = &start {
        let run_id = run.id;
        tokio::spawn(async move {
            if let Err(e) = execute_run(&ctx, run_id).await {
                tracing::error!(run_id, error = %e, "security checkup run failed");
            }
        });
    }
    Ok(start)
}

/// A result with the acceptance that covers it.
#[derive(Debug, Clone, Serialize)]
pub struct ResultView {
    #[serde(flatten)]
    pub result: ResultRow,
    pub acceptance: Option<Acceptance>,
    /// The acceptance exists and has not expired.
    pub acceptance_active: bool,
}

/// Attach acceptances to results.
#[must_use]
pub fn result_views(rows: Vec<ResultRow>, acceptances: &[Acceptance]) -> Vec<ResultView> {
    let now = Utc::now();
    rows.into_iter()
        .map(|r| {
            let acceptance = acceptances
                .iter()
                .find(|a| a.check_id == r.check_id)
                .cloned();
            let acceptance_active = acceptance.as_ref().is_some_and(|a| a.is_active(now));
            ResultView {
                result: r,
                acceptance,
                acceptance_active,
            }
        })
        .collect()
}

/// Everything the Security Checkup page shows.
#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    /// The latest completed run (its results are `results`).
    pub latest: Option<RunRow>,
    /// A run in progress.
    pub running: Option<RunRow>,
    /// The newest run, when it failed (after `latest`).
    pub last_failed: Option<RunRow>,
    pub results: Vec<ResultView>,
    pub acceptances: Vec<Acceptance>,
    pub schedule: Schedule,
    pub checks_total: usize,
    /// Every check (for the page before the first run).
    pub catalog: Vec<CatalogEntry>,
}

/// A catalogue entry as the UI lists it.
#[derive(Debug, Clone, Serialize)]
pub struct CatalogEntry {
    pub id: &'static str,
    pub category: &'static str,
    pub title: &'static str,
    pub severity: Severity,
}

pub async fn overview(db: &PgPool) -> Result<Overview, AppError> {
    let latest = latest_completed(db).await?;
    let running = running_run(db).await?;
    let last_failed = latest_any(db)
        .await?
        .filter(|r| r.status == "failed" && latest.as_ref().is_none_or(|l| r.id > l.id));
    let acceptances = list_acceptances(db).await?;
    let rows = match &latest {
        Some(run) => results(db, run.id).await?,
        None => Vec::new(),
    };
    Ok(Overview {
        results: result_views(rows, &acceptances),
        latest,
        running,
        last_failed,
        acceptances,
        schedule: schedule(db).await?,
        checks_total: checks::CATALOG.len(),
        catalog: checks::CATALOG
            .iter()
            .map(|d| CatalogEntry {
                id: d.id,
                category: d.category,
                title: d.title,
                severity: d.severity,
            })
            .collect(),
    })
}

/// A fix that was applied, and the check's result afterwards.
#[derive(Debug, Clone, Serialize)]
pub struct FixReport {
    pub fix_id: String,
    pub message: String,
    pub result: ResultRow,
    /// The check passes now.
    pub resolved: bool,
}

/// Apply the fix `check_id` offers, audit-log it, and re-run the check. Runs
/// in its own task, so a client that disconnects mid-way cannot interrupt an
/// apt install or an sshd reload.
pub async fn fix_and_recheck(
    ctx: CheckupContext,
    check_id: String,
    actor: fixes::Actor,
    via: &'static str,
) -> Result<FixReport, AppError> {
    if checks::find(&check_id).is_none() {
        return Err(AppError::NotFound);
    }
    if latest_completed(&ctx.db).await?.is_none() {
        return Err(AppError::Validation(
            "Run a security checkup first.".to_owned(),
        ));
    }
    tokio::spawn(async move {
        let applied = fixes::apply(&ctx, &check_id, &actor).await;
        let (action, details) = match &applied {
            Ok(a) => ("security_checkup_fix", serde_json::json!({ "check_id": check_id, "fix_id": a.fix_id, "message": a.message, "via": via })),
            Err(e) => ("security_checkup_fix_failed", serde_json::json!({ "check_id": check_id, "error": e.to_string(), "via": via })),
        };
        crate::services::audit::log_action(&ctx.db, Some(actor.id), action, Some("security"), None, Some(details), None, None).await;
        let applied = applied?;
        let result = recheck(&ctx, &check_id).await?;
        Ok(FixReport {
            resolved: result.status == "pass",
            fix_id: applied.fix_id,
            message: applied.message,
            result,
        })
    })
    .await
    .map_err(|e| AppError::Internal(format!("the fix task failed: {e}")))?
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

pub async fn get_run(db: &PgPool, id: i64) -> Result<Option<RunRow>, AppError> {
    Ok(sqlx::query_as::<_, RunRow>(&format!(
        "SELECT {RUN_COLUMNS} FROM security_checkup_runs WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await?)
}

pub async fn running_run(db: &PgPool) -> Result<Option<RunRow>, AppError> {
    Ok(sqlx::query_as::<_, RunRow>(&format!(
        "SELECT {RUN_COLUMNS} FROM security_checkup_runs WHERE status = 'running' ORDER BY id DESC LIMIT 1"
    ))
    .fetch_optional(db)
    .await?)
}

pub async fn latest_completed(db: &PgPool) -> Result<Option<RunRow>, AppError> {
    Ok(sqlx::query_as::<_, RunRow>(&format!(
        "SELECT {RUN_COLUMNS} FROM security_checkup_runs WHERE status = 'completed' ORDER BY id DESC LIMIT 1"
    ))
    .fetch_optional(db)
    .await?)
}

/// The newest run of any status (to show a failed last attempt).
pub async fn latest_any(db: &PgPool) -> Result<Option<RunRow>, AppError> {
    Ok(sqlx::query_as::<_, RunRow>(&format!(
        "SELECT {RUN_COLUMNS} FROM security_checkup_runs ORDER BY id DESC LIMIT 1"
    ))
    .fetch_optional(db)
    .await?)
}

/// Completed runs, newest first.
pub async fn history(db: &PgPool, limit: i64) -> Result<Vec<RunRow>, AppError> {
    Ok(sqlx::query_as::<_, RunRow>(&format!(
        "SELECT {RUN_COLUMNS} FROM security_checkup_runs WHERE status = 'completed' ORDER BY id DESC LIMIT $1"
    ))
    .bind(limit.clamp(1, 365))
    .fetch_all(db)
    .await?)
}

pub async fn results(db: &PgPool, run_id: i64) -> Result<Vec<ResultRow>, AppError> {
    Ok(sqlx::query_as::<_, ResultRow>(&format!(
        "SELECT {RESULT_COLUMNS} FROM security_checkup_results WHERE run_id = $1 ORDER BY check_id"
    ))
    .bind(run_id)
    .fetch_all(db)
    .await?)
}

pub async fn result(
    db: &PgPool,
    run_id: i64,
    check_id: &str,
) -> Result<Option<ResultRow>, AppError> {
    Ok(sqlx::query_as::<_, ResultRow>(&format!(
        "SELECT {RESULT_COLUMNS} FROM security_checkup_results WHERE run_id = $1 AND check_id = $2"
    ))
    .bind(run_id)
    .bind(check_id)
    .fetch_optional(db)
    .await?)
}

pub async fn list_acceptances(db: &PgPool) -> Result<Vec<Acceptance>, AppError> {
    Ok(sqlx::query_as::<_, Acceptance>(
        "SELECT c.check_id, c.reason, c.accepted_by, a.email AS accepted_by_email, c.accepted_at, c.expires_at \
         FROM security_checkup_acceptances c LEFT JOIN accounts a ON a.id = c.accepted_by ORDER BY c.check_id",
    )
    .fetch_all(db)
    .await?)
}

// ---------------------------------------------------------------------------
// Accepted risks
// ---------------------------------------------------------------------------

/// Longest accepted reason.
const MAX_REASON: usize = 1000;

/// Accept the finding of `check_id` as a known risk. The latest run's score
/// is recomputed.
pub async fn accept(
    db: &PgPool,
    check_id: &str,
    reason: &str,
    expires_at: Option<DateTime<Utc>>,
    by: Uuid,
) -> Result<Acceptance, AppError> {
    if checks::find(check_id).is_none() {
        return Err(AppError::Validation(format!("Unknown check: {check_id}")));
    }
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(AppError::Validation(
            "Give a reason for accepting this risk.".to_owned(),
        ));
    }
    if reason.chars().count() > MAX_REASON {
        return Err(AppError::Validation(format!(
            "The reason may be at most {MAX_REASON} characters."
        )));
    }
    if expires_at.is_some_and(|e| e <= Utc::now()) {
        return Err(AppError::Validation(
            "The expiry must be in the future.".to_owned(),
        ));
    }
    sqlx::query(
        "INSERT INTO security_checkup_acceptances (check_id, reason, accepted_by, expires_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (check_id) DO UPDATE SET reason = EXCLUDED.reason, accepted_by = EXCLUDED.accepted_by, \
         accepted_at = NOW(), expires_at = EXCLUDED.expires_at",
    )
    .bind(check_id)
    .bind(reason)
    .bind(by)
    .bind(expires_at)
    .execute(db)
    .await?;
    if let Some(run) = latest_completed(db).await? {
        recompute_run(db, run.id).await?;
    }
    list_acceptances(db)
        .await?
        .into_iter()
        .find(|a| a.check_id == check_id)
        .ok_or(AppError::NotFound)
}

/// Withdraw an acceptance. Returns whether there was one.
pub async fn unaccept(db: &PgPool, check_id: &str) -> Result<bool, AppError> {
    let removed = sqlx::query("DELETE FROM security_checkup_acceptances WHERE check_id = $1")
        .bind(check_id)
        .execute(db)
        .await?
        .rows_affected()
        > 0;
    if removed {
        if let Some(run) = latest_completed(db).await? {
            recompute_run(db, run.id).await?;
        }
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------
// Schedule
// ---------------------------------------------------------------------------

async fn setting(db: &PgPool, key: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM panel_settings WHERE key = $1")
        .bind(key)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
}

/// The schedule settings: `(enabled, time)`.
pub async fn schedule_settings(db: &PgPool) -> (bool, NaiveTime) {
    let enabled = setting(db, "security_checkup_enabled")
        .await
        .is_none_or(|v| v.trim() != "false");
    let time = setting(db, "security_checkup_time")
        .await
        .and_then(|v| parse::parse_hhmm(&v))
        .or_else(|| parse::parse_hhmm(DEFAULT_TIME))
        .unwrap_or_default();
    (enabled, time)
}

/// When the last scheduled run started.
pub async fn last_scheduled_start(db: &PgPool) -> Result<Option<DateTime<Utc>>, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT MAX(started_at) FROM security_checkup_runs WHERE trigger = 'scheduled'",
    )
    .fetch_one(db)
    .await?)
}

fn local_tz_name() -> String {
    std::fs::read_to_string("/etc/timezone")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_link("/etc/localtime").ok().and_then(|p| {
                p.to_str()
                    .and_then(|s| s.split("zoneinfo/").nth(1))
                    .map(str::to_owned)
            })
        })
        .unwrap_or_else(|| chrono::Local::now().format("%Z").to_string())
}

/// The schedule as shown in the UI.
pub async fn schedule(db: &PgPool) -> Result<Schedule, AppError> {
    let (enabled, time) = schedule_settings(db).await;
    let last = last_scheduled_start(db).await?;
    let now = chrono::Local::now();
    let last_local = last.map(|l| l.with_timezone(&chrono::Local).date_naive());
    let next = next_run(enabled, time, now.naive_local(), last_local)
        .and_then(|n| n.and_local_timezone(chrono::Local).earliest())
        .map(|n| n.with_timezone(&Utc));
    Ok(Schedule {
        enabled,
        time: time.format("%H:%M").to_string(),
        timezone: local_tz_name(),
        next_run_at: next,
        last_scheduled_at: last,
    })
}

/// Save the schedule (`time` as `HH:MM`).
pub async fn set_schedule(
    db: &PgPool,
    enabled: Option<bool>,
    time: Option<&str>,
) -> Result<Schedule, AppError> {
    if let Some(t) = time {
        let parsed = parse::parse_hhmm(t).ok_or_else(|| {
            AppError::Validation("time must be HH:MM (24-hour), e.g. 03:30".to_owned())
        })?;
        upsert_setting(
            db,
            "security_checkup_time",
            &parsed.format("%H:%M").to_string(),
        )
        .await?;
    }
    if let Some(e) = enabled {
        upsert_setting(
            db,
            "security_checkup_enabled",
            if e { "true" } else { "false" },
        )
        .await?;
    }
    schedule(db).await
}

async fn upsert_setting(db: &PgPool, key: &str, value: &str) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'security', NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(key)
    .bind(value)
    .execute(db)
    .await?;
    Ok(())
}

/// Is the daily run due now (server-local time)?
pub async fn scheduled_run_due(db: &PgPool) -> Result<bool, AppError> {
    let (enabled, time) = schedule_settings(db).await;
    let last = last_scheduled_start(db)
        .await?
        .map(|l| l.with_timezone(&chrono::Local).date_naive());
    Ok(schedule_due(
        enabled,
        time,
        chrono::Local::now().naive_local(),
        last,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(severity: Severity, status: Status) -> Scored {
        Scored {
            severity,
            status,
            accepted: false,
            is_new: false,
        }
    }

    #[test]
    fn perfect_score_when_everything_passes() {
        let (points, letter, counts) = score(&[
            s(Severity::Info, Status::Pass),
            s(Severity::Info, Status::Skipped),
        ]);
        assert_eq!((points, letter), (100, "A"));
        assert_eq!(counts.passed, 1);
        assert_eq!(counts.skipped, 1);
    }

    #[test]
    fn failures_and_warnings_cost_points() {
        let items = [
            s(Severity::High, Status::Fail),   // 15
            s(Severity::Medium, Status::Warn), // 4
            s(Severity::Low, Status::Fail),    // 3
            s(Severity::Info, Status::Warn),   // 0
            s(Severity::High, Status::Error),  // 0
        ];
        let (points, letter, counts) = score(&items);
        assert_eq!(points, 78);
        assert_eq!(letter, "C");
        assert_eq!(
            (
                counts.high,
                counts.medium,
                counts.low,
                counts.info,
                counts.errors
            ),
            (1, 1, 1, 1, 1)
        );
    }

    #[test]
    fn critical_failure_caps_the_grade() {
        let (points, letter, _) = score(&[s(Severity::Critical, Status::Fail)]);
        assert_eq!((points, letter), (59, "F"));
        // A critical warning does not cap.
        let (points, _, _) = score(&[s(Severity::Critical, Status::Warn)]);
        assert_eq!(points, 85);
        // Never below zero.
        let many: Vec<Scored> = (0..10)
            .map(|_| s(Severity::Critical, Status::Fail))
            .collect();
        assert_eq!(score(&many).0, 0);
    }

    #[test]
    fn accepted_findings_do_not_count() {
        let mut item = s(Severity::Critical, Status::Fail);
        item.accepted = true;
        item.is_new = true;
        let (points, letter, counts) = score(&[item]);
        assert_eq!((points, letter), (100, "A"));
        assert_eq!(counts.accepted, 1);
        assert_eq!(counts.critical, 0);
        assert_eq!(counts.new, 0);
    }

    #[test]
    fn grades() {
        assert_eq!(grade(100), "A");
        assert_eq!(grade(90), "A");
        assert_eq!(grade(89), "B");
        assert_eq!(grade(70), "C");
        assert_eq!(grade(60), "D");
        assert_eq!(grade(59), "F");
        assert_eq!(grade(0), "F");
    }

    #[test]
    fn acceptance_expiry() {
        let now = Utc::now();
        assert!(acceptance_active(None, now));
        assert!(acceptance_active(
            Some(now + chrono::Duration::days(1)),
            now
        ));
        assert!(!acceptance_active(
            Some(now - chrono::Duration::seconds(1)),
            now
        ));
        assert!(!acceptance_active(Some(now), now));
    }

    #[test]
    fn fingerprints_ignore_item_order_but_not_content() {
        let a = fingerprint(
            "network.public_ports",
            Status::Fail,
            Severity::High,
            &["tcp/7080".into(), "tcp/8088".into()],
        );
        let b = fingerprint(
            "network.public_ports",
            Status::Fail,
            Severity::High,
            &["tcp/8088".into(), "tcp/7080".into()],
        );
        let c = fingerprint(
            "network.public_ports",
            Status::Fail,
            Severity::High,
            &["tcp/7080".into()],
        );
        let d = fingerprint(
            "network.public_ports",
            Status::Fail,
            Severity::Critical,
            &["tcp/7080".into(), "tcp/8088".into()],
        );
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }

    fn item(fp: &str, severity: Severity, status: Status, accepted: bool) -> AlertItem {
        AlertItem {
            fingerprint: fp.into(),
            title: format!("t-{fp}"),
            severity,
            status,
            accepted,
        }
    }

    #[test]
    fn alerts_only_for_new_high_findings_or_score_drops() {
        let current = vec![
            item("a", Severity::High, Status::Fail, false),
            item("b", Severity::Critical, Status::Fail, false),
            item("c", Severity::Medium, Status::Fail, false),
            item("d", Severity::High, Status::Fail, true),
            item("e", Severity::High, Status::Pass, false),
        ];
        // First scheduled run: every unaccepted critical/high finding is new.
        let first = alert_decision(&current, 70, None).unwrap();
        assert_eq!(first.severity, Severity::Critical);
        assert_eq!(first.new_findings, vec!["t-a", "t-b"]);

        // Same findings as last time, same score: no notification (no spam).
        let prev: HashSet<String> = ["a", "b", "c"].iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(alert_decision(&current, 70, Some((&prev, 70))), None);

        // One new high finding.
        let prev_a: HashSet<String> = ["b", "c"].iter().map(|s| (*s).to_owned()).collect();
        let a = alert_decision(&current, 70, Some((&prev_a, 70))).unwrap();
        assert_eq!(a.new_findings, vec!["t-a"]);
        assert_eq!(a.severity, Severity::High);

        // A new medium finding alone does not alert, a score drop does.
        assert_eq!(alert_decision(&current, 68, Some((&prev, 70))), None);
        let drop = alert_decision(&current, 60, Some((&prev, 70))).unwrap();
        assert!(drop.new_findings.is_empty());
        assert_eq!(drop.severity, Severity::Medium);
        assert_eq!(drop.previous_score, Some(70));
        assert!(alert_summary(&drop).contains("70 → 60"));

        // An acceptance that expired: the finding was accepted last run (not in
        // the previous set) and is not now — it alerts again.
        let expired = vec![item("d", Severity::High, Status::Fail, false)];
        let prev_d: HashSet<String> = HashSet::new();
        assert!(alert_decision(&expired, 85, Some((&prev_d, 85))).is_some());
    }

    #[test]
    fn schedule_runs_once_a_day_after_its_time() {
        let t = NaiveTime::from_hms_opt(3, 30, 0).unwrap();
        let day = NaiveDate::from_ymd_opt(2026, 10, 9).unwrap();
        let at = |h, m| day.and_hms_opt(h, m, 0).unwrap();
        assert!(!schedule_due(true, t, at(3, 29), None));
        assert!(schedule_due(true, t, at(3, 30), None));
        assert!(schedule_due(
            true,
            t,
            at(14, 0),
            Some(day.pred_opt().unwrap())
        ));
        assert!(!schedule_due(true, t, at(14, 0), Some(day)));
        assert!(!schedule_due(false, t, at(3, 30), None));

        assert_eq!(next_run(true, t, at(1, 0), None), Some(at(3, 30)));
        assert_eq!(
            next_run(true, t, at(4, 0), Some(day)),
            Some(at(3, 30) + chrono::Duration::days(1))
        );
        assert_eq!(next_run(true, t, at(4, 0), None), Some(at(4, 0)));
        assert_eq!(next_run(false, t, at(1, 0), None), None);
    }

    #[test]
    fn catalogue_ids_are_unique_and_complete() {
        let mut seen = HashSet::new();
        for def in checks::CATALOG {
            assert!(seen.insert(def.id), "duplicate check id {}", def.id);
            assert!(def.id.len() <= 64);
            assert!(
                def.timeout_secs > 0 && def.timeout_secs <= 300,
                "{}",
                def.id
            );
            assert!(!def.why.is_empty() && !def.title.is_empty());
            assert!(
                [
                    "panel",
                    "system",
                    "network",
                    "web",
                    "protection",
                    "mail",
                    "hosting"
                ]
                .contains(&def.category),
                "{}",
                def.id
            );
        }
        assert!(checks::CATALOG.len() >= 30);
    }
}
