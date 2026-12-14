//! Server → OS Updates: automatic security updates and the maintenance
//! window. The pure rules live in the
//! shared crate `amira-updates`; this module runs them on this server.
//!
//! - **Check** (hourly, and when the window opens): `os-updates.sh refresh`
//!   (apt-get update, root helper), then — unprivileged — `apt-get -s -q
//!   dist-upgrade` and `apt list --upgradable`. Each package is classified
//!   automatic / maintenance window / ask first; the result is stored in
//!   `os_update_settings.last_check`.
//! - **Automatic class**: applied when found (at most once an hour), unless
//!   a panel upgrade is running.
//! - **Window class**: once per window (start + length, server time), only
//!   while no backup, restore, transfer, migration, disk move, panel
//!   upgrade or Docker build/deploy runs — the window waits for them; no
//!   new run starts in its last 15 minutes.
//! - **Every run**: before/after checks (every active site via `curl
//!   --resolve <domain>:443:127.0.0.1`, no redirects followed; running
//!   containers; failed systemd units; panel health; mail ports). Anything
//!   worse after → roll back to the saved previous versions (when apt still
//!   has them) and alert. One run at a time; each one is a row in
//!   `os_update_runs` and in the audit log.
//! - **Kernel**: installed in the window; the server reboots (gracefully, in
//!   the window, nothing running) only when the owner allows it AND the new
//!   kernel fixes a known exploited or critical advisory (the Amira advisory
//!   mirror, the same file the AI Security Guard reads); otherwise "reboot
//!   pending" waits for the owner.
//! - **Digest** (daily default / weekly / off, after 08:00) and immediate
//!   alerts go to the notification channels. With an AI key configured the
//!   AI only rewrites the factual list in plain words (fixed prompt); it
//!   never chooses a command.
//!
//! Solo: the scheduler is a background task of the single binary (like the
//! scheduled reboot). Available in both editions (Community too); only the
//! AI summary of the digest needs Solo Full's AI assistant. PHP: Sury PHP
//! updates reload `phpX.Y-fpm` (the helper does it).

use std::sync::Arc;
use std::time::Duration;

use amira_updates::apt;
use amira_updates::checks::{self, PortStatus, SiteStatus, Snapshot};
use amira_updates::classify::{self, Class, Classified, Product};
use amira_updates::policy::{self, Digest, RebootDecision, RebootPolicy, Settings, SettingsPatch, WindowState};
use amira_updates::report::{self, DigestFacts, PackageChange, RunFacts, Waiting};
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use uuid::Uuid;

use crate::error::AppError;
use crate::services::{audit, notifications, reboot_schedule, server_reboot};
use crate::state::AppState;

const HELPER: &str = "/usr/local/lib/amira-solo/os-updates.sh";
const PRODUCT: Product = Product::Solo;
/// Most sites checked before/after a run.
const MAX_SITES: i64 = 500;
/// Sites checked at the same time.
const SITE_PARALLEL: usize = 8;
const MAIL_PORTS: &[u16] = &[25, 587, 993];

/// One run at a time (scheduler, page and MCP).
static RUN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ── Storage ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, sqlx::FromRow)]
struct Row {
    window_start: String,
    window_minutes: i32,
    automatic_enabled: bool,
    window_enabled: bool,
    ask_first_notify: bool,
    reboot_policy: String,
    digest: String,
    last_refresh_at: Option<DateTime<Utc>>,
    last_check_at: Option<DateTime<Utc>>,
    last_check: Option<Value>,
    last_check_error: Option<String>,
    last_auto_run_at: Option<DateTime<Utc>>,
    last_window_id: Option<String>,
    reboot_pending: bool,
    reboot_reason: Option<String>,
    reboot_pending_since: Option<DateTime<Utc>>,
    reboot_notified_at: Option<DateTime<Utc>>,
    feed_checked_at: Option<DateTime<Utc>>,
    feed_items: Value,
    last_digest_at: Option<DateTime<Utc>>,
    alerted: Value,
}

impl Row {
    fn settings(&self) -> Settings {
        Settings {
            window_start: self.window_start.clone(),
            window_minutes: u32::try_from(self.window_minutes).unwrap_or(policy::DEFAULT_WINDOW_MINUTES),
            automatic_enabled: self.automatic_enabled,
            window_enabled: self.window_enabled,
            ask_first_notify: self.ask_first_notify,
            reboot_policy: RebootPolicy::parse(&self.reboot_policy).unwrap_or_default(),
            digest: Digest::parse(&self.digest).unwrap_or_default(),
        }
    }

    fn check(&self) -> Option<CheckResult> {
        self.last_check.clone().and_then(|v| serde_json::from_value(v).ok())
    }

    fn window(&self) -> WindowState {
        let start = policy::parse_hhmm(&self.window_start).unwrap_or_else(|| policy::parse_hhmm(policy::DEFAULT_WINDOW_START).unwrap_or_default());
        policy::window_state(Local::now().naive_local(), start, self.settings().window_minutes)
    }

    fn alerted(&self, key: &str) -> bool {
        self.alerted.get(key).is_some()
    }
}

const COLUMNS: &str = "window_start, window_minutes, automatic_enabled, window_enabled, ask_first_notify, reboot_policy, digest, \
    last_refresh_at, last_check_at, last_check, last_check_error, last_auto_run_at, last_window_id, reboot_pending, \
    reboot_reason, reboot_pending_since, reboot_notified_at, feed_checked_at, feed_items, last_digest_at, alerted";

async fn load(db: &PgPool) -> Result<Row, AppError> {
    sqlx::query("INSERT INTO os_update_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING").execute(db).await?;
    Ok(sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM os_update_settings WHERE id = 1")).fetch_one(db).await?)
}

/// Remember a one-shot alert (entries older than 90 days are dropped).
async fn mark_alerted(db: &PgPool, key: &str) {
    let _ = sqlx::query(
        "UPDATE os_update_settings SET alerted = COALESCE((SELECT jsonb_object_agg(key, value) \
         FROM jsonb_each(alerted || jsonb_build_object($1::text, NOW())) \
         WHERE (value #>> '{}')::timestamptz > NOW() - INTERVAL '90 days'), '{}'::jsonb) WHERE id = 1",
    )
        .bind(key)
        .execute(db)
        .await;
}

// ── Running commands ────────────────────────────────────────────────

struct Output {
    ok: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

async fn run(program: &str, args: &[&str], stdin: Option<String>, timeout: Duration) -> Result<Output, AppError> {
    let mut cmd = Command::new(program);
    cmd.args(crate::sudo::route(program, args))
        .env("LC_ALL", "C")
        .stdin(if stdin.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| AppError::SystemCommand(format!("could not run {program}: {e}")))?;
    if let Some(input) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(input.as_bytes()).await.map_err(|e| AppError::SystemCommand(format!("{program}: {e}")))?;
            drop(pipe);
        }
    }
    let out = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| AppError::SystemCommand(format!("{program} did not finish in {} s", timeout.as_secs())))?
        .map_err(|e| AppError::SystemCommand(format!("{program}: {e}")))?;
    Ok(Output {
        ok: out.status.success(),
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

async fn helper(verb: &str, stdin: Option<String>, timeout: Duration) -> Result<Output, AppError> {
    run("sudo", &["-n", HELPER, verb], stdin, timeout).await
}

fn tail(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut start = s.len() - max;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &s[start..])
}

fn first_error_line(o: &Output) -> String {
    let text = if o.stderr.trim().is_empty() { &o.stdout } else { &o.stderr };
    let line = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no output");
    if line.contains("password is required") || line.contains("not allowed") {
        return "the panel may not run the OS updates helper (re-run the installer's upgrade to install os-updates.sh and its sudoers rules)".to_owned();
    }
    line.chars().take(300).collect()
}

// ── Check ───────────────────────────────────────────────────────────

/// The classified result of the last check.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CheckResult {
    pub items: Vec<Classified>,
    pub removals: Vec<String>,
    pub held_back: Vec<String>,
    pub running_kernel: Option<String>,
    pub running_kernel_version: Option<String>,
    pub newest_kernel_version: Option<String>,
    pub reboot_required: bool,
}

impl CheckResult {
    fn names(&self, class: Class) -> Vec<String> {
        classify::names_for(&self.items, class)
    }

    fn kernel_pending(&self) -> bool {
        match (&self.running_kernel_version, &self.newest_kernel_version) {
            (Some(r), Some(n)) => amira_updates::dpkg_cmp(n, r) == std::cmp::Ordering::Greater,
            _ => false,
        }
    }
}

async fn kernel_info() -> (Option<String>, Option<String>, Option<String>) {
    let running = tokio::fs::read_to_string("/proc/sys/kernel/osrelease").await.ok().and_then(|r| amira_guard::vulnfeed::running_kernel_package(&r));
    let installed = match run("dpkg-query", &["-W", "-f", "${Package}\t${Version}\t${db:Status-Abbrev}\n", "linux-image-*"], None, Duration::from_secs(30)).await {
        Ok(o) => amira_guard::vulnfeed::parse_dpkg(&o.stdout),
        Err(_) => Vec::new(),
    };
    let running_version = running.as_ref().and_then(|p| installed.iter().find(|(n, _)| n == p).map(|(_, v)| v.clone()));
    (running, running_version, policy::newest_kernel(&installed))
}

/// Refresh the package lists (when due or forced) and classify what apt
/// would install now.
/// A package whose upgrade (simulated alone, as the panel user) would also
/// upgrade a package of a stricter class takes that class, with the reason
/// shown: the page then lists it where it will really be applied.
async fn raise_for_dependencies(items: &mut [classify::Classified]) {
    let snapshot = items.to_vec();
    for it in items.iter_mut().filter(|c| c.class != classify::Class::AskFirst && !c.new_dependency) {
        let Ok(o) = run("apt-get", &["-s", "-q", "--only-upgrade", "--no-remove", "install", &it.name], None, Duration::from_secs(180)).await else {
            continue;
        };
        if !o.ok {
            continue;
        }
        let deps = classify::stricter_dependencies(&apt::parse_simulation(&o.stdout), &it.name, it.class, &snapshot);
        if let Some(strictest) = deps.iter().map(|(_, c)| *c).max_by_key(|c| c.rank()) {
            let with: Vec<&str> = deps.iter().map(|(d, _)| d.as_str()).collect();
            it.class = strictest;
            it.reason = format!("Its upgrade would also upgrade {} ({}): waits with it", with.join(", "), strictest.label().to_lowercase());
        }
    }
}

pub async fn check(db: &PgPool, force_refresh: bool) -> Result<CheckResult, AppError> {
    let row = load(db).await?;
    let mut error = None;
    if force_refresh || policy::elapsed(row.last_refresh_at, Utc::now(), policy::CHECK_EVERY_MINUTES) {
        match helper("refresh", None, Duration::from_secs(900)).await {
            Ok(o) if o.ok => {
                sqlx::query("UPDATE os_update_settings SET last_refresh_at = NOW() WHERE id = 1").execute(db).await?;
            }
            Ok(o) => error = Some(format!("apt-get update failed: {}", first_error_line(&o))),
            Err(e) => error = Some(e.to_string()),
        }
    }
    let sim = run("apt-get", &["-s", "-q", "dist-upgrade"], None, Duration::from_secs(300)).await?;
    if !sim.ok {
        let msg = format!("apt-get -s dist-upgrade failed: {}", first_error_line(&sim));
        sqlx::query("UPDATE os_update_settings SET last_check_at = NOW(), last_check_error = $1 WHERE id = 1").bind(&msg).execute(db).await?;
        return Err(AppError::SystemCommand(msg));
    }
    let parsed = apt::parse_simulation(&sim.stdout);
    let listed = run("apt", &["list", "--upgradable"], None, Duration::from_secs(120)).await.map(|o| apt::parse_apt_list(&o.stdout)).unwrap_or_default();
    let (running_kernel, running_kernel_version, newest_kernel_version) = kernel_info().await;
    let mut items = classify::classify_all(&parsed.installs, PRODUCT);
    raise_for_dependencies(&mut items).await;
    let result = CheckResult {
        items,
        removals: parsed.removals.clone(),
        held_back: apt::held_back(&listed, &parsed),
        running_kernel,
        running_kernel_version,
        newest_kernel_version,
        reboot_required: tokio::fs::try_exists("/run/reboot-required").await.unwrap_or(false),
    };
    sqlx::query("UPDATE os_update_settings SET last_check_at = NOW(), last_check = $1, last_check_error = $2 WHERE id = 1")
        .bind(serde_json::to_value(&result).unwrap_or(Value::Null))
        .bind(&error)
        .execute(db)
        .await?;
    Ok(result)
}

// ── Busy ────────────────────────────────────────────────────────────

/// What a window run (or a reboot) must wait for: backups, restores,
/// transfers, migrations, disk moves, panel upgrades and Docker builds /
/// deploys.
pub async fn busy(db: &PgPool) -> Vec<reboot_schedule::RunningJob> {
    let mut jobs = reboot_schedule::running_jobs(db).await;
    match sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM docker_deploy_events WHERE status IN ('pending', 'building', 'deploying') \
         AND COALESCE(started_at, NOW()) > NOW() - INTERVAL '2 hours'",
    )
    .fetch_one(db)
    .await
    {
        Ok(0) => {}
        Ok(n) => jobs.push(reboot_schedule::RunningJob {
            kind: "docker_deploy",
            name: format!("{n} Docker build/deploy(s)"),
            since: None,
        }),
        Err(e) => {
            tracing::warn!(error = %e, "os updates: could not check Docker deploys");
            jobs.push(reboot_schedule::RunningJob { kind: "unknown", name: "Could not check Docker deploys".into(), since: None });
        }
    }
    jobs
}

// ── Before/after checks ─────────────────────────────────────────────

fn valid_domain(d: &str) -> bool {
    !d.is_empty() && d.len() <= 253 && d.contains('.') && d.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-') && !d.starts_with(['.', '-'])
}

async fn site_code(domain: String, https: bool) -> SiteStatus {
    let (port, scheme) = if https { (443, "https") } else { (80, "http") };
    let resolve = format!("{domain}:{port}:127.0.0.1");
    let url = format!("{scheme}://{domain}/");
    // (The probe address as the visitor only where the one gate says so:
    // services::ip_filters::loopback_probe_header.)
    let header = crate::services::ip_filters::loopback_probe_header().map(|(k, v)| format!("{k}: {v}"));
    let mut args: Vec<&str> = vec!["-s", "-k", "-o", "/dev/null", "-w", "%{http_code}"];
    if let Some(h) = header.as_deref() {
        args.extend(["-H", h]);
    }
    args.extend(["--connect-timeout", "5", "--max-time", "15", "--resolve", &resolve, &url]);
    let code = match run(
        "curl",
        &args,
        None,
        Duration::from_secs(20),
    )
    .await
    {
        Ok(o) => o.stdout.trim().parse().unwrap_or(0),
        Err(_) => 0,
    };
    SiteStatus { domain, code }
}

async fn panel_ok(state: &AppState) -> bool {
    if sqlx::query("SELECT 1").execute(&state.db).await.is_err() {
        return false;
    }
    let host = match state.config.server.host.as_str() {
        "0.0.0.0" | "::" | "" => "127.0.0.1".to_owned(),
        h if h.contains(':') => format!("[{h}]"),
        h => h.to_owned(),
    };
    let url = format!("http://{host}:{}/api/v1/health", state.config.server.port);
    let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build().unwrap_or_default();
    client.get(url).send().await.is_ok_and(|r| r.status().is_success())
}

async fn port_open(port: u16) -> bool {
    matches!(tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(("127.0.0.1", port))).await, Ok(Ok(_)))
}

async fn snapshot(state: &AppState) -> Snapshot {
    let domains: Vec<(String, Option<bool>)> = sqlx::query_as(
        "SELECT d.domain, d.ssl_enabled FROM domains d JOIN accounts a ON a.id = d.account_id \
         WHERE COALESCE(d.status, 'active') = 'active' AND a.status = 'active' ORDER BY d.domain LIMIT $1",
    )
    .bind(MAX_SITES)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let sem = Arc::new(tokio::sync::Semaphore::new(SITE_PARALLEL));
    let mut set = tokio::task::JoinSet::new();
    for (d, ssl) in domains.into_iter().filter(|(d, _)| valid_domain(d)) {
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            site_code(d, ssl.unwrap_or(false)).await
        });
    }
    let mut sites = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(s) = r {
            sites.push(s);
        }
    }
    sites.sort_by(|a, b| a.domain.cmp(&b.domain));
    let probe = match helper("probe", None, Duration::from_secs(60)).await {
        Ok(o) => checks::parse_probe(&o.stdout),
        Err(_) => checks::Probe::default(),
    };
    let mut mail_ports = Vec::new();
    for p in MAIL_PORTS {
        mail_ports.push(PortStatus { port: *p, open: port_open(*p).await });
    }
    Snapshot { sites, containers_running: probe.containers_running, failed_units: probe.failed_units, panel_ok: panel_ok(state).await, mail_ports }
}

/// Take the after-check, again a minute later when something looks worse
/// (services and containers that restart take a moment).
async fn after_check(state: &AppState, before: &Snapshot) -> (Snapshot, Vec<checks::Regression>) {
    tokio::time::sleep(Duration::from_secs(20)).await;
    let mut after = snapshot(state).await;
    let mut regs = checks::compare(before, &after);
    if !regs.is_empty() {
        tokio::time::sleep(Duration::from_secs(60)).await;
        after = snapshot(state).await;
        regs = checks::compare(before, &after);
    }
    (after, regs)
}

// ── Applying ────────────────────────────────────────────────────────

fn exit_code(o: &Output) -> i32 {
    o.stdout.lines().rev().find_map(|l| l.strip_prefix("exit_code=")).and_then(|c| c.trim().parse().ok()).or(o.code).unwrap_or(1)
}

async fn installed_versions(names: &[String]) -> Vec<(String, String)> {
    let mut args = vec!["-W", "-f", "${Package}:${Architecture}\t${Version}\t${db:Status-Abbrev}\n"];
    args.extend(names.iter().map(String::as_str));
    match run("dpkg-query", &args, None, Duration::from_secs(60)).await {
        Ok(o) => o
            .stdout
            .lines()
            .filter_map(|l| {
                let mut f = l.split('\t');
                let (pa, v, st) = (f.next()?, f.next()?, f.next().unwrap_or(""));
                st.starts_with("ii").then(|| (pa.to_owned(), v.to_owned()))
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn version_of(installed: &[(String, String)], name: &str) -> Option<String> {
    // dpkg-query prints `name:arch`; the plan may name `name` or `name:arch`.
    installed
        .iter()
        .find(|(pa, _)| pa == name || pa.split_once(':').is_some_and(|(p, _)| p == name))
        .map(|(_, v)| v.clone())
}

/// Result of [`apply`].
#[derive(Debug, Clone, Serialize)]
pub struct ApplyOutcome {
    pub run_id: Option<i64>,
    pub status: String,
    pub message: String,
}

fn local_text(t: DateTime<Utc>) -> String {
    t.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()
}

/// Apply one class now. `trigger` = automatic | window | manual.
///
/// # Errors
/// Database errors; a run already in progress.
/// The running jobs an automatic (security) update run waits for. Pure.
fn blocks_automatic_run(kind: &str) -> bool {
    matches!(kind, "upgrade" | "web_server_switch")
}

pub async fn apply(state: &Arc<AppState>, class: Class, trigger: &str, requested_by: Option<Uuid>) -> Result<ApplyOutcome, AppError> {
    let Ok(_guard) = RUN_LOCK.try_lock() else {
        return Err(AppError::Conflict("An update run is already in progress".into()));
    };
    if class == Class::AskFirst {
        return Err(AppError::Validation("Ask-first updates are never applied by the panel; review them first".into()));
    }
    let db = &state.db;
    // What must finish first (checked before the package lists are read,
    // so a waiting window does not simulate an upgrade every minute).
    let jobs = busy(db).await;
    // Automatic runs wait for what an interrupted run would break: the
    // panel upgrade and a web-server switch.
    let blocking: Vec<_> = if class == Class::Window { jobs } else { jobs.into_iter().filter(|j| blocks_automatic_run(&j.kind)).collect() };
    if !blocking.is_empty() {
        let message = format!("Waiting for {} to finish", reboot_schedule::describe_jobs(&blocking));
        if trigger == "manual" {
            // Shown in the history, so the admin who asked sees why.
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO os_update_runs (trigger, update_class, status, finished_at, error, summary, requested_by) \
                 VALUES ($1, $2, 'skipped', NOW(), $3, $3, $4) RETURNING id",
            )
            .bind(trigger)
            .bind(class.as_str())
            .bind(&message)
            .bind(requested_by)
            .fetch_one(db)
            .await?;
            return Ok(ApplyOutcome { run_id: Some(id), status: "skipped".into(), message });
        }
        return Ok(ApplyOutcome { run_id: None, status: "waiting".into(), message });
    }
    let found = check(db, trigger == "manual").await?;
    // Each package is simulated ALONE (as the panel user, no root): one
    // whose upgrade would also upgrade a package of a stricter class waits
    // with that package. ols-modsecurity pulled openlitespeed along, whose
    // postinst restarts lsws.
    let mut names = Vec::new();
    let mut held: Vec<String> = Vec::new();
    for n in found.names(class) {
        let sim = run("apt-get", &["-s", "-q", "--only-upgrade", "--no-remove", "install", &n], None, Duration::from_secs(180)).await;
        let deps = match sim {
            Ok(o) if o.ok => amira_updates::classify::stricter_dependencies(&apt::parse_simulation(&o.stdout), &n, class, &found.items),
            // Not simulated: do not apply it blind.
            _ => vec![(String::from("(simulation failed)"), amira_updates::classify::Class::AskFirst)],
        };
        if deps.is_empty() {
            names.push(n);
        } else {
            let with: Vec<&str> = deps.iter().map(|(d, _)| d.as_str()).collect();
            tracing::warn!(package = %n, with = ?with, "OS updates: held, its upgrade would also upgrade a stricter package");
            held.push(format!("{n} (would also upgrade {})", with.join(", ")));
        }
    }
    if names.is_empty() && !held.is_empty() {
        return Ok(ApplyOutcome { run_id: None, status: "nothing".into(), message: format!("Held back: {}", held.join("; ")) });
    }
    if names.is_empty() {
        return Ok(ApplyOutcome { run_id: None, status: "nothing".into(), message: format!("No {} updates are pending", class.label().to_lowercase()) });
    }
    let planned: Vec<PackageChange> = found
        .items
        .iter()
        .filter(|c| c.class == class && !c.new_dependency && names.contains(&c.name))
        .map(|c| PackageChange { name: c.name.clone(), from: c.installed.clone(), to: c.candidate.clone() })
        .collect();
    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO os_update_runs (trigger, update_class, packages, requested_by) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(trigger)
    .bind(class.as_str())
    .bind(serde_json::to_value(&planned).unwrap_or(Value::Null))
    .bind(requested_by)
    .fetch_one(db)
    .await?;
    tracing::info!(run_id, class = class.as_str(), trigger, packages = names.len(), "OS updates: run started");

    let before = snapshot(state).await;
    sqlx::query("UPDATE os_update_runs SET before_check = $2 WHERE id = $1")
        .bind(run_id)
        .bind(serde_json::to_value(&before).unwrap_or(Value::Null))
        .execute(db)
        .await?;

    let mut stdin = names.join("\n");
    stdin.push('\n');
    let (apply_code, mut output, mut error) = match helper("apply", Some(stdin), Duration::from_secs(7500)).await {
        Ok(o) => {
            let code = exit_code(&o);
            let err = (code != 0).then(|| format!("apt-get exited with {code}: {}", first_error_line(&o)));
            (code, format!("{}{}", o.stdout, o.stderr), err)
        }
        Err(e) => (1, String::new(), Some(e.to_string())),
    };
    let now_installed = installed_versions(&names).await;
    let changed: Vec<PackageChange> = planned
        .iter()
        .filter_map(|p| {
            let v = version_of(&now_installed, &p.name)?;
            (Some(&v) != p.from.as_ref()).then(|| PackageChange { name: p.name.clone(), from: p.from.clone(), to: v })
        })
        .collect();

    let (after, regs) = after_check(state, &before).await;
    let mut status = if apply_code == 0 { "applied" } else { "failed" };
    let mut rollback_text = None;
    let mut final_after = after.clone();
    if !regs.is_empty() && !changed.is_empty() {
        let pins: Vec<String> = changed.iter().filter_map(|c| c.from.as_ref().map(|f| format!("{}={f}", c.name))).collect();
        let mut pin_stdin = pins.join("\n");
        pin_stdin.push('\n');
        match helper("rollback", Some(pin_stdin), Duration::from_secs(7500)).await {
            Ok(o) => {
                let code = exit_code(&o);
                let missing = o.stdout.lines().filter(|l| l.starts_with("missing=")).count();
                let found = o.stdout.lines().filter(|l| l.starts_with("found=")).count();
                output.push_str("\n== rollback ==\n");
                output.push_str(&o.stdout);
                output.push_str(&o.stderr);
                let (after2, regs2) = after_check(state, &before).await;
                final_after = after2;
                status = if code == 0 && missing == 0 && regs2.is_empty() { "rolled_back" } else { "rollback_failed" };
                rollback_text = Some(if found == 0 {
                    "the previous versions are not in apt's cache any more; nothing could be rolled back".to_owned()
                } else {
                    format!(
                        "{found} of {} package(s) reinstalled at the previous version{}{}",
                        pins.len(),
                        if code != 0 { format!(" (apt-get exited with {code})") } else { String::new() },
                        if regs2.is_empty() { "; the checks are fine again".to_owned() } else { format!("; still wrong: {}", regs2.iter().map(|r| r.detail.clone()).collect::<Vec<_>>().join("; ")) }
                    )
                });
            }
            Err(e) => {
                status = "rollback_failed";
                rollback_text = Some(format!("the rollback could not start: {e}"));
            }
        }
    } else if !regs.is_empty() && error.is_none() {
        error = Some("the checks got worse although no package changed".to_owned());
        status = "failed";
    }
    let reboot_required = tokio::fs::try_exists("/run/reboot-required").await.unwrap_or(false);
    let facts = RunFacts {
        id: run_id,
        trigger: trigger.to_owned(),
        class: class.as_str().to_owned(),
        status: status.to_owned(),
        at: local_text(Utc::now()),
        packages: if changed.is_empty() { planned.clone() } else { changed.clone() },
        before: checks::describe(&before),
        after: checks::describe(&final_after),
        regressions: regs.iter().map(|r| r.detail.clone()).collect(),
        rollback: rollback_text.clone(),
        error: error.clone(),
        reboot_required,
    };
    let summary = report::run_summary(&facts);
    sqlx::query(
        "UPDATE os_update_runs SET finished_at = NOW(), status = $2, packages = $3, after_check = $4, regressions = $5, \
         rollback = $6, error = $7, reboot_required = $8, summary = $9, output = $10 WHERE id = $1",
    )
    .bind(run_id)
    .bind(status)
    .bind(serde_json::to_value(&facts.packages).unwrap_or(Value::Null))
    .bind(serde_json::to_value(&final_after).unwrap_or(Value::Null))
    .bind(serde_json::to_value(&regs).unwrap_or(Value::Null))
    .bind(&rollback_text)
    .bind(&error)
    .bind(reboot_required)
    .bind(&summary)
    .bind(tail(&output, 60_000))
    .execute(db)
    .await?;
    audit::log_action(
        db,
        requested_by,
        "os_updates_run",
        Some("server"),
        None,
        Some(json!({ "run_id": run_id, "class": class.as_str(), "trigger": trigger, "status": status, "packages": facts.packages.len() })),
        None,
        None,
    )
    .await;
    tracing::info!(run_id, status, "OS updates: run finished");
    if status != "applied" {
        let host = server_reboot::hostname();
        notify(state, format!("[{host}] Server updates: {}", if status == "rolled_back" { "rolled back" } else { "need attention" }), summary.clone()).await;
    }
    // Refresh the pending list for the page.
    let _ = check(db, false).await;
    Ok(ApplyOutcome { run_id: Some(run_id), status: status.to_owned(), message: summary })
}

/// Start [`apply`] in the background (page, MCP). Refuses at once when a
/// run is already in progress.
///
/// # Errors
/// A run is in progress.
pub fn spawn_apply(state: Arc<AppState>, classes: Vec<Class>, requested_by: Option<Uuid>) -> Result<(), AppError> {
    if RUN_LOCK.try_lock().is_err() {
        return Err(AppError::Conflict("An update run is already in progress".into()));
    }
    tokio::spawn(async move {
        for class in classes {
            match apply(&state, class, "manual", requested_by).await {
                Ok(o) => tracing::info!(class = class.as_str(), status = %o.status, "OS updates: manual run done"),
                Err(e) => tracing::warn!(class = class.as_str(), error = %e, "OS updates: manual run failed"),
            }
        }
    });
    Ok(())
}

// ── Notifications ───────────────────────────────────────────────────

fn enc_key(state: &AppState) -> Option<[u8; 32]> {
    state.config.backups.as_ref().and_then(|b| b.encryption_key.as_ref()).and_then(|k| crate::services::crypto::parse_encryption_key(k).ok())
}

async fn notify(state: &AppState, subject: String, body: String) {
    let key = enc_key(state);
    let send = notifications::send_to_active_channels(&state.db, &state.http_client, &subject, &body, key.as_ref());
    if tokio::time::timeout(Duration::from_secs(30), send).await.is_err() {
        tracing::warn!("os updates notification timed out");
    }
}

/// Community edition: no AI assistant, the digest is the plain one.
async fn ai_note(_state: &AppState, _facts: &DigestFacts) -> Option<String> {
    None
}


// ── Kernel advisories (the Amira advisory mirror) ───────────────────

async fn feed_url(db: &PgPool) -> String {
    sqlx::query_scalar::<_, Option<String>>("SELECT vuln_feed_url FROM guard_settings WHERE id = 1")
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .flatten()
        .filter(|u| u.starts_with("https://"))
        .unwrap_or_else(|| amira_guard::vulnfeed::DEFAULT_FEED_URL.to_owned())
}

/// Kernel advisories from the mirror (downloaded at most every 12 h).
async fn kernel_advisories(state: &AppState, row: &Row) -> Vec<amira_guard::vulnfeed::Advisory> {
    let cached: Vec<amira_guard::vulnfeed::Advisory> = serde_json::from_value(row.feed_items.clone()).unwrap_or_default();
    if !policy::elapsed(row.feed_checked_at, Utc::now(), 12 * 60) {
        return cached;
    }
    let url = feed_url(&state.db).await;
    let fetched = async {
        let r = state.http_client.get(&url).timeout(Duration::from_secs(30)).header("accept", "application/json").send().await.ok()?;
        if !r.status().is_success() || r.content_length().is_some_and(|n| n > amira_guard::vulnfeed::MAX_FEED_BYTES as u64) {
            return None;
        }
        let bytes = r.bytes().await.ok()?;
        amira_guard::vulnfeed::parse_feed(&bytes).ok()
    }
    .await;
    let items: Vec<_> = match fetched {
        Some(feed) => feed.items.into_iter().filter(|a| a.package.starts_with("linux-image")).collect(),
        None => cached,
    };
    let _ = sqlx::query("UPDATE os_update_settings SET feed_checked_at = NOW(), feed_items = $1 WHERE id = 1")
        .bind(serde_json::to_value(&items).unwrap_or(Value::Array(vec![])))
        .execute(&state.db)
        .await;
    items
}

/// Reboot pending / reboot now (inside the window only).
async fn reboot_step(state: &Arc<AppState>, row: &Row, w: &WindowState) -> Result<(), AppError> {
    let Some(check) = row.check() else { return Ok(()) };
    let required = tokio::fs::try_exists("/run/reboot-required").await.unwrap_or(false);
    let kernel_pending = check.kernel_pending();
    let settings = row.settings();
    let advisories = if required || kernel_pending { kernel_advisories(state, row).await } else { Vec::new() };
    let host = server_reboot::hostname();
    if let Some(a) = policy::unfixed_kernel_exposure(&advisories, check.running_kernel_version.as_deref(), check.newest_kernel_version.as_deref()) {
        let key = format!("kernel_exposed:{}", a.id);
        if !row.alerted(&key) {
            mark_alerted(&state.db, &key).await;
            notify(
                state,
                format!("[{host}] Kernel exposed to {} — no fixed kernel installed yet", a.id),
                format!(
                    "The running kernel of {host} is affected by {} ({}{}), and no installed kernel fixes it yet. \
                     The panel installs the fixed kernel in the maintenance window as soon as Ubuntu publishes it.\n\n{}",
                    a.id,
                    a.severity.as_str(),
                    if a.known_exploited { ", known to be exploited" } else { "" },
                    a.summary
                ),
            )
            .await;
        }
    }
    let decision = policy::reboot_decision(
        settings.reboot_policy,
        required,
        kernel_pending,
        &advisories,
        check.running_kernel_version.as_deref(),
        check.newest_kernel_version.as_deref(),
    );
    match decision {
        RebootDecision::NotNeeded => {
            if row.reboot_pending {
                sqlx::query("UPDATE os_update_settings SET reboot_pending = FALSE, reboot_reason = NULL, reboot_pending_since = NULL, reboot_notified_at = NULL WHERE id = 1")
                    .execute(&state.db)
                    .await?;
            }
        }
        RebootDecision::WaitForOwner { reason } => {
            sqlx::query(
                "UPDATE os_update_settings SET reboot_pending = TRUE, reboot_reason = $1, \
                 reboot_pending_since = COALESCE(reboot_pending_since, NOW()) WHERE id = 1",
            )
            .bind(&reason)
            .execute(&state.db)
            .await?;
            if row.reboot_notified_at.is_none() || row.reboot_reason.as_deref() != Some(reason.as_str()) {
                sqlx::query("UPDATE os_update_settings SET reboot_notified_at = NOW() WHERE id = 1").execute(&state.db).await?;
                notify(state, format!("[{host}] Reboot pending"), format!("{reason}. Reboot {host} when it suits you (Server → Reboot).")).await;
            }
        }
        RebootDecision::Allowed { advisory } => {
            let reason = format!("The new kernel fixes {advisory} (known exploited or critical); the panel reboots in the maintenance window");
            sqlx::query(
                "UPDATE os_update_settings SET reboot_pending = TRUE, reboot_reason = $1, \
                 reboot_pending_since = COALESCE(reboot_pending_since, NOW()) WHERE id = 1",
            )
            .bind(&reason)
            .execute(&state.db)
            .await?;
            let key = format!("reboot:{}", w.id.clone().unwrap_or_default());
            if !w.open || w.minutes_left < 10 || row.alerted(&key) {
                return Ok(());
            }
            let jobs = busy(&state.db).await;
            if !jobs.is_empty() {
                tracing::info!(running = %reboot_schedule::describe_jobs(&jobs), "OS updates: kernel reboot waits");
                return Ok(());
            }
            mark_alerted(&state.db, &key).await;
            audit::log_action(&state.db, None, "os_updates_reboot", Some("server"), None, Some(json!({ "advisory": advisory, "window": w.id })), None, None).await;
            notify(
                state,
                format!("[{host}] Rebooting into the fixed kernel ({advisory})"),
                format!(
                    "{host} reboots now in its maintenance window: the new kernel fixes {advisory} (known exploited or critical). \
                     Websites, mail and the panel are offline for a minute or two. Automatic reboots can be switched off in Server → OS Updates."
                ),
            )
            .await;
            if let Err(e) = server_reboot::start_graceful().await {
                tracing::error!(error = %e, "OS updates: kernel reboot did not start");
                notify(state, format!("[{host}] Kernel reboot failed"), format!("The reboot into the fixed kernel did not start: {e}")).await;
            }
        }
    }
    Ok(())
}

// ── Digest ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct RunRow {
    pub id: i64,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub trigger: String,
    pub update_class: String,
    pub status: String,
    pub packages: Value,
    pub regressions: Value,
    pub rollback: Option<String>,
    pub error: Option<String>,
    pub reboot_required: bool,
    pub summary: Option<String>,
}

const RUN_COLUMNS: &str = "id, started_at, finished_at, trigger, update_class, status, packages, regressions, rollback, error, reboot_required, summary";

fn run_facts(r: &RunRow) -> RunFacts {
    RunFacts {
        id: r.id,
        trigger: r.trigger.clone(),
        class: r.update_class.clone(),
        status: r.status.clone(),
        at: local_text(r.started_at),
        packages: serde_json::from_value(r.packages.clone()).unwrap_or_default(),
        before: String::new(),
        after: String::new(),
        regressions: serde_json::from_value::<Vec<checks::Regression>>(r.regressions.clone()).unwrap_or_default().into_iter().map(|x| x.detail).collect(),
        rollback: r.rollback.clone(),
        error: r.error.clone(),
        reboot_required: r.reboot_required,
    }
}

async fn digest_facts(db: &PgPool, row: &Row, days: i64) -> Result<DigestFacts, AppError> {
    let runs: Vec<RunRow> = sqlx::query_as(&format!(
        "SELECT {RUN_COLUMNS} FROM os_update_runs WHERE started_at > NOW() - make_interval(days => $1::integer) \
         AND status <> 'running' ORDER BY started_at"
    ))
    .bind(days)
    .fetch_all(db)
    .await?;
    let check = row.check().unwrap_or_default();
    let waiting = |c: &Classified| Waiting { name: c.name.clone(), from: c.installed.clone(), to: c.candidate.clone(), reason: c.reason.clone() };
    let (auto_n, window_n, _) = classify::counts(&check.items);
    Ok(DigestFacts {
        host: server_reboot::hostname(),
        period: if days >= 7 { "week".into() } else { "day".into() },
        runs: runs.iter().map(run_facts).collect(),
        ask_first: check.items.iter().filter(|c| c.class == Class::AskFirst && !c.new_dependency).map(waiting).collect(),
        window_waiting: window_n,
        automatic_waiting: auto_n,
        reboot_pending: row.reboot_pending.then(|| row.reboot_reason.clone().unwrap_or_else(|| "a reboot is needed".into())),
        check_error: row.last_check_error.clone(),
        last_check: row.last_check_at.map(local_text),
    })
}

async fn digest_step(state: &Arc<AppState>, row: &Row) -> Result<(), AppError> {
    let s = row.settings();
    let last = row.last_digest_at.map(|t| t.with_timezone(&Local).naive_local());
    if !policy::digest_due(s.digest, Local::now().naive_local(), last) {
        return Ok(());
    }
    sqlx::query("UPDATE os_update_settings SET last_digest_at = NOW() WHERE id = 1").execute(&state.db).await?;
    let mut facts = digest_facts(&state.db, row, policy::digest_period_days(s.digest)).await?;
    if !s.ask_first_notify {
        facts.ask_first.clear();
    }
    if facts.is_empty() {
        return Ok(());
    }
    let (subject, body) = report::digest_text(&facts);
    let note = ai_note(state, &facts).await;
    notify(state, subject, report::with_ai_note(note.as_deref(), &body)).await;
    Ok(())
}

/// New ask-first updates: told once (when the digest is off, or at once
/// with the owner's "notify" switch on — the digest repeats them).
async fn ask_first_notice(state: &Arc<AppState>, row: &Row, check: &CheckResult) {
    if !row.ask_first_notify {
        return;
    }
    let new: Vec<&Classified> = check
        .items
        .iter()
        .filter(|c| c.class == Class::AskFirst && !c.new_dependency && !row.alerted(&format!("ask:{}={}", c.name, c.candidate)))
        .collect();
    if new.is_empty() {
        return;
    }
    for c in &new {
        mark_alerted(&state.db, &format!("ask:{}={}", c.name, c.candidate)).await;
    }
    let host = server_reboot::hostname();
    let lines: Vec<String> = new
        .iter()
        .take(30)
        .map(|c| format!("- {} {} → {}: {}", c.name, c.installed.as_deref().unwrap_or("not installed"), c.candidate, c.reason))
        .collect();
    notify(
        state,
        format!("[{host}] {} server update(s) wait for your OK", new.len()),
        format!(
            "These updates change a version line or come from a repository the panel does not update by itself, so they \
             are not installed automatically:\n\n{}\n\nReview them in Server → OS Updates.",
            lines.join("\n")
        ),
    )
    .await;
}

// ── The scheduler ───────────────────────────────────────────────────

/// Start the scheduler (once, from main).
pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        // A run this process was doing when it stopped never finishes here
        // (apt itself ran on in its own systemd unit).
        let _ = sqlx::query(
            "UPDATE os_update_runs SET status = 'failed', finished_at = NOW(), \
             error = 'The panel restarted during this run; apt finished in its own unit (see /var/log/amira-os-updates.log), the after-checks did not run' \
             WHERE status = 'running'",
        )
        .execute(&state.db)
        .await;
        // Give the services a moment after a (re)start or an upgrade.
        tokio::time::sleep(Duration::from_secs(180)).await;
        tracing::info!("OS updates scheduler started (window and settings in Server → OS Updates)");
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = tick_once(&state).await {
                tracing::warn!(error = %e, "OS updates: scheduler tick failed");
            }
        }
    });
}

async fn tick_once(state: &Arc<AppState>) -> Result<(), AppError> {
    let row = load(&state.db).await?;
    let s = row.settings();
    let w = row.window();
    let now = Utc::now();
    let window_due = s.window_enabled && policy::window_run_allowed(&w, row.last_window_id.as_deref());
    let check_stale = policy::elapsed(row.last_check_at, now, policy::CHECK_EVERY_MINUTES)
        // Fresh package lists when the window opens.
        || window_due && row.last_check_at.is_some_and(|t| t.with_timezone(&Local).naive_local() < w.start);
    let mut checked = false;
    if check_stale && RUN_LOCK.try_lock().is_ok() {
        match check(&state.db, false).await {
            Ok(c) => {
                checked = true;
                ask_first_notice(state, &row, &c).await;
            }
            Err(e) => tracing::warn!(error = %e, "OS updates: check failed"),
        }
    }
    let row = load(&state.db).await?;
    let pending = row.check().unwrap_or_default();

    if s.automatic_enabled && !pending.names(Class::Automatic).is_empty() && policy::elapsed(row.last_auto_run_at, now, policy::AUTO_EVERY_MINUTES) {
        sqlx::query("UPDATE os_update_settings SET last_auto_run_at = NOW() WHERE id = 1").execute(&state.db).await?;
        match apply(state, Class::Automatic, "automatic", None).await {
            Ok(o) => tracing::info!(status = %o.status, "OS updates: automatic class"),
            Err(e) => tracing::warn!(error = %e, "OS updates: automatic class failed"),
        }
    }

    if window_due {
        let window_id = w.id.clone().unwrap_or_default();
        if pending.names(Class::Window).is_empty() {
            sqlx::query("UPDATE os_update_settings SET last_window_id = $1 WHERE id = 1").bind(&window_id).execute(&state.db).await?;
        } else {
            match apply(state, Class::Window, "window", None).await {
                Ok(o) if o.status == "waiting" => tracing::debug!(message = %o.message, "OS updates: the window waits"),
                Ok(o) => {
                    tracing::info!(status = %o.status, "OS updates: window class");
                    sqlx::query("UPDATE os_update_settings SET last_window_id = $1 WHERE id = 1").bind(&window_id).execute(&state.db).await?;
                }
                Err(e) => tracing::warn!(error = %e, "OS updates: window class failed"),
            }
        }
    }

    let row = load(&state.db).await?;
    // Reboot pending is tracked all day; a reboot only happens in the
    // window, after that window's updates.
    let window_done = w.open && row.last_window_id.as_deref() == w.id.as_deref();
    if (window_done || checked) && RUN_LOCK.try_lock().is_ok() {
        reboot_step(state, &row, &w).await?;
    }
    digest_step(state, &row).await?;
    Ok(())
}

// ── Page / MCP views ────────────────────────────────────────────────

/// Everything Server → OS Updates and `updates_status` show.
pub async fn status(state: &AppState) -> Result<Value, AppError> {
    let row = load(&state.db).await?;
    let check = row.check();
    let w = row.window();
    let running: Option<(i64, DateTime<Utc>, String)> = sqlx::query_as(
        "SELECT id, started_at, update_class FROM os_update_runs WHERE status = 'running' AND started_at > NOW() - INTERVAL '3 hours' ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await?;
    let last_applied: Option<RunRow> = sqlx::query_as(&format!(
        "SELECT {RUN_COLUMNS} FROM os_update_runs WHERE status IN ('applied', 'rolled_back', 'failed', 'rollback_failed') ORDER BY id DESC LIMIT 1"
    ))
    .fetch_optional(&state.db)
    .await?;
    let by_class = |class: Class| -> Vec<&Classified> {
        check.as_ref().map(|c| c.items.iter().filter(|i| i.class == class && !i.new_dependency).collect()).unwrap_or_default()
    };
    let jobs = busy(&state.db).await;
    Ok(json!({
        "settings": row.settings(),
        "server_time": Local::now().format("%Y-%m-%d %H:%M").to_string(),
        "timezone": server_reboot::server_timezone(),
        "last_check_at": row.last_check_at,
        "last_check_error": row.last_check_error,
        "pending": {
            "automatic": by_class(Class::Automatic),
            "window": by_class(Class::Window),
            "ask_first": by_class(Class::AskFirst),
            "new_dependencies": check.as_ref().map(|c| c.items.iter().filter(|i| i.new_dependency).map(|i| i.name.clone()).collect::<Vec<_>>()).unwrap_or_default(),
            "held_back": check.as_ref().map(|c| c.held_back.clone()).unwrap_or_default(),
            "removals_skipped": check.as_ref().map(|c| c.removals.clone()).unwrap_or_default(),
        },
        "kernel": {
            "running": check.as_ref().and_then(|c| c.running_kernel_version.clone()),
            "newest_installed": check.as_ref().and_then(|c| c.newest_kernel_version.clone()),
        },
        "reboot_pending": row.reboot_pending,
        "reboot_reason": row.reboot_reason,
        "reboot_pending_since": row.reboot_pending_since,
        "window": {
            "open": w.open,
            "start": w.start.format("%Y-%m-%d %H:%M").to_string(),
            "end": w.end.format("%Y-%m-%d %H:%M").to_string(),
            "done_for_this_window": w.open && row.last_window_id.as_deref() == w.id.as_deref(),
        },
        "running": running.map(|(id, at, class)| json!({ "id": id, "started_at": at, "class": class })),
        "busy": jobs,
        "last_applied": last_applied,
        "last_auto_run_at": row.last_auto_run_at,
        "last_digest_at": row.last_digest_at,
    }))
}

/// The history, newest first.
pub async fn runs(db: &PgPool, limit: i64) -> Result<Vec<RunRow>, AppError> {
    Ok(sqlx::query_as(&format!("SELECT {RUN_COLUMNS} FROM os_update_runs ORDER BY id DESC LIMIT $1")).bind(limit.clamp(1, 200)).fetch_all(db).await?)
}

/// One run with its checks and output.
pub async fn run_detail(db: &PgPool, id: i64) -> Result<Value, AppError> {
    let row: RunRow = sqlx::query_as(&format!("SELECT {RUN_COLUMNS} FROM os_update_runs WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)?;
    let (before, after, output): (Option<Value>, Option<Value>, Option<String>) =
        sqlx::query_as("SELECT before_check, after_check, output FROM os_update_runs WHERE id = $1").bind(id).fetch_one(db).await?;
    Ok(json!({ "run": row, "before_check": before, "after_check": after, "output": output }))
}

/// The settings now.
pub async fn settings(db: &PgPool) -> Result<Settings, AppError> {
    Ok(load(db).await?.settings())
}

/// Preview a settings change: (new settings, what changes).
pub async fn preview_settings(db: &PgPool, patch: &SettingsPatch) -> Result<(Settings, Vec<String>), AppError> {
    let cur = settings(db).await?;
    let new = policy::apply_patch(&cur, patch).map_err(AppError::Validation)?;
    let changes = policy::describe_changes(&cur, &new);
    Ok((new, changes))
}

/// Save a settings change.
pub async fn save_settings(
    db: &PgPool,
    by: Option<Uuid>,
    patch: &SettingsPatch,
    source: &str,
    ip: Option<&str>,
    ua: Option<&str>,
) -> Result<Settings, AppError> {
    let (new, changes) = preview_settings(db, patch).await?;
    sqlx::query(
        "UPDATE os_update_settings SET window_start = $1, window_minutes = $2, automatic_enabled = $3, window_enabled = $4, \
         ask_first_notify = $5, reboot_policy = $6, digest = $7, updated_at = NOW(), updated_by = $8 WHERE id = 1",
    )
    .bind(&new.window_start)
    .bind(i32::try_from(new.window_minutes).unwrap_or(120))
    .bind(new.automatic_enabled)
    .bind(new.window_enabled)
    .bind(new.ask_first_notify)
    .bind(new.reboot_policy.as_str())
    .bind(new.digest.as_str())
    .bind(by)
    .execute(db)
    .await?;
    audit::log_action(db, by, "os_updates_settings", Some("server"), None, Some(json!({ "changes": changes, "source": source })), ip, ua).await;
    Ok(new)
}

#[cfg(test)]
mod tests {
    /// Automatic runs wait for an upgrade and a
    /// web-server switch; backups only hold a window run.
    #[test]
    fn automatic_runs_wait_for_an_upgrade_and_a_switch() {
        assert!(super::blocks_automatic_run("upgrade") && super::blocks_automatic_run("web_server_switch"));
        assert!(!super::blocks_automatic_run("backup") && !super::blocks_automatic_run("compose_deploy"));
    }
    use super::*;

    #[test]
    fn domains_checked_must_look_like_domains() {
        assert!(valid_domain("example.com"));
        assert!(valid_domain("a-b.example.co.uk"));
        assert!(!valid_domain("localhost"));
        assert!(!valid_domain("-x.com"));
        assert!(!valid_domain("a.com:443:1.2.3.4"));
        assert!(!valid_domain("A.com"));
        assert!(!valid_domain("a.com/x"));
    }

    #[test]
    fn exit_code_comes_from_the_helper_line() {
        let o = Output { ok: false, code: Some(100), stdout: "x\nexit_code=0\n".into(), stderr: String::new() };
        assert_eq!(exit_code(&o), 0);
        let o = Output { ok: false, code: Some(100), stdout: "no line".into(), stderr: String::new() };
        assert_eq!(exit_code(&o), 100);
    }

    #[test]
    fn versions_match_with_or_without_arch() {
        let inst = vec![("libssl3t64:amd64".to_owned(), "3.0.13-0ubuntu3.5".to_owned()), ("libfoo1:i386".to_owned(), "1.0-2".to_owned())];
        assert_eq!(version_of(&inst, "libssl3t64").as_deref(), Some("3.0.13-0ubuntu3.5"));
        assert_eq!(version_of(&inst, "libfoo1:i386").as_deref(), Some("1.0-2"));
        assert_eq!(version_of(&inst, "nope"), None);
    }

    #[test]
    fn output_tail_keeps_the_end() {
        assert_eq!(tail("abc", 10), "abc");
        assert_eq!(tail("abcdef", 3), "…def");
        assert_eq!(tail("ééé", 3), "…é");
    }
}
