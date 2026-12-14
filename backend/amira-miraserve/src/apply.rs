//! From the model to a running web server, without ever leaving a broken file.
//!
//! MiraServe has one configuration file and no "check one site" mode: one bad
//! site block makes every later reload fail. So a change goes through these
//! steps ([`Applier::apply`]):
//!
//! 1. Render the whole file and check a candidate copy with
//!    `miraserve check --strict --fs --format json`.
//! 2. When it fails, find the guilty sites: an error names its `site`
//!    block by key path (`site[3].tls.cert`, MiraServe cdfc7bc and later) or,
//!    failing that, by line number; errors with neither are found by
//!    checking the server block with each site alone. Guilty sites are left
//!    out and reported; the rest goes on.
//! 3. Write the file atomically (temporary file + rename in the same folder),
//!    keeping the previous one as `<file>.prev`.
//! 4. `miraserve reload` — or a restart when the server is not running or a
//!    start-only setting changed (listeners, sandbox, with Landlock the set
//!    of paths). Since MiraServe c4654d3 the reload command runs the same
//!    filesystem checks as step 1 and waits for the server's answer, so its
//!    exit code is the result of the reload itself.
//! 5. When that fails, put the previous file back and say so. A reload
//!    MiraServe refuses with `restart required:` (a file it granted at start,
//!    such as `/etc/ca-certificates.conf`, was replaced by a package update)
//!    is not about the file: MiraServe is restarted ONCE with the new file;
//!    only when that fails does the previous file go back (one more restart).
//!
//! All commands are `argv` lists given by the panel (they differ between a
//! root-owned production box and an unprivileged test), run synchronously:
//! call from a blocking context.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::check::{self, CheckError, Issue};
use crate::model::{PanelPaths, ServerModel, SiteModel};
use crate::render::{self, RenderError};

/// The commands the applier runs.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Commands {
    /// `miraserve check --strict --fs --format json`; the file is appended.
    pub check: Vec<String>,
    /// `miraserve reload --pid-file <f> --config`; the file is appended.
    pub reload: Vec<String>,
    /// Restart (or start) the service. Empty: a restart is not possible and
    /// an apply that needs one fails.
    pub restart: Vec<String>,
    /// Exit 0 when the service runs. Empty: assumed running.
    pub is_active: Vec<String>,
}

/// A site that was left out of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteFailure {
    pub id: String,
    pub reasons: Vec<String>,
}

impl std::fmt::Display for SiteFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "site {}: {}", self.id, self.reasons.join("; "))
    }
}

/// How the new file was put into service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Same file as before and no reload asked for.
    Unchanged,
    Reloaded,
    Restarted,
    /// The reload was refused with `restart required:` ([`RESTART_REQUIRED`])
    /// and one restart put the new file into service.
    RestartedOnRequest,
}

/// A successful apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub action: Action,
    /// Sites left out, with the reason. The server runs without them.
    pub rejected: Vec<SiteFailure>,
    pub sites_written: usize,
    /// Accepted warnings that name a site which IS in the file — above all
    /// W023, "the document root is missing: the site answers 503".
    pub warnings: Vec<SiteFailure>,
}

/// A failed apply. In every case the file on disk is one that passed the
/// check: the previous one, or none.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("web server settings are not valid: {0}")]
    Server(String),
    #[error(transparent)]
    Check(#[from] CheckError),
    #[error("the web server configuration was refused: {}", .issues.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Whole { issues: Vec<Issue> },
    #[error("could not write the web server configuration: {0}")]
    Io(String),
    /// The server runs but never said it can be reloaded. The new file —
    /// it passed the check — stays on disk; nothing was put back, because
    /// the server never judged it. The next apply restarts the server.
    #[error("{0}. The new configuration is on disk and was not loaded yet; try again, or restart MiraServe")]
    NotReady(String),
    #[error("{}", activate_text(.message, *.restored))]
    Activate {
        message: String,
        /// The previous file is back on disk (and, after a failed restart,
        /// the service was started again with it).
        restored: bool,
        /// Best guess of the site the message is about.
        blamed: Option<String>,
        rejected: Vec<SiteFailure>,
    },
}

/// The start of [`ApplyError::Activate`]'s message when the service could
/// not be STARTED (a restart failed and it is not running): the file passed
/// `check`; it is not "refused" (systemd's start limit is not an answer
/// about the configuration).
pub const START_FAILED: &str = "the service could not be started: ";

fn activate_text(message: &str, restored: bool) -> String {
    let previous = if restored { "was put back" } else { "could not be put back" };
    if message.starts_with(RESTART_REQUIRED) {
        return format!("MiraServe asked for a restart to load the new configuration and the restart did not put it into service ({message}); the previous configuration {previous}");
    }
    match message.strip_prefix(START_FAILED) {
        Some(why) => format!("MiraServe could not be started or reloaded ({why}); the new configuration had passed `miraserve check` — this is the service, not the configuration. The previous configuration {previous}"),
        None => format!("MiraServe did not accept the new configuration ({message}); the previous configuration {previous}"),
    }
}

impl From<RenderError> for ApplyError {
    fn from(e: RenderError) -> Self {
        Self::Server(e.to_string())
    }
}

/// Writes, checks and activates the configuration file.
#[derive(Debug, Clone)]
pub struct Applier {
    /// The file MiraServe runs with. Its folder must be writable by the
    /// caller and readable by the user the check command runs as; candidates
    /// are written next to it (MiraServe's "document root must not contain
    /// the configuration folder" rule then sees the real folder).
    pub config_path: PathBuf,
    pub commands: Commands,
    /// Warning codes of `miraserve check --strict` that do not block
    /// (W003 while Landlock is off, W022 for Cloudflare ranges…).
    pub accepted_warnings: Vec<String>,
    /// Mode of the written files.
    pub file_mode: u32,
    /// File the candidates are written to before `check`. `None`: a new
    /// hidden name next to the configuration for every check. A panel gives
    /// ONE fixed path so its sudo rule can allow `check` on exactly that
    /// file and nothing else (the caller serialises its checks).
    pub candidate_path: Option<PathBuf>,
}

static SEQ: AtomicU64 = AtomicU64::new(0);

/// W015 "zero site blocks": expected when the server block is checked alone.
const NO_SITES_WARNING: &str = "W015";

/// Warnings that are always about ONE site, never about the server: W033
/// (MiraServe 0.1.8), a site's FastCGI socket the checking account cannot
/// read and write. Not accepted: the site it names is left out with the
/// reason, like a site error. Such a warning never fails the whole apply:
/// one that names no site (no key path, no line in a site block) does not
/// block at all, and the server block checked alone ignores it.
pub const PER_SITE_WARNINGS: &[&str] = &["W033"];

/// An issue about an address list: an E312–E321/W036 code, or a key path
/// inside a `deny-list` entry. Never blamed on a site.
#[must_use]
pub fn is_list_issue(issue: &Issue) -> bool {
    check::is_deny_list_code(&issue.code) || issue.path.as_deref().is_some_and(|p| p.contains("deny_list") || p.contains("deny-list"))
}

/// The configuration names address lists (a site's `deny-list` or the
/// server's `deny-list-exempt`).
fn names_lists(server: &ServerModel, sites: &[SiteModel]) -> bool {
    server.deny_list_exempt.is_some() || sites.iter().any(|s| !s.deny_lists.is_empty())
}

fn is_per_site_warning(issue: &Issue) -> bool {
    PER_SITE_WARNINGS.contains(&issue.code.as_str())
}

fn run(argv: &[String], extra: Option<&Path>) -> Result<(), String> {
    run_out(argv, extra).map(|_| ())
}

/// [`run`], with what the command printed on success.
fn run_out(argv: &[String], extra: Option<&Path>) -> Result<String, String> {
    let Some((program, args)) = argv.split_first() else {
        return Err("no command configured".to_owned());
    };
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null());
    if let Some(path) = extra {
        cmd.arg(path);
    }
    let out = cmd.output().map_err(|e| format!("{}: {e}", argv.join(" ")))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    // `reload --format json` (MiraServe 013bc91) may answer an error as JSON.
    if let Some(msg) = json_reload_error(&String::from_utf8_lossy(&out.stdout)) {
        return Err(msg);
    }
    let text = format!("{}{}", String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout));
    let text = text.trim();
    Err(if text.is_empty() { format!("{} exited with {}", argv.join(" "), out.status) } else { text.chars().take(800).collect() })
}

/// Sites MiraServe quarantined at the last reload (`reload --format json`,
/// MiraServe 013bc91: a site whose root is unsafe answers 503 and the rest
/// load). Read with [`take_quarantined`] and shown to the customer.
static QUARANTINED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// The quarantined sites of the last reload, as `site: reason` lines.
#[must_use]
pub fn take_quarantined() -> Vec<String> {
    QUARANTINED.lock().map(|mut q| std::mem::take(&mut *q)).unwrap_or_default()
}

/// What `reload --format json` said: `Some(true)` reloaded, `Some(false)`
/// refused, `None` not acknowledged in time (ask once more) — and the
/// quarantined sites and errors. Not JSON: `Err(())`.
fn json_reload(stdout: &str) -> Result<(Option<bool>, Vec<String>, Vec<String>), ()> {
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).map_err(|_| ())?;
    let obj = v.as_object().ok_or(())?;
    if !obj.contains_key("reloaded") && !obj.contains_key("outcome") {
        return Err(());
    }
    // MiraServe b774d34: `outcome` decides; `reloaded` is the older field.
    let reloaded = match obj.get("outcome").and_then(serde_json::Value::as_str) {
        Some("committed") => Some(true),
        Some("unknown") => None,
        Some(_) => Some(false), // refused, committed_running_config, dry_run_*
        None => obj.get("reloaded").and_then(serde_json::Value::as_bool),
    };
    let list = |k: &str| -> Vec<String> {
        obj.get(k).and_then(serde_json::Value::as_array).map(|a| a.iter().map(|e| match e {
            serde_json::Value::String(s) => s.clone(),
            other => {
                let site = other.get("site").and_then(serde_json::Value::as_str).unwrap_or("?");
                let code = other.get("code").and_then(serde_json::Value::as_str).unwrap_or("");
                let reason = other.get("reason").and_then(serde_json::Value::as_str).or_else(|| other.get("message").and_then(serde_json::Value::as_str)).unwrap_or("");
                format!("{site}: {code} {reason}").trim().to_owned()
            }
        }).collect()).unwrap_or_default()
    };
    Ok((reloaded, list("quarantined"), list("errors")))
}

/// What a reload could not change in the running server (MiraServe
/// 835329e: `restart_required` in `reload --format json`, "restart
/// required: …" in the text answer) — a listener, the sandbox …, compared
/// with the configuration the server started with and repeated on every
/// reload until a restart. Empty: nothing (or an older binary).
fn restart_required(stdout: &str) -> Vec<String> {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(stdout.trim()) {
        return v
            .get("restart_required")
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().map(|e| e.as_str().map_or_else(|| e.to_string(), str::to_owned)).collect())
            .unwrap_or_default();
    }
    stdout
        .lines()
        .filter_map(|l| l.trim().strip_prefix("restart required:"))
        .flat_map(|rest| rest.split(',').map(|x| x.trim().to_owned()))
        .filter(|x| !x.is_empty())
        .collect()
}

fn json_reload_error(stdout: &str) -> Option<String> {
    let (reloaded, _, errors) = json_reload(stdout).ok()?;
    let outcome = serde_json::from_str::<serde_json::Value>(stdout.trim()).ok().and_then(|v| v.get("outcome").and_then(serde_json::Value::as_str).map(str::to_owned));
    match (reloaded, outcome.as_deref()) {
        // The server runs its own file, not ours: never "applied".
        (_, Some("committed_running_config")) => Some(format!("MiraServe kept running a configuration that differs from the one written (committed_running_config): {}", errors.join("; "))),
        (Some(false), _) => Some(format!("{JSON_REFUSED} {}", errors.join("; "))),
        // Not acknowledged in time: worded as the text answer, so it is asked once more.
        (None, _) => Some("timed out after 20 s waiting for the server to report the reload; the signal was sent (outcome unknown)".to_owned()),
        _ => None,
    }
}

/// What a failed `miraserve reload` (MiraServe 17ec17b / e3ed56f) means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadFailure {
    /// "is still starting and cannot reload yet; no signal was sent": the
    /// server has not installed its signal handlers. Nothing happened.
    StillStarting,
    /// "timed out after 20 s waiting for the server to report the reload;
    /// the signal was sent": the result is unknown, not "not applied".
    Unknown,
    /// "PID file … is not locked by a running MiraServe server …; refusing
    /// to send SIGHUP": there is no server to ask right now. Right after a
    /// restart that is the moment between two processes (seen 30 times in
    /// 30 on a VM; a retry 35 ms later worked). Nothing was sent, and it
    /// says nothing about the file.
    NotRunning,
    /// "MiraServe PID … has not reported that it is ready to reload (status
    /// file '…'); no signal was sent, try again" (17ec17b; `reload` waited
    /// 30 s itself). Either the server is still starting, or it is a
    /// process of an OLDER MiraServe that will never write the status the
    /// new `reload` wants ([`predates`] tells which). Nothing was sent.
    NotReady,
    /// "the running server (PID …) was started by an older MiraServe and
    /// cannot be reloaded by this version; restart it … No signal was sent"
    /// (e3ed56f): the binary was replaced under a running server.
    OlderServer,
    /// "reload failed: restart required: …": the server cannot take this
    /// reload until it is restarted (MiraServe 0.1.8/0.1.9: a file it
    /// granted at start, such as `/etc/ca-certificates.conf` or
    /// `/etc/hosts`, was replaced). The file passed `check`; it was not
    /// judged bad.
    RestartRequired,
    /// The server answered: it refused the file.
    Refused,
}

/// Whether a reload error is MiraServe's `restart required:` refusal: the
/// text starts with it, after at most `error: ` and `MiraServe PID <n>
/// reload failed: ` (the text answer) or this crate's `MiraServe refused the
/// reload: ` (the JSON answer's `errors`). Anywhere else in a message — a
/// path or a host name — it does not count.
#[must_use]
pub fn asks_for_restart(message: &str) -> bool {
    let m = message.trim_start();
    let m = m.strip_prefix(JSON_REFUSED).map_or(m, str::trim_start);
    let m = m.strip_prefix("error:").map_or(m, str::trim_start);
    let m = match m.strip_prefix("MiraServe PID ") {
        Some(rest) => {
            let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
            match rest[digits..].strip_prefix(" reload failed: ") {
                Some(after) if digits > 0 => after,
                _ => return false,
            }
        }
        None => m,
    };
    m.starts_with("restart required:")
}

/// The start of a refused reload's error made from the JSON answer.
const JSON_REFUSED: &str = "MiraServe refused the reload:";

/// Which failure a message of `miraserve reload` is.
#[must_use]
pub fn reload_failure(message: &str) -> ReloadFailure {
    if asks_for_restart(message) {
        ReloadFailure::RestartRequired
    } else if message.contains("was started by an older MiraServe") {
        ReloadFailure::OlderServer
    } else if message.contains("has not reported that it is ready to reload") {
        ReloadFailure::NotReady
    } else if message.contains("is still starting") && message.contains("no signal was sent") {
        ReloadFailure::StillStarting
    } else if message.contains("timed out") && message.contains("waiting for") {
        ReloadFailure::Unknown
    } else if message.contains("is not locked by a running MiraServe server") || message.contains("refusing to send SIGHUP") {
        ReloadFailure::NotRunning
    } else {
        ReloadFailure::Refused
    }
}

/// How long a server that is still starting is waited for, in all.
const STARTING_BUDGET: std::time::Duration = std::time::Duration::from_secs(40);
const STARTING_PAUSE: std::time::Duration = std::time::Duration::from_millis(1500);
/// How long a server that is between two processes is waited for.
const NOT_RUNNING_BUDGET: std::time::Duration = std::time::Duration::from_secs(8);
const NOT_RUNNING_PAUSE: std::time::Duration = std::time::Duration::from_millis(200);

/// The text of [`reload`]'s error when no server took the PID file in time.
/// Callers must not read it as "the file was refused".
pub const NOT_RUNNING: &str = "MiraServe is not running (nothing holds its PID file); the configuration was not judged";

/// The text of [`reload`]'s error when the running server is a process of
/// an older MiraServe than the binary on disk: it has to be restarted, the
/// file was not judged. Callers must not read it as "the file was refused".
pub const RESTART_NEEDED: &str = "MiraServe has to be restarted (the running server is older than the installed binary); the configuration was not judged";

/// The start of [`reload`]'s error when MiraServe refused the reload with
/// `restart required:` (the server's own text follows). The file passed
/// `check`; [`Applier::apply`] restarts once with it.
pub const RESTART_REQUIRED: &str = "MiraServe refused the reload until it is restarted; the configuration passed the check";

/// The text of [`reload`]'s error when the server never said it is ready.
pub const NOT_READY: &str = "MiraServe did not report that it is ready to reload; the configuration was not judged";

/// Whether the running server is another program file than the binary on
/// disk, or was started before that binary was written.
///
/// `running` / `installed`: device and inode of the file the process runs
/// (`/proc/<pid>/exe`, readable only for the same user or root) and of the
/// binary. `started` / `written`: when the process started and when the
/// binary was last written. The file identity decides when both are known;
/// otherwise the times; with neither known the answer is "no".
#[must_use]
pub fn predates(running: Option<(u64, u64)>, installed: Option<(u64, u64)>, started: Option<std::time::SystemTime>, written: Option<std::time::SystemTime>) -> bool {
    match (running, installed, started, written) {
        (Some(r), Some(i), _, _) => r != i,
        (_, _, Some(s), Some(w)) => s < w,
        _ => false,
    }
}

/// When process `pid` started (`/proc/<pid>/stat` field 22, in clock ticks
/// since boot — 100 per second on Linux — plus the boot time of `/proc/stat`).
fn process_start(pid: u32) -> Option<std::time::SystemTime> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may hold spaces: count after it.
    let after = stat.rsplit_once(')')?.1;
    let ticks: u64 = after.split_whitespace().nth(19)?.parse().ok()?;
    let boot: u64 = fs::read_to_string("/proc/stat").ok()?.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()?;
    Some(std::time::UNIX_EPOCH + std::time::Duration::from_millis(boot * 1000 + ticks * 10))
}

/// [`predates`] for the server a reload command talks to: the PID file is
/// the value after `--pid-file`, the binary the word before `reload`.
fn server_predates_binary(reload_argv: &[String]) -> bool {
    let pid_file = reload_argv.iter().position(|a| a == "--pid-file").and_then(|i| reload_argv.get(i + 1));
    let binary = reload_argv.iter().position(|a| a == "reload").and_then(|i| i.checked_sub(1)).and_then(|i| reload_argv.get(i));
    let (Some(pid_file), Some(binary)) = (pid_file, binary) else { return false };
    let Some(pid) = fs::read_to_string(pid_file).ok().and_then(|t| t.trim().parse::<u32>().ok()) else { return false };
    let id = |p: &str| fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    let written = fs::metadata(binary).ok().and_then(|m| m.modified().ok());
    predates(id(&format!("/proc/{pid}/exe")), id(binary), process_start(pid), written)
}

/// `miraserve reload` — the only way a running MiraServe is told to read
/// its file again (never a raw SIGHUP: before the handlers are installed
/// that signal ends the process).
///
/// - "still starting": nothing was sent; wait a moment and ask again, for
///   at most [`STARTING_BUDGET`].
/// - timeout: the signal was sent and the result is unknown. Ask once more
///   (the same file twice is harmless); only that second answer decides.
/// - "PID file … is not locked": no process holds the PID file — after a
///   restart, the new one has not taken it yet. Ask again for a few
///   seconds; then the error says that the server is not running, never
///   that it refused the file.
/// - "started by an older MiraServe" (e3ed56f): the binary was replaced
///   under a running server. [`RESTART_NEEDED`]; the caller restarts.
/// - "restart required:" as the reason of a refused reload:
///   [`RESTART_REQUIRED`]; [`Applier::apply`] restarts once.
/// - "has not reported that it is ready to reload" (17ec17b; `reload`
///   waited 30 s itself): [`RESTART_NEEDED`] when the running process
///   predates the binary, otherwise asked once more and then [`NOT_READY`].
/// - anything else is the server's answer.
fn reload(argv: &[String], config: &Path) -> Result<(), String> {
    reload_with(argv, config, STARTING_PAUSE, NOT_RUNNING_BUDGET, NOT_RUNNING_PAUSE, &|| server_predates_binary(argv))
}

fn reload_with(
    argv: &[String],
    config: &Path,
    starting_pause: std::time::Duration,
    not_running_budget: std::time::Duration,
    not_running_pause: std::time::Duration,
    older_server: &dyn Fn() -> bool,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    let mut asked_again_after_timeout = false;
    let mut asked_again_when_not_ready = false;
    let mut not_running_since: Option<std::time::Instant> = None;
    loop {
        let message = match run_out(argv, Some(config)) {
            Ok(stdout) => match json_reload(&stdout) {
                // Not acknowledged in time: as "timed out" — asked once more.
                Ok((None, _, _)) if !asked_again_after_timeout => {
                    asked_again_after_timeout = true;
                    continue;
                }
                Ok((None, _, _)) => return Err("MiraServe did not acknowledge the reload in time (asked twice)".to_owned()),
                Ok((Some(false), _, errors)) => {
                    let message = format!("{JSON_REFUSED} {}", errors.join("; "));
                    if asks_for_restart(&message) {
                        return Err(format!("{RESTART_REQUIRED}: {message}"));
                    }
                    return Err(message);
                }
                Ok((Some(true), quarantined, _)) => {
                    if let Ok(mut q) = QUARANTINED.lock() {
                        *q = quarantined;
                    }
                    // A setting only a restart takes is a restart, now.
                    let pending = restart_required(&stdout);
                    if !pending.is_empty() {
                        return Err(format!("{RESTART_NEEDED}: restart required: {}", pending.join(", ")));
                    }
                    return Ok(());
                }
                Err(()) => {
                    let pending = restart_required(&stdout);
                    if !pending.is_empty() {
                        return Err(format!("{RESTART_NEEDED}: restart required: {}", pending.join(", ")));
                    }
                    return Ok(());
                }
            },
            Err(message) => message,
        };
        match reload_failure(&message) {
            ReloadFailure::StillStarting if started.elapsed() < STARTING_BUDGET => std::thread::sleep(starting_pause),
            ReloadFailure::Unknown if !asked_again_after_timeout => asked_again_after_timeout = true,
            ReloadFailure::OlderServer => return Err(format!("{RESTART_NEEDED}: {message}")),
            ReloadFailure::RestartRequired => return Err(format!("{RESTART_REQUIRED}: {message}")),
            ReloadFailure::NotReady => {
                if older_server() {
                    return Err(format!("{RESTART_NEEDED}: {message}"));
                }
                if asked_again_when_not_ready {
                    return Err(format!("{NOT_READY}: {message}"));
                }
                asked_again_when_not_ready = true;
            }
            ReloadFailure::NotRunning => {
                let since = *not_running_since.get_or_insert_with(std::time::Instant::now);
                if since.elapsed() >= not_running_budget {
                    return Err(format!("{NOT_RUNNING}: {message}"));
                }
                std::thread::sleep(not_running_pause);
            }
            _ => return Err(message),
        }
    }
}

impl Applier {
    fn dir(&self) -> &Path {
        self.config_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
    }

    fn sibling(&self, suffix: &str) -> PathBuf {
        let mut name = self.config_path.file_name().unwrap_or_default().to_os_string();
        name.push(suffix);
        self.dir().join(name)
    }

    /// Previous good file, kept for a manual roll back.
    #[must_use]
    pub fn prev_path(&self) -> PathBuf {
        self.sibling(".prev")
    }

    fn state_path(&self) -> PathBuf {
        self.sibling(".state")
    }

    fn write_atomic(&self, dest: &Path, text: &str) -> Result<(), ApplyError> {
        let tmp = self.dir().join(format!(".amira-new-{}-{}.kdl", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let res = (|| {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(self.file_mode).open(&tmp)?;
            // The mode exactly, whatever the caller's umask (under umask 077
            // MiraServe's user could not read the file otherwise).
            f.set_permissions(fs::Permissions::from_mode(self.file_mode))?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            fs::rename(&tmp, dest)?;
            // The rename is durable once the folder is synced.
            if let Ok(d) = fs::File::open(self.dir()) {
                let _ = d.sync_all();
            }
            Ok::<(), std::io::Error>(())
        })();
        res.map_err(|e| {
            let _ = fs::remove_file(&tmp);
            ApplyError::Io(format!("{}: {e}", dest.display()))
        })
    }

    /// Check `text` as a candidate file next to the real one.
    fn check_text(&self, text: &str) -> Result<check::Report, ApplyError> {
        let candidate = match &self.candidate_path {
            Some(fixed) => {
                // A leftover of a crashed check; `create_new` below never
                // writes through something that is already there.
                let _ = fs::remove_file(fixed);
                fixed.clone()
            }
            None => self.dir().join(format!(".amira-candidate-{}-{}.kdl", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed))),
        };
        let written = (|| {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(self.file_mode).open(&candidate)?;
            f.set_permissions(fs::Permissions::from_mode(self.file_mode))?;
            f.write_all(text.as_bytes())?;
            f.sync_all()
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&candidate);
            return Err(ApplyError::Io(format!("{}: {e}", candidate.display())));
        }
        let report = check::run_check(&self.commands.check, &candidate);
        let _ = fs::remove_file(&candidate);
        Ok(report?)
    }

    fn blocking(&self, report: &check::Report) -> Vec<Issue> {
        report.blocking(&self.accepted_warnings)
    }

    /// Problems of the server block on its own.
    fn server_issues(&self, server_text: &str) -> Result<Vec<Issue>, ApplyError> {
        let report = self.check_text(server_text)?;
        Ok(self.blocking(&report).into_iter().filter(|i| i.code != NO_SITES_WARNING && !is_per_site_warning(i)).collect())
    }

    /// Check one site block together with the server block, the way a panel
    /// must before it adds a site. `Ok(())`: the block is safe to add.
    pub fn check_site(&self, server: &ServerModel, site: &SiteModel, panel: &PanelPaths) -> Result<Result<(), SiteFailure>, ApplyError> {
        let server_text = render::render_server(server, render::effective_body_limit(server, std::slice::from_ref(site)))?;
        let block = match render::render_site(site, panel) {
            Ok(b) => b,
            Err(e) => return Ok(Err(SiteFailure { id: site.id.clone(), reasons: vec![e.to_string()] })),
        };
        let server_issues = self.server_issues(&server_text)?;
        if !server_issues.is_empty() {
            return Err(ApplyError::Whole { issues: server_issues });
        }
        let report = self.check_text(&format!("{server_text}\n{block}"))?;
        let issues = self.blocking(&report);
        // An address list problem is not this site's: the whole is refused.
        if issues.iter().any(is_list_issue) {
            return Err(ApplyError::Whole { issues: issues.into_iter().filter(is_list_issue).collect() });
        }
        if issues.is_empty() {
            Ok(Ok(()))
        } else {
            Ok(Err(SiteFailure { id: site.id.clone(), reasons: issues.iter().map(ToString::to_string).collect() }))
        }
    }

    /// Render, check and split the sites into good and rejected. Returns the
    /// text of a file that passes the check.
    fn validated(&self, server: &ServerModel, sites: &[SiteModel], panel: &PanelPaths) -> Result<Validated, ApplyError> {
        let mut rejected: Vec<SiteFailure> = Vec::new();
        // One site per id: the first wins.
        let mut good: Vec<SiteModel> = Vec::with_capacity(sites.len());
        for site in sites {
            if good.iter().any(|g| g.id == site.id) {
                rejected.push(SiteFailure { id: site.id.clone(), reasons: vec!["another site has the same id".to_owned()] });
            } else {
                good.push(site.clone());
            }
        }

        // Two rounds are enough: round one removes the guilty sites, round
        // two confirms the rest. A file that still fails is a server problem.
        for round in 0..3 {
            let rendered = render::render_config(server, &good, panel)?;
            for s in &rendered.skipped {
                rejected.push(SiteFailure { id: s.id.clone(), reasons: vec![s.reason.clone()] });
            }
            good.retain(|s| !rendered.skipped.iter().any(|k| k.id == s.id));

            let report = self.check_text(&rendered.text)?;
            // A per-site warning that names no site cannot leave a site out:
            // it does not block (PER_SITE_WARNINGS).
            let issues: Vec<Issue> = self.blocking(&report).into_iter().filter(|i| !is_per_site_warning(i) || site_of(&rendered, i).is_some()).collect();
            if issues.is_empty() {
                let mut warnings: Vec<SiteFailure> = Vec::new();
                for w in &report.warnings {
                    let Some(id) = site_of(&rendered, w) else { continue };
                    match warnings.iter_mut().find(|g| g.id == id) {
                        Some(g) => g.reasons.push(w.to_string()),
                        None => warnings.push(SiteFailure { id: id.to_owned(), reasons: vec![w.to_string()] }),
                    }
                }
                return Ok(Validated { text: rendered.text, rejected, sites_written: rendered.spans.len(), warnings });
            }
            // An address list MiraServe refuses is never a site's fault:
            // the whole apply is refused (the running configuration and its
            // lists stay), never a site left out for it.
            if issues.iter().any(is_list_issue) {
                return Err(ApplyError::Whole { issues: issues.into_iter().filter(is_list_issue).collect() });
            }
            if round == 2 {
                return Err(ApplyError::Whole { issues });
            }

            // Errors with a key path or a line number name their site directly.
            let mut guilty: Vec<SiteFailure> = Vec::new();
            let mut unplaced: Vec<Issue> = Vec::new();
            for issue in issues {
                match site_of(&rendered, &issue) {
                    Some(id) => match guilty.iter_mut().find(|g| g.id == id) {
                        Some(g) => g.reasons.push(issue.to_string()),
                        None => guilty.push(SiteFailure { id: id.to_owned(), reasons: vec![issue.to_string()] }),
                    },
                    None => unplaced.push(issue),
                }
            }

            // The rest: is it the server block, or a site (before MiraServe
            // cdfc7bc filesystem errors had neither path nor line)? Check
            // the server alone, then each site alone.
            if !unplaced.is_empty() {
                let body_limit = render::effective_body_limit(server, &good);
                let server_text = render::render_server(server, body_limit)?;
                let server_issues = self.server_issues(&server_text)?;
                if !server_issues.is_empty() {
                    return Err(ApplyError::Whole { issues: server_issues });
                }
                let mut found = false;
                for site in &good {
                    if guilty.iter().any(|g| g.id == site.id) {
                        continue;
                    }
                    let Some(span) = rendered.spans.iter().find(|sp| sp.id == site.id) else { continue };
                    let block: String = rendered.text.lines().skip(span.first_line - 1).take(span.last_line + 1 - span.first_line).collect::<Vec<_>>().join("\n");
                    let report = self.check_text(&format!("{server_text}\n{block}\n"))?;
                    let issues = self.blocking(&report);
                    if !issues.is_empty() {
                        found = true;
                        guilty.push(SiteFailure { id: site.id.clone(), reasons: issues.iter().map(ToString::to_string).collect() });
                    }
                }
                if !found && guilty.is_empty() {
                    // Every site passes alone: the problem is between sites
                    // or in something this crate does not know about.
                    return Err(ApplyError::Whole { issues: unplaced });
                }
            }

            good.retain(|s| !guilty.iter().any(|g| g.id == s.id));
            rejected.extend(guilty);
        }
        unreachable!("the loop returns in its last round")
    }

    /// Render and check without writing or reloading: the sites MiraServe
    /// would refuse. `Err` when the server block itself is refused.
    pub fn dry_run(&self, server: &ServerModel, sites: &[SiteModel], panel: &PanelPaths) -> Result<Vec<SiteFailure>, ApplyError> {
        self.validated(server, sites, panel).map(|v| v.rejected)
    }

    /// Render, check and WRITE the file (previous one kept as `.prev`) without
    /// reloading or starting anything: for a switch from another web server,
    /// where the caller starts MiraServe itself once the ports are free.
    pub fn write(&self, server: &ServerModel, sites: &[SiteModel], panel: &PanelPaths) -> Result<Outcome, ApplyError> {
        let Validated { text, rejected, sites_written, warnings } = self.validated(server, sites, panel)?;
        let previous = fs::read_to_string(&self.config_path).ok();
        if previous.as_deref() != Some(text.as_str()) {
            if let Some(prev) = &previous {
                self.write_atomic(&self.prev_path(), prev)?;
            }
            self.write_atomic(&self.config_path, &text)?;
        }
        let kept: Vec<SiteModel> = sites.iter().filter(|s| !rejected.iter().any(|r| r.id == s.id)).cloned().collect();
        // The fingerprint says what the RUNNING server started with. Only a
        // server that is not running will start with this file; a running
        // one keeps its own, so the next activation compares against that
        // and restarts when a listener or the sandbox changed.
        if !self.is_active() {
            let _ = self.write_atomic(&self.state_path(), &self.fingerprint(server, &kept, panel));
        }
        Ok(Outcome { action: Action::Unchanged, rejected, sites_written, warnings })
    }

    fn is_active(&self) -> bool {
        self.commands.is_active.is_empty() || run(&self.commands.is_active, None).is_ok()
    }

    /// Restart the service. MiraServe 149324c (dc927f7) and later exit
    /// non-zero when they stop with access-log lines they could not write
    /// ("… not written; they are lost"); a restart command may then answer
    /// with an error although the new process runs. That is said in the
    /// server's own log and journal; here it counts as a restart when the
    /// service is active afterwards (it never blocks an apply or a roll back).
    fn restart(&self) -> Result<(), String> {
        match run(&self.commands.restart, None) {
            Ok(()) => Ok(()),
            Err(e) if !self.commands.is_active.is_empty() && self.is_active() => {
                eprintln!("miraserve: the restart command answered an error, but the service runs: {e}");
                Ok(())
            }
            Err(e) => Err(format!("{START_FAILED}{e}")),
        }
    }

    /// What a running MiraServe cannot take by reload. Besides the server's
    /// start-only settings and the Landlock paths: WHICH folder the
    /// configuration is in. MiraServe's sandbox holds the folder it started
    /// with; when that folder is replaced (deleted and restored — its files
    /// are meant to be replaced by rename, never the folder), a reload
    /// fails until a restart. The fingerprint is kept in a file inside the
    /// folder, so a restored or missing one differs as well.
    fn fingerprint(&self, server: &ServerModel, sites: &[SiteModel], panel: &PanelPaths) -> String {
        use std::os::unix::fs::MetadataExt;
        let mut fp = server.restart_fingerprint();
        if server.sandbox.landlock {
            fp.push_str(";paths=");
            fp.push_str(&render::landlock_paths(server, sites, panel).join(","));
        }
        if let Ok(meta) = fs::metadata(self.dir()) {
            fp.push_str(&format!(";dir={}:{}", meta.dev(), meta.ino()));
        }
        fp
    }

    /// One activation attempt: put `text` on disk, then restart (server not
    /// running, or a start-only setting differs) or reload. `on_request`: a
    /// reload refused with `restart required:` is followed by ONE restart
    /// with this file, confirmed by a reload of it (the server answers);
    /// otherwise (the site hunt) that refusal is returned as it is.
    fn activate(&self, server: &ServerModel, kept: &[SiteModel], panel: &PanelPaths, text: &str, on_request: bool) -> Result<Action, String> {
        let fingerprint = self.fingerprint(server, kept, panel);
        let stored = fs::read_to_string(self.state_path()).ok();
        let needs_restart = !self.is_active() || stored.as_deref().map(str::trim) != Some(fingerprint.as_str());
        if fs::read_to_string(&self.config_path).ok().as_deref() != Some(text) {
            self.write_atomic(&self.config_path, text).map_err(|e| e.to_string())?;
        }
        if needs_restart {
            if self.commands.restart.is_empty() {
                return Err("this change needs a restart of MiraServe and no restart command is configured".to_owned());
            }
            self.restart()?;
        } else if let Err(message) = reload(&self.commands.reload, &self.config_path) {
            if on_request && message.starts_with(RESTART_REQUIRED) && !self.commands.restart.is_empty() {
                eprintln!("miraserve: {message}; restarting MiraServe once with the new configuration");
                // `systemctl restart` returns once the process is forked: a
                // reload of the same file is the proof that the new server
                // runs and took it. Never a second restart here.
                if let Err(e) = self.restart().and_then(|()| reload(&self.commands.reload, &self.config_path)) {
                    return Err(format!("{message}; MiraServe was restarted once with the new configuration and does not run it: {e}"));
                }
                let _ = self.write_atomic(&self.state_path(), &fingerprint);
                return Ok(Action::RestartedOnRequest);
            }
            // No server took the PID file within the wait: it is down, the
            // file was never judged. Start it with the file — that is not
            // "the server refused the file", and nothing is rolled back.
            // The same for a server of an older MiraServe than the binary
            // on disk: only a restart makes it reloadable again.
            if !(message.starts_with(NOT_RUNNING) || message.starts_with(RESTART_NEEDED)) || self.commands.restart.is_empty() {
                return Err(message);
            }
            self.restart()?;
            let _ = self.write_atomic(&self.state_path(), &fingerprint);
            return Ok(Action::Restarted);
        }
        let _ = self.write_atomic(&self.state_path(), &fingerprint);
        Ok(if needs_restart { Action::Restarted } else { Action::Reloaded })
    }

    /// MiraServe refused (at reload or at start) a file its own `check`
    /// accepted. Find the sites it cannot load and bring the server up with
    /// all the others: first the server block alone — if even that fails the
    /// sites are not the problem — then the sites back in halves, splitting a
    /// half that fails until single sites are left. A failed reload leaves the
    /// running configuration in place; a failed start is followed at once by
    /// the next attempt, so the server is never left down while a working
    /// subset exists.
    fn isolate(&self, server: &ServerModel, kept: &[SiteModel], panel: &PanelPaths) -> Option<(Vec<SiteModel>, Vec<SiteFailure>, Action)> {
        const MAX_ATTEMPTS: usize = 48;
        let attempt = |sites: &[SiteModel]| -> Result<Action, String> {
            let text = render::render_config(server, sites, panel).map_err(|e| e.to_string())?.text;
            self.activate(server, sites, panel, &text, false)
        };
        let mut last_action = attempt(&[]).ok()?;
        let mut good: Vec<SiteModel> = Vec::new();
        let mut bad: Vec<SiteFailure> = Vec::new();
        let mut queue: Vec<Vec<SiteModel>> = vec![kept.to_vec()];
        let mut attempts = 0;
        while let Some(group) = queue.pop() {
            if group.is_empty() {
                continue;
            }
            attempts += 1;
            if attempts > MAX_ATTEMPTS {
                return None;
            }
            // The original order, so the file stays deterministic.
            let candidate: Vec<SiteModel> = kept.iter().filter(|s| good.iter().chain(&group).any(|c| c.id == s.id)).cloned().collect();
            match attempt(&candidate) {
                Ok(action) => {
                    good = candidate;
                    last_action = action;
                }
                // Not about a site: the hunt cannot help (and must not
                // restart again).
                Err(message) if message.starts_with(RESTART_REQUIRED) => return None,
                Err(message) if group.len() == 1 => {
                    bad.push(SiteFailure { id: group[0].id.clone(), reasons: vec![format!("MiraServe could not load the site: {message}")] });
                }
                Err(_) => {
                    let mid = group.len() / 2;
                    queue.push(group[mid..].to_vec());
                    queue.push(group[..mid].to_vec());
                }
            }
        }
        if bad.is_empty() {
            // Every site loads on its own and the whole does not: not
            // something leaving a site out can fix.
            return None;
        }
        // The last attempt may have been a failed one: what runs and what is
        // on disk must be the good set.
        let text = render::render_config(server, &good, panel).ok()?.text;
        if fs::read_to_string(&self.config_path).ok().as_deref() != Some(text.as_str()) || !self.is_active() {
            last_action = self.activate(server, &good, panel, &text, false).ok()?;
        }
        Some((good, bad, last_action))
    }

    /// Put `sites` into service. `force_reload`: reload even when the file
    /// did not change (MiraServe reads certificate files again on reload).
    pub fn apply(&self, server: &ServerModel, sites: &[SiteModel], panel: &PanelPaths, force_reload: bool) -> Result<Outcome, ApplyError> {
        let Validated { text, mut rejected, sites_written, warnings } = self.validated(server, sites, panel)?;

        let kept: Vec<SiteModel> = sites.iter().filter(|s| !rejected.iter().any(|r| r.id == s.id)).cloned().collect();
        let fingerprint = self.fingerprint(server, &kept, panel);
        let previous = fs::read_to_string(&self.config_path).ok();
        let stored = fs::read_to_string(self.state_path()).ok();
        let needs_restart = !self.is_active() || stored.as_deref().map(str::trim) != Some(fingerprint.as_str());
        let changed = previous.as_deref() != Some(text.as_str());

        if !changed && !needs_restart && !force_reload {
            return Ok(Outcome { action: Action::Unchanged, rejected, sites_written, warnings });
        }
        if changed {
            if let Some(prev) = &previous {
                self.write_atomic(&self.prev_path(), prev)?;
            }
        }

        let message = match self.activate(server, &kept, panel, &text, true) {
            Ok(action) => return Ok(Outcome { action, rejected, sites_written, warnings }),
            Err(message) => message,
        };
        if message.starts_with(NOT_READY) {
            // Not an answer about the file: no hunt for a bad site. The file
            // that was there goes back: the caller
            // undoes the change in its records, and a later start must not
            // bring up the change that was reported as failed. Without the
            // state file the next apply restarts.
            if changed {
                if let Some(prev) = &previous {
                    let _ = self.write_atomic(&self.config_path, prev);
                }
            }
            let _ = fs::remove_file(self.state_path());
            return Err(ApplyError::NotReady(message));
        }
        // A `restart required:` refusal is not about a site: no hunt (it
        // would restart again and again); the one restart was tried.
        // Nor when the configuration names address lists, or the refusal is
        // about one: a list problem is no site's, and leaving sites out
        // would only take their lists away with them.
        let isolated = if message.starts_with(RESTART_REQUIRED) || names_lists(server, &kept) || check::deny_list_code_in(&message).is_some() { None } else { self.isolate(server, &kept, panel) };
        if let Some((good, bad, action)) = isolated {
            rejected.extend(bad);
            let warnings = warnings.into_iter().filter(|w| good.iter().any(|g| g.id == w.id)).collect();
            return Ok(Outcome { action, rejected, sites_written: good.len(), warnings });
        }

        // Nothing could be isolated: back to the file that was serving.
        let mut restored = match &previous {
            Some(prev) => self.write_atomic(&self.config_path, prev).is_ok(),
            // No file before: leave none rather than one the server refused.
            None => fs::remove_file(&self.config_path).is_ok() || !self.config_path.exists(),
        };
        // isolate() may have activated a part of the new configuration on
        // its way: the server is made to run the restored file — reloaded
        // when it runs, restarted when it does not — and `restored` says
        // whether that worked.
        if restored && previous.is_some() {
            restored = if self.is_active() {
                match reload(&self.commands.reload, &self.config_path) {
                    Ok(()) => true,
                    Err(m) if (m.starts_with(NOT_RUNNING) || m.starts_with(RESTART_NEEDED) || m.starts_with(RESTART_REQUIRED)) && !self.commands.restart.is_empty() => self.restart().is_ok(),
                    // The server was restarted on request with the new
                    // file and may still run it: whatever this reload
                    // answered, only a restart makes it run the restored
                    // file. (The second and last restart of this apply.)
                    Err(_) if message.starts_with(RESTART_REQUIRED) && !self.commands.restart.is_empty() => self.restart().is_ok(),
                    Err(_) => false,
                }
            } else {
                !self.commands.restart.is_empty() && self.restart().is_ok()
            };
            // What runs is the restored file; the state of the last
            // activation may describe a partial one: the next apply decides
            // afresh.
            let _ = fs::remove_file(self.state_path());
        }
        let blamed = blame(&message, &kept);
        Err(ApplyError::Activate { message, restored, blamed, rejected })
    }
}

/// A file that passed the check, and what was learnt on the way.
struct Validated {
    text: String,
    rejected: Vec<SiteFailure>,
    sites_written: usize,
    warnings: Vec<SiteFailure>,
}

/// The site an issue of `miraserve check` is about: by key path
/// (`site[3].root`), else by line number.
fn site_of<'a>(rendered: &'a render::Rendered, issue: &Issue) -> Option<&'a str> {
    issue.site_index().and_then(|i| rendered.site_at_block(i)).or_else(|| issue.location.and_then(|l| rendered.site_at_line(l.line)))
}

/// The site a MiraServe message is most likely about: the one whose
/// hostname, document root or socket appears in it.
#[must_use]
pub fn blame(message: &str, sites: &[SiteModel]) -> Option<String> {
    use crate::model::SiteKind;
    let quoted = |needle: &str| message.contains(&format!("'{needle}'")) || message.contains(&format!("\"{needle}\""));
    sites
        .iter()
        .find(|s| {
            s.hosts.iter().any(|h| quoted(h))
                || match &s.kind {
                    SiteKind::Static { root, .. } => message.contains(root.as_str()),
                    SiteKind::Php { root, fpm_socket, .. } => message.contains(root.as_str()) || message.contains(fpm_socket.as_str()),
                    SiteKind::ReverseProxy { .. } | SiteKind::LoadBalancer { .. } => false,
                }
                || s.tls.as_ref().is_some_and(|t| message.contains(t.cert.as_str()) || message.contains(t.key.as_str()))
        })
        .map(|s| s.id.clone())
}

#[cfg(test)]
mod json_reload_tests {
    use super::*;

    #[test]
    fn the_json_answer_of_a_reload_is_read() {
        assert_eq!(json_reload("OK: reloaded").map(|r| r.0), Err(()));
        let (r, q, e) = json_reload(r#"{"reloaded":true,"dry_run":false,"quarantined":[{"site":"a.example","index":3,"code":"E330","reason":"root leaves owner-dir"}],"warnings":[],"errors":[]}"#).unwrap();
        assert_eq!(r, Some(true));
        assert_eq!(q, vec!["a.example: E330 root leaves owner-dir".to_owned()]);
        assert!(e.is_empty());
        assert_eq!(json_reload(r#"{"reloaded":null,"quarantined":[],"errors":[]}"#).unwrap().0, None);
        assert_eq!(json_reload_error(r#"{"reloaded":false,"errors":["E301 cert missing"]}"#).as_deref(), Some("MiraServe refused the reload: E301 cert missing"));
        // 835329e: what only a restart applies.
        assert_eq!(restart_required(r#"{"outcome":"committed","restart_required":["server.listen","server.sandbox"]}"#), ["server.listen", "server.sandbox"]);
        assert!(restart_required(r#"{"outcome":"committed","restart_required":[]}"#).is_empty());
        assert!(restart_required(r#"{"outcome":"committed"}"#).is_empty());
        assert_eq!(restart_required("reloaded\nrestart required: server.listen, server.user\n"), ["server.listen", "server.user"]);
        assert!(restart_required("reloaded\n").is_empty());
        // b774d34: `outcome` decides.
        assert_eq!(json_reload(r#"{"outcome":"committed","quarantined":[]}"#).unwrap().0, Some(true));
        assert_eq!(json_reload(r#"{"outcome":"unknown"}"#).unwrap().0, None);
        assert!(json_reload_error(r#"{"outcome":"committed_running_config","errors":["differs"]}"#).unwrap().contains("committed_running_config"));
        assert_eq!(reload_failure(&json_reload_error(r#"{"outcome":"unknown"}"#).unwrap()), ReloadFailure::Unknown);
    }

    /// MiraServe 0.1.8/0.1.9 after an OS update replaced a file it granted
    /// at start: every reload is refused with `restart required:`.
    const VM: &str = "error: MiraServe PID 11562 reload failed: restart required: path(s) outside the startup Landlock policy: /etc/ca-certificates.conf; restart MiraServe, or list their parent under sandbox read-tree/socket-tree so later reloads are covered";

    #[test]
    fn a_refused_reload_that_asks_for_a_restart_is_recognised() {
        // The text answer, exactly as seen on a VM, and the bare forms.
        assert_eq!(reload_failure(VM), ReloadFailure::RestartRequired);
        assert_eq!(reload_failure("restart required: path(s) outside the startup Landlock policy: /etc/hosts"), ReloadFailure::RestartRequired);
        assert_eq!(reload_failure("restart required: path(s) outside the startup Landlock policy: /etc/resolv.conf"), ReloadFailure::RestartRequired);
        assert_eq!(reload_failure("  error:   restart required: path(s) outside the startup Landlock policy: /opt/amira-solo/frontend"), ReloadFailure::RestartRequired);
        // The JSON answer, as this crate words it.
        let json = r#"{"outcome":"refused","errors":["restart required: path(s) outside the startup Landlock policy: /etc/ca-certificates.conf"]}"#;
        let message = json_reload_error(json).unwrap();
        assert!(message.starts_with("MiraServe refused the reload: restart required:"), "{message}");
        assert_eq!(reload_failure(&message), ReloadFailure::RestartRequired);
        // Only as the server's answer, never anywhere in a message.
        assert_eq!(reload_failure("error: MiraServe PID 4242 reload failed: router error near 'restart required: x'"), ReloadFailure::Refused);
        assert_eq!(reload_failure("error: MiraServe PID x reload failed: restart required: y"), ReloadFailure::Refused);
        assert_eq!(reload_failure("error: MiraServe PID  reload failed: restart required: y"), ReloadFailure::Refused);
        assert_eq!(reload_failure("MiraServe refused the reload: E301 cert missing"), ReloadFailure::Refused);
        assert_eq!(reload_failure("error: MiraServe PID 4242 reload failed: router error"), ReloadFailure::Refused);
        // The lines a SUCCESSFUL reload prints for start-only settings are
        // another matter (restart_required, above): not a refusal.
        assert!(!asks_for_restart("reloaded\nrestart required: server.listen"));
        // The other failures keep their meaning.
        assert_eq!(reload_failure("error: the running server (PID 4242) was started by an older MiraServe and cannot be reloaded by this version; restart it. No signal was sent"), ReloadFailure::OlderServer);
    }

    /// A reload command that answers from a list, one line per call.
    fn scripted(answers: &[&str]) -> (tempfile::TempDir, Vec<String>, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("answers");
        let log = dir.path().join("calls");
        fs::write(&list, answers.join("\n") + "\n").unwrap();
        let script = format!(
            "echo reload >> '{log}'; line=$(head -n 1 '{list}'); [ $(wc -l < '{list}') -gt 1 ] && sed -i 1d '{list}'; [ \"$line\" = ok ] && exit 0; echo \"$line\" >&2; exit 1",
            log = log.display(),
            list = list.display()
        );
        (dir, vec!["sh".to_owned(), "-c".to_owned(), script, "sh".to_owned()], log)
    }

    #[test]
    fn reload_reports_restart_required_without_asking_again() {
        let (_dir, argv, log) = scripted(&[VM, "ok"]);
        let err = reload_with(&argv, Path::new("/nonexistent.kdl"), std::time::Duration::ZERO, std::time::Duration::ZERO, std::time::Duration::ZERO, &|| false).unwrap_err();
        assert!(err.starts_with(RESTART_REQUIRED) && err.contains("/etc/ca-certificates.conf"), "{err}");
        assert_eq!(fs::read_to_string(&log).unwrap().lines().count(), 1, "asked once");
        // The JSON form (exit 0 with outcome refused).
        let (_dir, mut argv, _) = scripted(&["ok"]);
        argv[2] = r#"echo '{"outcome":"refused","errors":["restart required: path(s) outside the startup Landlock policy: /etc/hosts"]}'"#.to_owned();
        let err = reload_with(&argv, Path::new("/nonexistent.kdl"), std::time::Duration::ZERO, std::time::Duration::ZERO, std::time::Duration::ZERO, &|| false).unwrap_err();
        assert!(err.starts_with(RESTART_REQUIRED) && err.contains("/etc/hosts"), "{err}");
        // Any other refusal stays as it was.
        let (_dir, argv, _) = scripted(&["error: MiraServe PID 4242 reload failed: router error"]);
        let err = reload_with(&argv, Path::new("/nonexistent.kdl"), std::time::Duration::ZERO, std::time::Duration::ZERO, std::time::Duration::ZERO, &|| false).unwrap_err();
        assert_eq!(err, "error: MiraServe PID 4242 reload failed: router error");
    }
}
