//! Server → Web Server (admin only): switch this panel's web server between
//! Nginx and MiraServe from the panel or the `web_server_switch` MCP tool.
//!
//! The switch itself is `installer/solo/switch-webserver.sh` (root, through
//! `/usr/local/sbin/amira-solo-switch-webserver`): it checks every site,
//! snapshots, converts, cuts over (a few seconds of downtime, the panel
//! RESTARTS), verifies every site against what it answered before and rolls
//! everything back on any failure. Because it restarts the panel it runs in
//! a transient systemd unit, started by the root job
//! `installer/solo/switch-webserver-job.sh`:
//!
//! - [`start`] runs exactly `sudo -n` [`JOB`] `start <nginx|miraserve>`
//!   ([`start_argv`]; the only two sudoers lines, installer/solo/lib/sudoers.sh).
//!   The job refuses at once (exit 3) while a switch or an upgrade runs or
//!   when the target already serves; then returns while the switch runs.
//! - [`status`] only READS what the job writes in [`STATE_DIR`] (root:amira
//!   0750, files 0640): `status.json` and `last.log`. It keeps working while
//!   the switch runs and after the panel restarted; the page polls it.
//! - [`pre_check`] lists, from the database, what this server uses that the
//!   target lacks — the same queries the switch refuses on (its
//!   `sw_hook_losses`), plus the Nginx-only settings that only stop working,
//!   and on the way to MiraServe the Nginx files no panel writer produces
//!   and the rules of panel snippets MiraServe cannot take
//!   (`webserver::foreign`, the switch's `amira-solo webserver foreign-files`).
//!
//! `AMIRA_SWITCH_ACCEPT_LOSS` is never passed: [`start`] refuses (409, with
//! the list) while an item of [`pre_check`] blocks, and a switch the script
//! still refuses shows the script's refusal and its list.

use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, LazyLock};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::services::audit;
use crate::services::webserver::{self, WebServer};
use crate::state::AppState;

/// The root job (installer/solo/switch-webserver-job.sh).
pub const JOB: &str = "/usr/local/sbin/amira-solo-switch-webserver-job";
/// Its transient unit while a switch runs.
pub const JOB_UNIT: &str = "amira-webserver-switch.service";
/// Where the job writes its state; the panel only reads it.
pub const STATE_DIR: &str = "/var/lib/amira-solo-switch";
/// The switch command the job runs (installed by every upgrade).
pub const SWITCH_COMMAND: &str = "/usr/local/sbin/amira-solo-switch-webserver";
/// The MiraServe binary a switch to MiraServe installs from.
pub const MIRASERVE_BIN: &str = "/usr/local/bin/miraserve";
/// Log lines handed to the page and the MCP tool.
pub const LOG_LINES: usize = 200;
/// At most this much of the end of the log is read.
const LOG_TAIL_BYTES: u64 = 256 * 1024;

/// What to tell the admin when sudo refuses: the box predates these rules.
pub const SUDO_HINT: &str = "The panel is not allowed to switch the web server on this server yet. Run the Amira Solo \
     upgrade once over SSH (sudo amira-solo-upgrade) so it installs the switch permission.";

/// When the switch command is there but MiraServe is not: the release the
/// server was installed or upgraded from was built without it (every
/// install and upgrade puts the binary in place when the release has one).
pub const NO_MIRASERVE: &str = "This server has no MiraServe program: the Amira Solo release it was installed or upgraded \
     from was built without MiraServe. Switching to MiraServe needs a release that includes it.";

/// The `sudo` argv of a start: fixed words only, the target is one of two.
#[must_use]
pub fn start_argv(target: WebServer) -> [&'static str; 4] {
    ["-n", JOB, "start", target.as_str()]
}

/// `nginx` or `miraserve` (case and spaces ignored); anything else is refused.
pub fn parse_target(s: &str) -> Result<WebServer, AppError> {
    // Exactly one of the two words: nothing padded, no other spelling (the
    // switch is not something to start on a near miss).
    match s {
        "nginx" => Ok(WebServer::Nginx),
        "miraserve" => Ok(WebServer::MiraServe),
        other => Err(AppError::Validation(format!("unknown web server '{}' (use exactly nginx or miraserve)", other.chars().take(40).collect::<String>()))),
    }
}

/// The other web server.
#[must_use]
pub const fn other(server: WebServer) -> WebServer {
    match server {
        WebServer::Nginx => WebServer::MiraServe,
        WebServer::MiraServe => WebServer::Nginx,
    }
}

/// How the last job ended (`status.json` `state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Running,
    Switched,
    RolledBack,
    NeedsAttention,
    Refused,
    #[serde(other)]
    Unknown,
}

/// `status.json` as the job writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStatus {
    pub target: String,
    #[serde(default)]
    pub from: Option<String>,
    pub state: JobState,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub finished_at: Option<String>,
    /// The switch's last line (its summary or refusal).
    #[serde(default)]
    pub message: Option<String>,
}

/// `None` for anything that is not a job status (a half-written or foreign file).
#[must_use]
pub fn parse_status(text: &str) -> Option<JobStatus> {
    let st: JobStatus = serde_json::from_str(text).ok()?;
    matches!(st.target.as_str(), "nginx" | "miraserve").then_some(st)
}

static ANSI: LazyLock<regex_lite::Regex> = LazyLock::new(|| {
    regex_lite::Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]").expect("ANSI pattern")
});
static CTRL: LazyLock<regex_lite::Regex> = LazyLock::new(|| regex_lite::Regex::new(r"[\x00-\x08\x0b-\x1f\x7f]").expect("control pattern"));
static SECRET: LazyLock<regex_lite::Regex> = LazyLock::new(|| {
    regex_lite::Regex::new(
        r#"(?i)\b(password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key|authorization)\b(\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)"#,
    )
    .expect("secret pattern")
});
static PEM_BEGIN: LazyLock<regex_lite::Regex> = LazyLock::new(|| regex_lite::Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").expect("pem"));
static PEM_END: LazyLock<regex_lite::Regex> = LazyLock::new(|| regex_lite::Regex::new(r"-----END [A-Z0-9 ]*PRIVATE KEY-----").expect("pem"));

/// The log as the page shows it: colour codes and control characters gone,
/// a private key block and the value after `password=` / `token:` … replaced.
/// The same rules as the job's own pass when the run ends (it cleans the
/// file; this also covers the lines of a run that is still going).
#[must_use]
pub fn clean_log(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_key = false;
    for raw in text.split('\n') {
        let line = ANSI.replace_all(raw, "");
        let line = CTRL.replace_all(&line, "");
        if in_key {
            if PEM_END.is_match(&line) {
                in_key = false;
            }
            continue;
        }
        if PEM_BEGIN.is_match(&line) {
            out.push("[a private key was removed from the log]".to_owned());
            in_key = !PEM_END.is_match(&line);
            continue;
        }
        out.push(SECRET.replace_all(&line, "${1}${2}[redacted]").into_owned());
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    out
}

/// The last `n` lines, and whether some were left out.
#[must_use]
pub fn tail(mut lines: Vec<String>, n: usize, cut_at_start: bool) -> (Vec<String>, bool) {
    if lines.len() > n {
        let drop = lines.len() - n;
        lines.drain(..drop);
        return (lines, true);
    }
    (lines, cut_at_start)
}

/// A plain file of the state folder, never through a link (and never a FIFO:
/// O_NONBLOCK). `max_tail`: only that many bytes from its end. `Ok(None)` when
/// it is not there; whether the start was cut off.
fn read_state_file(name: &str, max_tail: u64) -> Result<Option<(String, bool)>, AppError> {
    let path = std::path::Path::new(STATE_DIR).join(name);
    let mut file = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AppError::Io(format!("{}: {e}", path.display()))),
    };
    let meta = file.metadata().map_err(|e| AppError::Io(format!("{}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(AppError::Io(format!("{}: not a plain file", path.display())));
    }
    let cut = meta.len() > max_tail;
    if cut {
        file.seek(SeekFrom::Start(meta.len() - max_tail)).map_err(|e| AppError::Io(format!("{}: {e}", path.display())))?;
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len().min(max_tail)).unwrap_or(0));
    file.take(max_tail).read_to_end(&mut buf).map_err(|e| AppError::Io(format!("{}: {e}", path.display())))?;
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if cut {
        // The first line is probably a part of one.
        if let Some(i) = text.find('\n') {
            text.drain(..=i);
        }
    }
    Ok(Some((text, cut)))
}

/// The last job's status, `None` when no switch was ever started here.
pub fn last_job() -> Option<JobStatus> {
    match read_state_file("status.json", 64 * 1024) {
        Ok(Some((text, _))) => parse_status(&text),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(error = %e, "could not read the web server switch status");
            None
        }
    }
}

/// The end of the last job's log, cleaned; whether lines were left out.
pub fn last_log() -> (Vec<String>, bool) {
    match read_state_file("last.log", LOG_TAIL_BYTES) {
        Ok(Some((text, cut))) => tail(clean_log(&text), LOG_LINES, cut),
        Ok(None) => (Vec::new(), false),
        Err(e) => {
            tracing::warn!(error = %e, "could not read the web server switch log");
            (Vec::new(), false)
        }
    }
}

/// Whether the switch job's unit is running (asked of systemd; no root needed).
pub async fn job_active() -> bool {
    // A transient unit has its file only while it exists: without it the
    // unit runs no switch, and asking systemd about it would only make it
    // log "Failed to open /run/systemd/transient/…" on every poll.
    if !std::path::Path::new(&format!("/run/systemd/transient/{JOB_UNIT}")).exists() {
        return false;
    }
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::process::Command::new("systemctl").args(["is-active", JOB_UNIT]).output(),
    )
    .await;
    match out {
        Ok(Ok(o)) => matches!(String::from_utf8_lossy(&o.stdout).trim(), "active" | "activating" | "deactivating" | "reloading"),
        _ => false,
    }
}

/// A MiraServe version line (`miraserve 0.1.4`, `miraserve 0.1.0-rc2 (…)`):
/// `(major, minor, patch, prerelease)`.
#[must_use]
pub fn parse_miraserve_version(line: &str) -> Option<(u32, u32, u32, bool)> {
    let rest = line.trim().strip_prefix("miraserve ")?;
    let word = rest.split_whitespace().next()?;
    let (core, pre) = match word.split_once('-') {
        Some((c, p)) => (c, !p.is_empty()),
        None => (word, false),
    };
    let mut it = core.split('.');
    let v = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    if it.next().is_some() {
        return None;
    }
    Some((v.0, v.1, v.2, pre))
}

/// What the installed MiraServe binary serves that matters for the losses:
/// `(guards, plain_http)` — the whole-site password and visitor lists
/// (0.1.0 or later, not its candidates; switch-webserver.sh
/// `sw_miraserve_guards`), plain HTTP for a site without a certificate
/// (0.1.3 or later; the script probes the binary, this goes by its version).
#[must_use]
pub fn miraserve_serves(version: Option<(u32, u32, u32, bool)>, access_auth: bool) -> (bool, bool) {
    let Some((maj, min, pat, pre)) = version else { return (false, false) };
    let guards = !(maj == 0 && min == 0) && !(maj == 0 && min == 1 && pat == 0 && pre) && access_auth;
    let plain_http = (maj, min, pat) >= (0, 1, 3);
    (guards, plain_http)
}

async fn miraserve_version() -> Option<(u32, u32, u32, bool)> {
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::process::Command::new(MIRASERVE_BIN).arg("version").stdin(std::process::Stdio::null()).output(),
    )
    .await
    .ok()?
    .ok()?;
    parse_miraserve_version(String::from_utf8_lossy(&out.stdout).lines().next().unwrap_or(""))
}

/// `nginx -v` (on standard error): `1.24.0 (Ubuntu)`.
async fn nginx_version_text() -> Option<String> {
    let o = tokio::time::timeout(std::time::Duration::from_secs(5), tokio::process::Command::new("nginx").arg("-v").stdin(std::process::Stdio::null()).output()).await.ok()?.ok()?;
    let t = String::from_utf8_lossy(&o.stderr);
    let v = t.lines().next()?.trim().strip_prefix("nginx version: nginx/")?;
    Some(v.chars().take(60).collect())
}

/// `miraserve version`, its first line without the name: `0.1.13`.
async fn miraserve_version_text() -> Option<String> {
    let o = tokio::time::timeout(std::time::Duration::from_secs(5), tokio::process::Command::new(MIRASERVE_BIN).arg("version").stdin(std::process::Stdio::null()).output()).await.ok()?.ok()?;
    let t = String::from_utf8_lossy(&o.stdout);
    let v = t.lines().next()?.trim().strip_prefix("miraserve ")?;
    Some(v.chars().take(60).collect())
}

/// Address lists on the installed MiraServe: `(enforced, switched_off)` —
/// the binary names `deny-list` on its `features:` line and `[web.miraserve]
/// deny_lists` is on; `switched_off`: the binary has them, the kill switch
/// turned them off (then IP block lists are not enforced at all).
pub async fn miraserve_lists(deny_lists: bool) -> (bool, bool) {
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::process::Command::new(MIRASERVE_BIN).arg("version").stdin(std::process::Stdio::null()).output(),
    )
    .await;
    let has = matches!(&out, Ok(Ok(o)) if o.status.success() && amira_miraserve::features::features_line_has(&String::from_utf8_lossy(&o.stdout), "deny-list"));
    (has && deny_lists, has && !deny_lists)
}

/// One thing a switch to the target would affect.
#[derive(Debug, Clone, Serialize)]
pub struct PreCheckItem {
    pub key: &'static str,
    pub title: String,
    /// Where it is used (`shop.example.com: folder /admin`, a rule's name, …).
    pub uses: Vec<String>,
    /// The switch refuses while this is set (it would stop protecting a
    /// site): remove or change it first. Otherwise it only stops working on
    /// the target; the setting stays in the panel and works again on Nginx.
    pub blocks: bool,
}

/// One item of [`pre_check`] from its query's answer, or `None` when there
/// is nothing to say: no rows, or a table / column this database does not
/// have yet (SQLSTATE 42P01 / 42703: the feature is not there). A query
/// that fails otherwise keeps `blocks` — fail closed.
fn pre_check_item(key: &'static str, title: &str, blocks: bool, res: Result<Vec<String>, sqlx::Error>) -> Option<PreCheckItem> {
    match res {
        Ok(uses) if uses.is_empty() => None,
        Ok(uses) => Some(PreCheckItem { key, title: title.to_owned(), uses, blocks }),
        Err(sqlx::Error::Database(d)) if matches!(d.code().as_deref(), Some("42P01" | "42703")) => None,
        Err(e) => {
            tracing::warn!(error = %e, key, "web server switch pre-check failed");
            let title = if blocks { format!("{title} (could not be checked: the switch refuses until it can be)") } else { format!("{title} (could not be checked)") };
            Some(PreCheckItem { key, title, uses: Vec::new(), blocks })
        }
    }
}

async fn lines(db: &sqlx::PgPool, sql: &str) -> Result<Vec<String>, sqlx::Error> {
    let rows: Vec<(String,)> = sqlx::query_as(sql).fetch_all(db).await?;
    Ok(rows.into_iter().map(|(s,)| s).collect())
}

/// What this server uses that `target` lacks, from the database. A query
/// that fails is reported as an item (the switch itself checks again and
/// refuses when it cannot read it).
/// `serves`: what the installed MiraServe serves ([`miraserve_serves`]).
pub async fn pre_check(state: &AppState, target: WebServer, (guards, plain_http): (bool, bool)) -> Vec<PreCheckItem> {
    let db = &state.db;
    // Nginx files no panel writer produces (the switch's `amira-solo
    // webserver foreign-files`). The switch refuses when they cannot be
    // checked, so the page says so too.
    let nginx_files = if target == WebServer::MiraServe {
        let (uses, title) = match webserver::foreign::list(&state.config.paths, db).await {
            Ok(uses) => (uses, "Nginx rules written by hand or as custom snippets (MiraServe will not serve them)"),
            Err(e) => {
                tracing::warn!(error = %e, "web server switch pre-check of the Nginx files failed");
                (vec![e.to_string()], "Nginx files written by hand (could not be checked: the switch refuses until they can be)")
            }
        };
        let files = (!uses.is_empty()).then(|| PreCheckItem { key: "nginx_files", title: title.to_owned(), uses, blocks: true });
        // Rules of the panel's own snippets the database cannot give
        // MiraServe (AI Guard blocks, Convert .htaccess for Nginx): printed
        // by the same command.
        let (uses, title) = match webserver::foreign::not_carried(&state.config.paths, db).await {
            Ok(found) => (found.iter().map(webserver::foreign::Finding::line).collect(), "Site rules in Nginx snippets that MiraServe cannot take"),
            Err(e) => {
                tracing::warn!(error = %e, "web server switch pre-check of the Nginx snippets failed");
                (vec![e.to_string()], "Site rules in Nginx snippets (could not be checked: the switch refuses until they can be)")
            }
        };
        let snippets = (!uses.is_empty()).then(|| PreCheckItem { key: "nginx_snippets", title: title.to_owned(), uses, blocks: true });
        files.into_iter().chain(snippets).collect()
    } else {
        Vec::new()
    };
    let mut items = Vec::new();
    // Items made outside `add` (the address-list check), added at the end.
    let mut extra: Vec<PreCheckItem> = Vec::new();
    let mut add = |key: &'static str, title: &str, blocks: bool, res: Result<Vec<String>, sqlx::Error>| {
        if let Some(item) = pre_check_item(key, title, blocks, res) {
            items.push(item);
        }
    };
    match target {
        WebServer::MiraServe => {
            let folders = if guards {
                "SELECT d.domain || ': folder /' || trim(both '/' from p.directory_path) FROM directory_privacy p JOIN domains d ON d.id = p.domain_id WHERE p.is_active AND trim(both '/' from p.directory_path) <> '' ORDER BY 1"
            } else {
                "SELECT d.domain || ': ' || CASE WHEN trim(both '/' from p.directory_path) = '' THEN 'the whole site' ELSE 'folder /' || trim(both '/' from p.directory_path) END FROM directory_privacy p JOIN domains d ON d.id = p.domain_id WHERE p.is_active ORDER BY 1"
            };
            add("directory_privacy", "Password-protected folders (they would become public)", true, lines(db, folders).await);
            // Address lists (0.1.11+): the block lists and the rules MiraServe
            // can express are carried over; only the others are listed.
            let (lists, switched_off) = miraserve_lists(state.config.web.miraserve.deny_lists).await;
            if !lists && (!guards || switched_off) {
                add("ip_rules", "IP block lists", true, lines(db, "SELECT name FROM ip_blocklists WHERE is_active ORDER BY 1").await);
            }
            if lists {
                match crate::services::ip_filters::not_carried_lines(db).await {
                    Ok(l) if l.is_empty() => {}
                    Ok(l) => extra.push(PreCheckItem { key: "bot_protection", title: "Bot protection rules MiraServe cannot enforce".to_owned(), uses: l, blocks: true }),
                    Err(e) => extra.push(PreCheckItem { key: "bot_protection", title: format!("Bot protection rules (could not be checked: the switch refuses until they can be): {e}"), uses: Vec::new(), blocks: true }),
                }
            } else {
                add("bot_protection", "Bot protection rules", true, lines(db, "SELECT name FROM bot_protection_rules WHERE is_active AND (expires_at IS NULL OR expires_at > NOW()) ORDER BY 1").await);
            }
            add("waf", "Web application firewall (ModSecurity)", true, lines(db, "SELECT 'on for every site' FROM waf_config WHERE enabled LIMIT 1").await);
            add(
                "cloudflare_origin_lock",
                "Cloudflare origin lock",
                true,
                lines(db, "SELECT d.domain FROM domain_cf_configs c JOIN domains d ON d.id = c.domain_id WHERE c.origin_lockdown ORDER BY 1").await,
            );
            if !plain_http {
                add(
                    "no_certificate",
                    "Sites without a certificate (this MiraServe serves sites only over HTTPS)",
                    true,
                    lines(db, "SELECT domain FROM domains WHERE NOT COALESCE(ssl_enabled, false) ORDER BY 1").await,
                );
            }
            add(
                "cache",
                "Page cache",
                false,
                lines(db, "SELECT d.domain FROM domain_cache_settings c JOIN domains d ON d.id = c.domain_id WHERE c.cache_enabled OR c.private_cache_enabled ORDER BY 1").await,
            );
            add(
                "lb_ip_hash",
                "Load balancers with the IP-hash strategy (they use another strategy)",
                false,
                lines(db, "SELECT name FROM load_balancers WHERE strategy = 'iphash' ORDER BY 1").await,
            );
        }
        WebServer::Nginx => {
            // Rules Nginx leaves out (beyond its 500, or a pattern it cannot
            // compile): MiraServe may enforce them today.
            match crate::services::bot_protection::nginx_losses(db).await {
                Ok(l) if l.is_empty() => {}
                Ok(l) => extra.push(PreCheckItem { key: "bot_protection", title: "Bot protection rules Nginx would leave out".to_owned(), uses: l, blocks: true }),
                Err(e) => extra.push(PreCheckItem { key: "bot_protection", title: format!("Bot protection rules (could not be checked: the switch refuses until they can be): {e}"), uses: Vec::new(), blocks: true }),
            }
            add(
                "htaccess_rules",
                "Rewrite rules imported from .htaccess files (run Convert .htaccess again on Nginx)",
                true,
                lines(db, "SELECT domain || ': ' || jsonb_array_length(rules::jsonb) || ' rule(s)' FROM web_rewrite_rules WHERE jsonb_array_length(rules::jsonb) > 0 ORDER BY 1").await,
            );
            // (The column of a later migration: no column, nothing to say —
            // `pre_check_item`; any other failure blocks.)
            add(
                "htaccess_extras",
                "Response headers or visitor lists imported from .htaccess files",
                true,
                lines(db, "SELECT domain FROM web_rewrite_rules WHERE extras <> '{}'::jsonb AND jsonb_array_length(rules::jsonb) = 0 ORDER BY 1").await,
            );
        }
    }
    // The visitor the switch's checks claim (the switch decides it the same
    // way and refuses before it starts): a stored block that covers it is
    // shown here first.
    let current = webserver::current();
    if current != target {
        let live = if current == WebServer::MiraServe { webserver::miraserve::live_probe_needs() } else { crate::services::ip_filters::ProbeNeeds::default() };
        if let Err(why) = crate::services::ip_filters::probe_identity(db, current, target, live).await {
            extra.push(PreCheckItem { key: "probe_identity", title: "Blocks of the address the switch's checks use".to_owned(), uses: vec![why], blocks: true });
        }
    }
    items.extend(nginx_files);
    items.extend(extra);
    items
}

/// Features of the panel the target does not offer at all (names), for the
/// confirmation: on MiraServe the rows of [`webserver::UNSUPPORTED`] the
/// installed binary does not serve.
#[must_use]
pub fn not_available_on(target: WebServer, (guards, plain_http): (bool, bool), (lists, switched_off): (bool, bool)) -> Vec<&'static str> {
    if target == WebServer::Nginx {
        return Vec::new();
    }
    // (The kill switch, `deny_lists = false`: no block list in any form.)
    webserver::UNSUPPORTED
        .iter()
        .filter(|(key, _, _)| {
            !(*key == "force_https" && plain_http)
                && !(guards && *key == "directory_privacy")
                && !(guards && !switched_off && *key == "ip_rules")
                && !(lists && matches!(*key, "ip_rules" | "bot_protection"))
        })
        .map(|(_, name, _)| *name)
        .collect()
}

/// What a switch does, in the words of the page and the MCP preview.
#[must_use]
pub fn what_happens(from: WebServer, to: WebServer) -> String {
    format!(
        "Switches every site from {} to {}. Sites stay up while {} is prepared; then they are down for a few seconds \
         while the servers change, and this panel restarts (it is away for up to a minute). Every site is then \
         checked against what it answered before; on any failure everything is put back as it was automatically. \
         The whole switch usually takes one to a few minutes.",
        webserver::label_of(from),
        webserver::label_of(to),
        webserver::label_of(to)
    )
}

/// Everything the page and `web_server_switch action=status` show.
#[derive(Debug, Clone, Serialize)]
pub struct SwitchStatus {
    /// The web server this panel runs with now.
    pub current: &'static str,
    pub current_label: &'static str,
    /// The installed versions (`None`: not installed or not readable).
    pub current_version: Option<String>,
    pub target_version: Option<String>,
    /// What a switch would go to.
    pub target: &'static str,
    pub target_label: &'static str,
    /// A switch runs: its unit, or the switch's own lock (also one started over SSH).
    pub running: bool,
    pub upgrade_running: bool,
    /// Whether a switch can be started from here now (no other reason given).
    pub available: bool,
    pub unavailable_reason: Option<String>,
    pub last_job: Option<JobStatus>,
    /// The last job says "running" but nothing runs: it was killed.
    pub job_interrupted: bool,
    pub log: Vec<String>,
    pub log_truncated: bool,
    pub pre_check: Vec<PreCheckItem>,
    /// Some item of `pre_check` makes the switch refuse.
    pub blocked: bool,
    pub not_available: Vec<&'static str>,
    pub what_happens: String,
}

/// Why a switch to `target` cannot be started from the panel, if it cannot.
fn unavailable(target: WebServer, running: bool, upgrade: bool) -> Option<String> {
    if running {
        return Some("A web server switch is running.".to_owned());
    }
    if upgrade {
        return Some("A panel upgrade is running or was interrupted; switch when it has finished.".to_owned());
    }
    let missing = |p: &str| std::fs::symlink_metadata(p).is_err();
    if missing(JOB) || missing(SWITCH_COMMAND) {
        return Some("The switch command is not installed on this server yet. Run the Amira Solo upgrade once over SSH (sudo amira-solo-upgrade).".to_owned());
    }
    if target == WebServer::MiraServe && missing(MIRASERVE_BIN) {
        return Some(NO_MIRASERVE.to_owned());
    }
    None
}

pub async fn status(state: &AppState) -> SwitchStatus {
    let current = webserver::current();
    let target = other(current);
    let unit = job_active().await;
    let running = unit || webserver::switch_in_progress();
    let upgrade_running = webserver::upgrade_in_progress();
    let last_job = last_job();
    let job_interrupted = !running && last_job.as_ref().is_some_and(|j| j.state == JobState::Running);
    let (log, log_truncated) = last_log();
    // While a switch runs the page only follows it (and the database may be
    // held by the switch): no pre-check then.
    let serves = if running { (false, false) } else { miraserve_serves(miraserve_version().await, state.config.web.miraserve.access_auth) };
    let pre_check = if running { Vec::new() } else { pre_check(state, target, serves).await };
    let blocked = pre_check.iter().any(|i| i.blocks);
    let unavailable_reason = unavailable(target, running, upgrade_running);
    let (nginx_v, miraserve_v) = tokio::join!(nginx_version_text(), miraserve_version_text());
    let version_of = |w: WebServer| if w == WebServer::Nginx { nginx_v.clone() } else { miraserve_v.clone() };
    SwitchStatus {
        current: current.as_str(),
        current_label: webserver::label_of(current),
        current_version: version_of(current),
        target_version: version_of(target),
        target: target.as_str(),
        target_label: webserver::label_of(target),
        running,
        upgrade_running,
        available: unavailable_reason.is_none(),
        unavailable_reason,
        last_job,
        job_interrupted,
        log,
        log_truncated,
        pre_check,
        blocked,
        not_available: if running { Vec::new() } else { not_available_on(target, serves, miraserve_lists(state.config.web.miraserve.deny_lists).await) },
        what_happens: what_happens(current, target),
    }
}

/// Why [`start`] refuses: the items of the pre-check that block the switch,
/// each with where it is used (at most 10 places per item), or `None`. Pure.
#[must_use]
pub fn blocked_text(target: WebServer, items: &[PreCheckItem]) -> Option<String> {
    let parts: Vec<String> = items
        .iter()
        .filter(|i| i.blocks)
        .map(|i| {
            let mut uses: Vec<&str> = i.uses.iter().take(10).map(String::as_str).collect();
            let more = i.uses.len().saturating_sub(10);
            let more_text = format!("and {more} more");
            if more > 0 {
                uses.push(&more_text);
            }
            if uses.is_empty() { i.title.clone() } else { format!("{}: {}", i.title, uses.join("; ")) }
        })
        .collect();
    (!parts.is_empty()).then(|| {
        format!(
            "The switch to {} was not started (nothing was changed). Remove or change these first (Server > Web Server lists them): {}",
            webserver::label_of(target),
            parts.join(" | ")
        )
    })
}

/// The job's answer to `start`, as an error for the caller.
fn start_error(code: Option<i32>, stderr: &str) -> AppError {
    let msg = stderr.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("").to_owned();
    if msg.contains("password is required") || msg.contains("not allowed") || msg.contains("may not run") || msg.contains("command not found") {
        return AppError::Validation(SUDO_HINT.into());
    }
    match code {
        // Refused by the job: a switch or an upgrade runs, nothing to do, …
        Some(3) => AppError::Conflict(msg.strip_prefix("REFUSED: ").unwrap_or(&msg).to_owned()),
        _ if msg.is_empty() => AppError::Validation("The switch could not be started (no reason given).".into()),
        _ => AppError::Validation(format!("The switch could not be started: {msg}")),
    }
}

/// Start a switch to `target` for `user` and record it in the audit log.
/// `via` is `panel` or `mcp`. Returns at once; the switch runs on.
pub async fn start(
    state: &Arc<AppState>,
    user: &AuthUser,
    target: WebServer,
    via: &str,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> Result<Value, AppError> {
    let current = webserver::current();
    if target == current {
        return Err(AppError::Validation(format!("The web server already is {}.", webserver::label_of(target))));
    }
    if job_active().await || webserver::switch_in_progress() {
        return Err(AppError::Conflict("A web server switch is already running.".into()));
    }
    if webserver::upgrade_in_progress() {
        return Err(AppError::Conflict("A panel upgrade is running or was interrupted; switch when it has finished.".into()));
    }
    // The page's own pre-check: the route must not answer 202 "started"
    // while the page says blocked.
    // There is no way to accept the loss from the panel or MCP.
    let serves = miraserve_serves(miraserve_version().await, state.config.web.miraserve.access_auth);
    if let Some(why) = blocked_text(target, &pre_check(state, target, serves).await) {
        tracing::warn!(target = target.as_str(), "web server switch not started: the pre-check blocks it");
        return Err(AppError::Conflict(why));
    }
    let out = crate::sudo::Sudo::new()
        .args(start_argv(target))
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| AppError::Internal(format!("could not run sudo: {e}")))?;
    if !out.status.success() {
        let err = start_error(out.status.code(), &String::from_utf8_lossy(&out.stderr));
        tracing::warn!(error = %err, target = target.as_str(), "web server switch not started");
        return Err(err);
    }
    audit::log_action(
        &state.db,
        Some(user.id),
        "web_server_switch",
        Some("server"),
        None,
        Some(json!({ "from": current.as_str(), "to": target.as_str(), "via": via })),
        ip,
        user_agent,
    )
    .await;
    tracing::warn!(from = current.as_str(), to = target.as_str(), by = %user.email, ?ip, via, "web server switch started");
    Ok(json!({
        "status": "started",
        "from": current.as_str(),
        "to": target.as_str(),
        "what_happens": what_happens(current, target),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sudo_argv_is_fixed_and_matches_the_two_sudoers_lines() {
        assert_eq!(start_argv(WebServer::Nginx), ["-n", "/usr/local/sbin/amira-solo-switch-webserver-job", "start", "nginx"]);
        assert_eq!(start_argv(WebServer::MiraServe), ["-n", "/usr/local/sbin/amira-solo-switch-webserver-job", "start", "miraserve"]);
        let sudoers = include_str!("../../../../installer/solo/lib/sudoers.sh");
        let rules: Vec<&str> = sudoers.lines().filter(|l| l.contains("amira-solo-switch-webserver-job") && l.starts_with("amira ")).collect();
        assert_eq!(
            rules,
            [
                "amira ALL=(root) NOPASSWD: /usr/local/sbin/amira-solo-switch-webserver-job start nginx",
                "amira ALL=(root) NOPASSWD: /usr/local/sbin/amira-solo-switch-webserver-job start miraserve",
            ],
            "exactly two exact lines, no wildcard"
        );
        for target in [WebServer::Nginx, WebServer::MiraServe] {
            let line = format!("amira ALL=(root) NOPASSWD: {}", start_argv(target)[1..].join(" "));
            assert!(rules.contains(&line.as_str()), "{line}");
        }
        // The same paths as the job script.
        let job = include_str!("../../../../installer/solo/switch-webserver-job.sh");
        for (var, value) in [("SELF", JOB), ("STATE_DIR", STATE_DIR), ("SWITCH_CMD", SWITCH_COMMAND), ("MIRASERVE_BIN", MIRASERVE_BIN)] {
            assert!(job.contains(&format!("{var}=\"{value}\"")), "{var}");
        }
        assert!(job.contains(&format!("JOB_UNIT=\"{}\"", JOB_UNIT.trim_end_matches(".service"))));
        assert!(!job.contains("AMIRA_SWITCH_ACCEPT_LOSS=1"), "the job never accepts losses");
    }

    /// The start route refuses when the pre-check blocks.
    #[test]
    fn blocking_pre_check_items_refuse_the_start() {
        let item = |key, blocks, uses: Vec<String>| PreCheckItem { key, title: format!("T-{key}"), uses, blocks };
        assert_eq!(blocked_text(WebServer::MiraServe, &[]), None);
        assert_eq!(blocked_text(WebServer::MiraServe, &[item("cache", false, vec!["a.test".into()])]), None, "only blocking items");
        let hand = "t130-hand.qa.test: Nginx file /etc/nginx/amira.d/t130-hand.qa.test/app.conf was written by hand".to_owned();
        let text = blocked_text(WebServer::MiraServe, &[item("cache", false, vec!["c.test".into()]), item("nginx_files", true, vec![hand.clone()])]).unwrap();
        assert!(text.contains("MiraServe") && text.contains("nothing was changed") && text.contains(&format!("T-nginx_files: {hand}")), "{text}");
        assert!(!text.contains("c.test"));
        let many: Vec<String> = (0..13).map(|n| format!("s{n}.test")).collect();
        let text = blocked_text(WebServer::Nginx, &[item("htaccess_rules", true, many), item("waf", true, Vec::new())]).unwrap();
        assert!(text.contains("s9.test; and 3 more") && !text.contains("s10.test") && text.ends_with(" | T-waf"), "{text}");
    }

    /// A check that could not run blocks.
    #[test]
    fn a_failed_check_blocks_unless_its_table_is_not_there() {
        let failed = || Err(sqlx::Error::Protocol("connection reset".into()));
        let item = pre_check_item("waf", "Web application firewall", true, failed()).expect("an item");
        assert!(item.blocks && item.title.contains("could not be checked") && item.uses.is_empty(), "{item:?}");
        assert_eq!(blocked_text(WebServer::MiraServe, &[item]).map(|t| t.contains("could not be checked")), Some(true));
        let info = pre_check_item("cache", "Page cache", false, failed()).expect("an item");
        assert!(!info.blocks, "a check that only informs stays informative");
        assert!(pre_check_item("waf", "W", true, Ok(Vec::new())).is_none());
        assert!(pre_check_item("waf", "W", true, Ok(vec!["on".into()])).is_some_and(|i| i.blocks));
    }

    #[test]
    fn targets_parse() {
        assert_eq!(parse_target("miraserve").unwrap(), WebServer::MiraServe);
        assert_eq!(parse_target("nginx").unwrap(), WebServer::Nginx);
        for bad in ["", "apache", "nginx;id", "miraserve nginx", "../nginx", " MiraServe ", "MiraServe ", "Nginx", "nginx\n"] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
        assert_eq!(other(WebServer::Nginx), WebServer::MiraServe);
        assert_eq!(other(WebServer::MiraServe), WebServer::Nginx);
    }

    #[test]
    fn status_files_parse() {
        let st = parse_status(
            r#"{"target":"miraserve","from":"nginx","state":"rolled_back","exit_code":1,"started_at":"2026-11-25T10:00:00Z","finished_at":"2026-11-25T10:02:00Z","message":"SWITCH FAILED"}"#,
        )
        .unwrap();
        assert_eq!(st.state, JobState::RolledBack);
        assert_eq!(st.exit_code, Some(1));
        assert_eq!(st.from.as_deref(), Some("nginx"));
        let running = parse_status(r#"{"target":"nginx","from":null,"state":"running","exit_code":null}"#).unwrap();
        assert_eq!(running.state, JobState::Running);
        assert_eq!(running.exit_code, None);
        assert_eq!(parse_status(r#"{"target":"nginx","state":"exploded"}"#).unwrap().state, JobState::Unknown);
        for bad in ["", "{", "[]", r#"{"state":"running"}"#, r#"{"target":"apache","state":"running"}"#] {
            assert!(parse_status(bad).is_none(), "{bad}");
        }
        for (word, state) in [("switched", JobState::Switched), ("needs_attention", JobState::NeedsAttention), ("refused", JobState::Refused)] {
            assert_eq!(parse_status(&format!(r#"{{"target":"nginx","state":"{word}"}}"#)).unwrap().state, state);
        }
    }

    #[test]
    fn the_log_loses_colours_and_secrets() {
        let raw = "\x1b[0;32m[OK]\x1b[0m done\r\ndb password = hunter2\nTOKEN: abc def\nfine line\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\nafter\n\n";
        let lines = clean_log(raw);
        assert_eq!(
            lines,
            ["[OK] done", "db password = [redacted]", "TOKEN: [redacted] def", "fine line", "[a private key was removed from the log]", "after"]
        );
        // Words that only look alike are left alone.
        assert_eq!(clean_log("certificate tokens not checked"), ["certificate tokens not checked"]);
        let (t, cut) = tail((0..250).map(|i| i.to_string()).collect(), LOG_LINES, false);
        assert_eq!((t.len(), t[0].as_str(), cut), (200, "50", true));
        assert_eq!(tail(vec!["a".into()], 200, false), (vec!["a".to_owned()], false));
    }

    #[test]
    fn miraserve_versions_decide_what_counts_as_lost() {
        assert_eq!(parse_miraserve_version("miraserve 0.1.4"), Some((0, 1, 4, false)));
        assert_eq!(parse_miraserve_version("miraserve 0.1.0-rc2 (abc)"), Some((0, 1, 0, true)));
        assert_eq!(parse_miraserve_version("nginx 1.2.3"), None);
        assert_eq!(parse_miraserve_version("miraserve 1.2"), None);
        assert_eq!(miraserve_serves(Some((0, 1, 4, false)), true), (true, true));
        assert_eq!(miraserve_serves(Some((0, 1, 4, false)), false), (false, true), "access_auth = false switches the guards off");
        assert_eq!(miraserve_serves(Some((0, 1, 0, true)), true), (false, false), "a 0.1.0 candidate");
        assert_eq!(miraserve_serves(Some((0, 1, 2, false)), true), (true, false));
        assert_eq!(miraserve_serves(Some((0, 0, 9, false)), true), (false, false));
        assert_eq!(miraserve_serves(None, true), (false, false), "no binary: everything counts as lost (fail closed)");
    }

    #[test]
    fn refusals_become_conflicts_and_sudo_refusals_a_hint() {
        let e = start_error(Some(3), "REFUSED: a web server switch is already running\n");
        assert!(matches!(&e, AppError::Conflict(m) if m == "a web server switch is already running"), "{e}");
        let e = start_error(Some(1), "sudo: a password is required\n");
        assert!(matches!(&e, AppError::Validation(m) if m == SUDO_HINT), "{e}");
        let e = start_error(Some(1), "the switch job could not be started: Unit exists\n");
        assert!(matches!(&e, AppError::Validation(m) if m.contains("Unit exists")), "{e}");
        let e = start_error(None, "");
        assert!(matches!(&e, AppError::Validation(_)), "{e}");
    }

    #[test]
    fn what_miraserve_lacks_follows_its_version() {
        assert!(not_available_on(WebServer::Nginx, (false, false), (false, false)).is_empty());
        let old = not_available_on(WebServer::MiraServe, (false, false), (false, false));
        assert!(old.contains(&"Password-protected folders") && old.contains(&"IP block list and country rules") && old.contains(&"Turning HTTPS redirection off"));
        let new = not_available_on(WebServer::MiraServe, (true, true), (false, false));
        assert!(!new.contains(&"Password-protected folders") && !new.contains(&"Turning HTTPS redirection off"));
        assert!(new.contains(&"Bot protection rules"));
        let lists = not_available_on(WebServer::MiraServe, (true, true), (true, false));
        assert!(!lists.contains(&"Bot protection rules") && !lists.contains(&"IP block list and country rules"));
        assert!(new.contains(&"Page cache") && new.contains(&"Web application firewall (ModSecurity)"));
        // The kill switch: no block list at all.
        let off = not_available_on(WebServer::MiraServe, (true, true), (false, true));
        assert!(off.contains(&"IP block list and country rules") && off.contains(&"Bot protection rules"));
    }

    #[test]
    fn the_explanation_names_both_servers() {
        let t = what_happens(WebServer::Nginx, WebServer::MiraServe);
        assert!(t.contains("from Nginx to MiraServe") && t.contains("few seconds") && t.contains("panel restarts") && t.contains("put back"));
    }

    /// The sudo call the panel makes is the argv above, nothing else.
    #[tokio::test]
    async fn the_recorded_sudo_call_is_the_fixed_argv() {
        let _g = crate::sudo::RECORD_LOCK.lock().await;
        let (_, calls) = crate::sudo::record_sudo(async {
            crate::sudo::Sudo::new().args(start_argv(WebServer::MiraServe)).stdin(std::process::Stdio::null()).output().await
        })
        .await;
        assert_eq!(calls, vec![start_argv(WebServer::MiraServe).iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()]);
    }
}
