//! Node.js, Python, and Binary application deployment orchestration.
//!
//! Manages app lifecycle: create, start, stop, restart, delete.
//! Node.js apps use PM2, Python and Binary apps use systemd unit files.
//! Nginx reverse proxy is configured to forward traffic to app ports.

use std::path::{Path, PathBuf};

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::app::{App, CreateAppRequest, UpdateAppRequest};
use crate::services::{nginx, pm2};

/// Maximum apps per account (hard cap).
const MAX_APPS_PER_ACCOUNT: i64 = 10;

/// Port range for app deployments.
const APP_PORT_START: i32 = 12000;
const APP_PORT_END: i32 = 12999;
/// The range the panel gives its apps (a local proxy may not use it).
pub const APP_PORTS: (i32, i32) = (APP_PORT_START, APP_PORT_END);

/// Serializes app limit checks and port allocation across all API workers.
pub(crate) const APP_CREATION_LOCK_ID: i64 = 4_829_371_056;

// ── Input validation ────────────────────────────────────────────────

/// Validate app name — safe for PM2 names, systemd unit names, and filesystem paths.
pub fn validate_app_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name.len() > 64 {
        return Err(AppError::Validation(
            "App name must be 1-64 characters".to_owned(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::Validation(
            "App name may only contain letters, digits, hyphens, and underscores".to_owned(),
        ));
    }
    if name.starts_with('-') || name.starts_with('_') {
        return Err(AppError::Validation(
            "App name must not start with a hyphen or underscore".to_owned(),
        ));
    }
    Ok(())
}

/// Validate app type.
fn validate_app_type(app_type: &str) -> Result<(), AppError> {
    match app_type {
        "nodejs" | "python" | "binary" => Ok(()),
        _ => Err(AppError::Validation(
            "App type must be 'nodejs', 'python', or 'binary'".to_owned(),
        )),
    }
}

/// Public wrapper for MCP deploy tool access.
// Used by the `deploy_binary` MCP tool.
pub fn validate_args_pub(args: &str) -> Result<(), AppError> {
    validate_args(args)
}

/// Validate binary app command-line arguments.
fn validate_args(args: &str) -> Result<(), AppError> {
    if args.len() > 1024 {
        return Err(AppError::Validation(
            "Args must not exceed 1024 characters".to_owned(),
        ));
    }
    // Reject shell metacharacters to prevent command injection.
    if args.contains('`')
        || args.contains('$')
        || args.contains('|')
        || args.contains(';')
        || args.contains('&')
        || args.contains('\n')
        || args.contains('\r')
        || args.contains('\0')
    {
        return Err(AppError::Validation(
            "Args must not contain shell metacharacters (`, $, |, ;, &) or control characters"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Validate entry point — safe characters, no path traversal.
pub fn validate_entry_point(entry: &str) -> Result<(), AppError> {
    if entry.is_empty() || entry.len() > 255 {
        return Err(AppError::Validation(
            "Entry point must be 1-255 characters".to_owned(),
        ));
    }
    if entry.contains("..") {
        return Err(AppError::Validation(
            "Entry point must not contain '..'".to_owned(),
        ));
    }
    if entry.starts_with('-') || entry.starts_with('/') {
        return Err(AppError::Validation(
            "Entry point must not start with '-' or '/'".to_owned(),
        ));
    }
    if !entry
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
    {
        return Err(AppError::Validation(
            "Entry point contains unsafe characters".to_owned(),
        ));
    }
    Ok(())
}

/// A Python entry point: a file in the app folder, or what gunicorn and
/// uvicorn take — `module:callable` (`app:application`, the default the
/// panel itself offers), optionally `uvicorn:` first.
/// The module is dotted names, the callable one name: no path, no option,
/// no shell character (the unit's ExecStart gets it as one word).
pub fn validate_python_entry(entry: &str) -> Result<(), AppError> {
    let target = entry.strip_prefix("uvicorn:").unwrap_or(entry);
    if let Some((module, callable)) = target.split_once(':') {
        let name = |s: &str| !s.is_empty() && !s.starts_with(|c: char| c.is_ascii_digit()) && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if entry.len() <= 255 && module.split('.').all(name) && name(callable) {
            return Ok(());
        }
        return Err(AppError::Validation(
            "A Python entry point is a file of the app (main.py) or module:callable (app:application, uvicorn:main:app)".to_owned(),
        ));
    }
    validate_entry_point(entry)
}

/// A Node.js entry point: a file in the app folder, or `npm start`.
pub fn validate_node_entry(entry: &str) -> Result<(), AppError> {
    if entry == pm2::NPM_START {
        return Ok(());
    }
    validate_entry_point(entry)
}

/// Validate env var keys and values.
///
/// Keys: alphanumeric + underscore only.
/// Values: no control characters (prevents systemd unit injection via newlines).
/// Limits: max 50 env vars, max 4096 chars per value.
fn validate_env_vars(env_vars: &serde_json::Value) -> Result<Vec<(String, String)>, AppError> {
    let obj = match env_vars.as_object() {
        Some(o) => o,
        None => {
            return Err(AppError::Validation(
                "env_vars must be a JSON object".to_owned(),
            ))
        }
    };

    if obj.len() > 200 {
        return Err(AppError::Validation(
            "Maximum of 200 environment variables allowed".to_owned(),
        ));
    }

    let mut result = Vec::new();
    for (key, value) in obj {
        if key.is_empty() || key.len() > 128 {
            return Err(AppError::Validation(format!(
                "Env var key '{key}' must be 1-128 characters"
            )));
        }
        if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(AppError::Validation(format!(
                "Env var key '{key}' contains invalid characters (use A-Z, a-z, 0-9, _)"
            )));
        }
        // What an environment file can set (systemd ignores such a name).
        if key.starts_with(|c: char| c.is_ascii_digit()) {
            return Err(AppError::Validation(format!("Env var key '{key}' must not start with a digit")));
        }
        let val_str = match value.as_str() {
            Some(s) => s.to_owned(),
            None => value.to_string(),
        };
        if val_str.len() > 4096 {
            return Err(AppError::Validation(format!(
                "Env var '{key}' value exceeds 4096 character limit"
            )));
        }
        if val_str.chars().any(is_noncharacter) {
            return Err(AppError::Validation(format!("Env var '{key}' value contains a character systemd does not accept")));
        }
        // Reject control characters to prevent systemd unit injection.
        if val_str.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
            return Err(AppError::Validation(format!(
                "Env var '{key}' value contains control characters (newline, carriage return, null)"
            )));
        }
        result.push((key.clone(), val_str));
    }
    Ok(result)
}

/// Undo a start whose app could not be recorded (MCP deploy tools: the row
/// failed after the unit ran): unit stopped,
/// disabled and removed with its environment file.
pub async fn discard_started_unit(unit: &str) {
    let _ = stop_systemd_unit(unit).await;
    let _ = disable_systemd_unit(unit).await;
    let _ = remove_systemd_unit(unit).await;
}

/// `systemctl is-active` says the unit is down. Anything else — running,
/// changing, or no answer at all — is not "stopped".
fn unit_state_is_down(state: &str) -> bool {
    matches!(state, "inactive" | "failed")
}

/// An app's STORED variables, for starting it: what 1.28.5 stored keeps
/// working. A pair the environment file cannot carry (a name with a digit
/// first, a name with other characters, a value with a line break) is left
/// out with a warning — never every variable. New input goes through
/// validate_env_vars.
fn stored_env_vars(env_vars: &serde_json::Value, digit_leading_ok: bool) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (key, value) in &env_entries(env_vars) {
        let val = match value.as_str() {
            Some(s) => s.to_owned(),
            None => value.to_string(),
        };
        let name_ok = !key.is_empty()
            && key.len() <= 128
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && (digit_leading_ok || !key.starts_with(|c: char| c.is_ascii_digit()));
        // A noncharacter: systemd refuses a whole environment file for it
        // (PM2 apps would take it, but one rule for both is simpler).
        if !name_ok || val.contains(['\n', '\r', '\0']) || val.chars().any(is_noncharacter) {
            tracing::warn!(key = %key.chars().take(64).collect::<String>(), "stored environment variable left out: the environment file cannot carry it");
            continue;
        }
        out.push((key.clone(), val));
    }
    out
}

/// The entries of a stored `apps.env_vars`: the object the panel writes, or
/// the `[[key, value], …]` array MCP deploys stored before 1.29 (migration
/// 20261125000000 converts such rows, this reads either). Anything else: none.
#[must_use]
pub fn env_entries(env_vars: &serde_json::Value) -> Vec<(String, serde_json::Value)> {
    match env_vars {
        serde_json::Value::Object(map) => map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|pair| match pair.as_array().map(Vec::as_slice) {
                Some([serde_json::Value::String(k), v]) => Some((k.clone(), v.clone())),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// [`env_entries`] as `(name, text)` pairs (a non-string value as its JSON).
#[must_use]
pub fn env_pairs_of(env_vars: &serde_json::Value) -> Vec<(String, String)> {
    env_entries(env_vars)
        .into_iter()
        .map(|(k, v)| {
            let text = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
            (k, text)
        })
        .collect()
}

/// Variables as the object `apps.env_vars` holds (`{"NAME": "value"}`).
#[must_use]
pub fn env_object(pairs: &[(String, String)]) -> serde_json::Value {
    serde_json::Value::Object(pairs.iter().map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone()))).collect())
}

/// Validate startup mode.
fn validate_startup_mode(mode: &str) -> Result<(), AppError> {
    match mode {
        "manual" | "auto" => Ok(()),
        _ => Err(AppError::Validation(
            "Startup mode must be 'manual' or 'auto'".to_owned(),
        )),
    }
}

/// Startup mode "auto": the app comes back by itself after a reboot.
/// Also the column default; NULL is read as auto.
pub const STARTUP_AUTO: &str = "auto";
/// Startup mode "manual": after a reboot the app stays stopped until the
/// user starts it.
pub const STARTUP_MANUAL: &str = "manual";

/// Whether the app is set to stay down after a reboot.
fn is_manual(startup_mode: Option<&str>) -> bool {
    startup_mode == Some(STARTUP_MANUAL)
}

/// Whether an app must come back by itself after a reboot: an Auto app that
/// is running. A stopped app stays stopped, which is what PM2 already does
/// with a stopped process (`pm2 resurrect` registers it without starting
/// it); systemd units match that by being disabled on Stop.
pub(crate) fn starts_at_boot(startup_mode: Option<&str>, status: Option<&str>) -> bool {
    !is_manual(startup_mode) && status == Some("running")
}

/// Names PM2 may know an app by: `<user>-<app>` (Apps page) or the bare app
/// name (the AI deploy tool).
fn pm2_names(system_user: &str, app_name: &str) -> [String; 2] {
    [process_name(system_user, app_name), app_name.to_owned()]
}

/// Validate runtime version (alphanumeric + dots, max 20 chars).
fn validate_runtime_version(version: &str) -> Result<(), AppError> {
    if version.is_empty() || version.len() > 20 {
        return Err(AppError::Validation(
            "Runtime version must be 1-20 characters".to_owned(),
        ));
    }
    if !version
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.')
    {
        return Err(AppError::Validation(
            "Runtime version may only contain letters, digits, and dots".to_owned(),
        ));
    }
    Ok(())
}

/// Validate a create app request.
fn validate_create_request(req: &CreateAppRequest) -> Result<(), AppError> {
    validate_app_name(&req.name)?;
    validate_app_type(&req.app_type)?;
    if let Some(ref ep) = req.entry_point {
        if req.app_type == "nodejs" {
            validate_node_entry(ep)?;
        } else if req.app_type == "python" {
            validate_python_entry(ep)?;
        } else {
            validate_entry_point(ep)?;
        }
    }
    if let Some(ref ev) = req.env_vars {
        validate_env_vars(ev)?;
    }
    if let Some(ref sm) = req.startup_mode {
        validate_startup_mode(sm)?;
    }
    if let Some(ref rv) = req.runtime_version {
        validate_runtime_version(rv)?;
    }
    if let Some(ref args) = req.args {
        validate_args(args)?;
    }
    Ok(())
}

// ── Port allocation ─────────────────────────────────────────────────

/// Ports in LISTEN state in a /proc/net/tcp or tcp6 table.
pub(crate) fn listening_ports(table: &str) -> Vec<i32> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let (_, local, _, state) = (f.next()?, f.next()?, f.next()?, f.next()?);
            if state != "0A" {
                return None;
            }
            i32::from_str_radix(local.rsplit_once(':')?.1, 16).ok()
        })
        .collect()
}

/// The PORT an app unit sets (`Environment=PORT=…`, quoted or not; the last
/// one wins, as in systemd).
pub(crate) fn unit_file_port(unit: &str) -> Option<i32> {
    unit.lines().rev().find_map(|l| {
        let rest = l.trim().strip_prefix("Environment=")?;
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        rest.strip_prefix("PORT=")?.trim_end_matches('"').trim().parse().ok()
    })
}

/// Ports listening now, IPv4 and IPv6 (the kernel's tables, whoever owns
/// the socket).
pub async fn listening_now() -> std::collections::HashSet<i32> {
    let mut set = std::collections::HashSet::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(t) = tokio::fs::read_to_string(table).await {
            set.extend(listening_ports(&t));
        }
    }
    set
}

/// App ports that no app row holds but that are taken all the same — kernel
/// and root facts only (no tenant file, no tenant PM2): a
/// listening socket, or the PORT of an `amira-app-*` unit (root's file; such
/// a unit comes back at boot). A PM2
/// orphan that is down now fails to bind later, which start_app reports.
pub async fn ports_held_outside_panel() -> std::collections::HashSet<i32> {
    let mut held = listening_now().await;
    if let Ok(mut dir) = tokio::fs::read_dir("/etc/systemd/system").await {
        while let Ok(Some(entry)) = dir.next_entry().await {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !(name.starts_with("amira-app-") && name.ends_with(".service")) {
                continue;
            }
            // Never through a link; a regular file of a sane size.
            let Ok(meta) = tokio::fs::symlink_metadata(entry.path()).await else { continue };
            if !meta.file_type().is_file() || meta.len() > 1 << 20 {
                continue;
            }
            let text = match tokio::fs::read_to_string(entry.path()).await {
                Ok(t) => Some(t),
                // 1.28.5 wrote units 0600 root: such a unit (an orphan the
                // migration leaves) is read through the root helper, so its
                // port is held also while it is down.
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => match name.strip_suffix(".service") {
                    Some(unit) => match read_app_unit(unit).await {
                        UnitFile::Bytes(b) => Some(String::from_utf8_lossy(&b).into_owned()),
                        _ => None,
                    },
                    None => None,
                },
                Err(_) => None,
            };
            if let Some(p) = text.as_deref().and_then(unit_file_port) {
                held.insert(p);
            }
        }
    }
    held.retain(|p| (APP_PORT_START..=APP_PORT_END).contains(p));
    held
}

/// Allocate a free port: the first in the range that no app row holds and
/// that is not taken outside the panel (`held`, [`ports_held_outside_panel`]).
async fn allocate_port(tx: &mut Transaction<'_, Postgres>, held: &std::collections::HashSet<i32>) -> Result<i32, AppError> {
    let used_ports: Vec<(i32,)> = sqlx::query_as(
        // Never a port a site still proxies to.
        "SELECT port FROM apps WHERE port IS NOT NULL AND status != 'deleted' UNION SELECT w.port FROM web_proxy_sites w WHERE w.port IS NOT NULL",
    )
    .fetch_all(&mut **tx)
    .await?;

    let used: std::collections::HashSet<i32> = used_ports.into_iter().map(|r| r.0).collect();

    for port in APP_PORT_START..=APP_PORT_END {
        if !used.contains(&port) && !held.contains(&port) {
            return Ok(port);
        }
    }

    Err(AppError::Conflict(
        "No free ports available for app deployment".to_owned(),
    ))
}

async fn sudo_realpath(path: &Path, allow_missing: bool) -> Result<PathBuf, AppError> {
    let output = crate::sudo::Sudo::new()
        .arg("realpath")
        .arg(if allow_missing { "-m" } else { "-e" })
        .arg("--")
        .arg(path)
        .output()
        .await
        .map_err(|e| AppError::Io(format!("failed to resolve app directory: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::Io(format!(
            "failed to resolve app directory: {stderr}"
        )));
    }

    let resolved = String::from_utf8(output.stdout)
        .map_err(|_| AppError::Io("realpath returned a non-UTF-8 app path".to_owned()))?;
    let resolved = resolved.trim_end_matches(['\r', '\n']);
    if resolved.is_empty() {
        return Err(AppError::Io(
            "realpath returned an empty app path".to_owned(),
        ));
    }
    Ok(PathBuf::from(resolved))
}

/// Create an app directory without giving a tenant-controlled symlink to a
/// root `mkdir`/recursive `chown` operation.
pub(crate) async fn prepare_app_directory(
    home_base: &str,
    system_user: &str,
    app_name: &str,
) -> Result<PathBuf, AppError> {
    crate::services::system_user::validate_username(system_user)?;
    validate_app_name(app_name)?;

    let configured_home = Path::new(home_base).join(system_user);
    let requested = configured_home.join("apps").join(app_name);
    let canonical_home = sudo_realpath(&configured_home, false).await?;
    let expected = canonical_home.join("apps").join(app_name);
    let resolved_before = sudo_realpath(&requested, true).await?;

    if resolved_before != expected {
        return Err(AppError::Validation(
            "App directory must not traverse symlinks outside its expected account path".to_owned(),
        ));
    }

    let output = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(system_user)
        .arg("--")
        .arg("mkdir")
        .args(["-p", "--"])
        .arg(&resolved_before)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("mkdir failed: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::SystemCommand(format!(
            "Failed to create app directory: {stderr}"
        )));
    }

    let resolved_after = sudo_realpath(&requested, false).await?;
    if resolved_after != expected {
        return Err(AppError::Validation(
            "App directory changed while it was being created".to_owned(),
        ));
    }

    Ok(resolved_after)
}

/// Resolve an app-relative file path, create its parent as the hosting user,
/// and reject any existing symlink that changes the expected canonical path.
// Used by the `deploy_binary` MCP tool.
pub(crate) async fn prepare_app_file_path(
    home_base: &str,
    system_user: &str,
    app_name: &str,
    relative_path: &str,
) -> Result<PathBuf, AppError> {
    validate_entry_point(relative_path)?;
    let app_dir = prepare_app_directory(home_base, system_user, app_name).await?;
    let expected = app_dir.join(relative_path);
    let resolved_before = sudo_realpath(&expected, true).await?;
    if resolved_before != expected {
        return Err(AppError::Validation(
            "App file path must not traverse a symlink".to_owned(),
        ));
    }

    let parent = expected
        .parent()
        .ok_or_else(|| AppError::Validation("App file path has no parent".to_owned()))?;
    let output = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(system_user)
        .arg("--")
        .arg("mkdir")
        .args(["-p", "--"])
        .arg(parent)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("mkdir failed: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "Failed to create app file parent: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    let resolved_after = sudo_realpath(&expected, true).await?;
    if resolved_after != expected {
        return Err(AppError::Validation(
            "App file path changed while its parent was being created".to_owned(),
        ));
    }
    Ok(expected)
}

fn map_app_insert_error(error: sqlx::Error, app_name: &str) -> AppError {
    if let sqlx::Error::Database(ref database_error) = error {
        match database_error.constraint() {
            Some("idx_apps_port_unique") => {
                return AppError::Conflict(
                    "The selected application port was allocated concurrently; retry the request"
                        .to_owned(),
                );
            }
            Some("idx_apps_domain_name_unique") => {
                return AppError::Conflict(format!(
                    "An app named '{app_name}' already exists on this domain"
                ));
            }
            _ => {}
        }
    }
    AppError::Database(error)
}

// ── PM2 app name ────────────────────────────────────────────────────

/// Generate a unique PM2/systemd app name: {system_user}-{app_name}
fn process_name(system_user: &str, app_name: &str) -> String {
    format!("{system_user}-{app_name}")
}

/// How an app is run: the one record start/stop/restart/suspend/unsuspend
/// and delete all follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Runner {
    /// A PM2 process of the site user, by its PM2 name.
    Pm2(String),
    /// A systemd unit (`amira-app-<user>-<app>`).
    Systemd(String),
}

impl Runner {
    fn kind(&self) -> &'static str {
        match self {
            Self::Pm2(_) => "pm2",
            Self::Systemd(_) => "systemd",
        }
    }
    fn name(&self) -> &str {
        match self {
            Self::Pm2(n) | Self::Systemd(n) => n,
        }
    }
}

/// Decide how an app runs from its record, or (an app recorded before the
/// runner column) from what is there: the PM2 process list. The panel names
/// PM2 processes `<user>-<app>`, the MCP deploy tools `<app>`; MCP Python
/// apps run under PM2, panel Python and binary apps under a systemd unit.
pub(crate) fn detect_runner(
    app_type: &str,
    system_user: &str,
    app_name: &str,
    recorded: (Option<&str>, Option<&str>),
    pm2_names: &[String],
) -> Runner {
    match recorded {
        (Some("pm2"), Some(n)) if !n.is_empty() => return Runner::Pm2(n.to_owned()),
        (Some("systemd"), Some(n)) if !n.is_empty() => return Runner::Systemd(n.to_owned()),
        _ => {}
    }
    let proc_name = process_name(system_user, app_name);
    let unit = format!("amira-app-{proc_name}");
    let in_pm2 = |n: &str| pm2_names.iter().any(|p| p == n);
    match app_type {
        "nodejs" => {
            if !in_pm2(&proc_name) && in_pm2(app_name) {
                Runner::Pm2(app_name.to_owned())
            } else {
                Runner::Pm2(proc_name)
            }
        }
        "python" => {
            if in_pm2(app_name) {
                Runner::Pm2(app_name.to_owned())
            } else if in_pm2(&proc_name) {
                Runner::Pm2(proc_name)
            } else {
                Runner::Systemd(unit)
            }
        }
        _ => Runner::Systemd(unit),
    }
}

/// The app's runner: recorded, or detected now and recorded.
pub(crate) async fn app_runner(db: &PgPool, app: &App, system_user: &str) -> Result<Runner, AppError> {
    if let (Some(_), Some(_)) = (&app.runner, &app.process_name) {
        return Ok(detect_runner(&app.app_type, system_user, &app.name, (app.runner.as_deref(), app.process_name.as_deref()), &[]));
    }
    let names = if matches!(app.app_type.as_str(), "nodejs" | "python") {
        pm2::process_names(system_user).await
    } else {
        Vec::new()
    };
    let runner = detect_runner(&app.app_type, system_user, &app.name, (None, None), &names);
    // A PM2 Python app that the old Start built a systemd unit for (on the
    // panel's ~/apps/<name>, which does not exist): that unit crash-loops.
    if let Runner::Pm2(_) = &runner {
        let stale = format!("amira-app-{}", process_name(system_user, &app.name));
        if unit_file_exists(&stale).await {
            let _ = stop_systemd_unit(&stale).await;
            let _ = disable_systemd_unit(&stale).await;
            let _ = remove_systemd_unit(&stale).await;
        }
    }
    record_runner(db, app.id, &runner).await?;
    Ok(runner)
}

/// Store how the app is run.
pub(crate) async fn record_runner(db: &PgPool, app_id: Uuid, runner: &Runner) -> Result<(), AppError> {
    sqlx::query("UPDATE apps SET runner = $2, process_name = $3, updated_at = NOW() WHERE id = $1")
        .bind(app_id)
        .bind(runner.kind())
        .bind(runner.name())
        .execute(db)
        .await?;
    Ok(())
}

// ── CRUD operations ─────────────────────────────────────────────────

/// List all apps for an account, optionally filtered by domain.
/// If `is_admin` is true and `domain_id` is None, returns all apps across all accounts.
pub async fn list_apps(
    db: &PgPool,
    account_id: Uuid,
    domain_id: Option<Uuid>,
    is_admin: bool,
) -> Result<Vec<App>, AppError> {
    let apps = match (domain_id, is_admin) {
        (Some(did), _) => {
            sqlx::query_as::<_, App>(
                "SELECT * FROM apps WHERE account_id = $1 AND domain_id = $2 AND status != 'deleted' ORDER BY created_at DESC",
            )
            .bind(account_id)
            .bind(did)
            .fetch_all(db)
            .await?
        }
        (None, true) => {
            sqlx::query_as::<_, App>(
                "SELECT * FROM apps WHERE status != 'deleted' ORDER BY created_at DESC",
            )
            .fetch_all(db)
            .await?
        }
        (None, false) => {
            sqlx::query_as::<_, App>(
                "SELECT * FROM apps WHERE account_id = $1 AND status != 'deleted' ORDER BY created_at DESC",
            )
            .bind(account_id)
            .fetch_all(db)
            .await?
        }
    };
    Ok(apps)
}

/// Get a single app by ID, scoped to account and optionally domain.
pub async fn get_app(db: &PgPool, app_id: Uuid, account_id: Uuid) -> Result<App, AppError> {
    sqlx::query_as::<_, App>(
        "SELECT * FROM apps WHERE id = $1 AND account_id = $2 AND status != 'deleted'",
    )
    .bind(app_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Get a single app by ID, scoped to account and domain.
pub async fn get_app_for_domain(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
    domain_id: Uuid,
) -> Result<App, AppError> {
    sqlx::query_as::<_, App>(
        "SELECT * FROM apps WHERE id = $1 AND account_id = $2 AND domain_id = $3 AND status != 'deleted'",
    )
    .bind(app_id)
    .bind(account_id)
    .bind(domain_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Create a new app deployment.
pub async fn create_app(
    db: &PgPool,
    account_id: Uuid,
    domain_id: Uuid,
    req: CreateAppRequest,
    paths: &PathsConfig,
) -> Result<App, AppError> {
    validate_create_request(&req)?;

    // Check account status and plan permissions.
    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;

    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    // Do not rely on route middleware: every caller must prove that the
    // requested domain belongs to the account receiving the app.
    let domain_name: String =
        sqlx::query_scalar("SELECT domain FROM domains WHERE id = $1 AND account_id = $2")
            .bind(domain_id)
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;
    // A website goes to one app: not while it is sent to a local app. The
    // domain's app lock is held until the row and the proxy are written.
    let _claim = crate::services::local_proxy::claim_for_proxy(db, domain_id).await?;

    // Check plan allows this app type.
    if let Some(plan_id) = account.plan_id {
        let plan = sqlx::query_as::<_, crate::models::Plan>("SELECT * FROM plans WHERE id = $1")
            .bind(plan_id)
            .fetch_optional(db)
            .await?;

        if let Some(plan) = plan {
            match req.app_type.as_str() {
                "nodejs" if !plan.allow_nodejs => {
                    return Err(AppError::Forbidden);
                }
                "python" if !plan.allow_python => {
                    return Err(AppError::Forbidden);
                }
                "binary" if !plan.allow_binary_apps => {
                    return Err(AppError::Forbidden);
                }
                _ => {}
            }
        }
    }

    let system_user = account.system_username.as_deref().ok_or_else(|| {
        AppError::BadRequest("Account has no system user — cannot deploy app".to_owned())
    })?;
    prepare_app_directory(&paths.home_base, system_user, &req.name).await?;

    let entry_point = req
        .entry_point
        .unwrap_or_else(|| default_entry_point(&req.app_type));
    let runtime_version = req.runtime_version;
    let startup_mode = req.startup_mode.unwrap_or_else(|| STARTUP_AUTO.to_owned());

    // Ports taken outside the app rows (read before the lock: it scans the
    // kernel's socket tables and the app unit files).
    let held = ports_held_outside_panel().await;
    // Lock across the authoritative count/name checks, port allocation, and
    // insert. The partial unique indexes remain a final database backstop.
    // Tried, not waited for, while the domain's claim is held: a waiter
    // would hold a pooled connection doing nothing.
    let mut tx = db.begin().await?;
    let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(APP_CREATION_LOCK_ID)
        .fetch_one(&mut *tx)
        .await?;
    if !got {
        return Err(AppError::Conflict("Another app is being created right now; try again in a moment.".to_owned()));
    }

    let count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM apps WHERE account_id = $1 AND status != 'deleted'")
            .bind(account_id)
            .fetch_one(&mut *tx)
            .await?;
    if count.0 >= MAX_APPS_PER_ACCOUNT {
        return Err(AppError::Conflict(format!(
            "Maximum of {MAX_APPS_PER_ACCOUNT} apps per account reached"
        )));
    }

    let existing: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM apps WHERE domain_id = $1 AND name = $2 AND status != 'deleted'",
    )
    .bind(domain_id)
    .bind(&req.name)
    .fetch_optional(&mut *tx)
    .await?;
    if existing.is_some() {
        return Err(AppError::Conflict(format!(
            "An app named '{}' already exists on this domain",
            req.name
        )));
    }

    let port = allocate_port(&mut tx, &held).await?;

    // Insert into DB.
    let app = sqlx::query_as::<_, App>(
        r#"INSERT INTO apps (account_id, domain_id, name, app_type, runtime_version, entry_point, port, env_vars, status, startup_mode, args)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'stopped', $9, $10)
           RETURNING *"#,
    )
    .bind(account_id)
    .bind(domain_id)
    .bind(&req.name)
    .bind(&req.app_type)
    .bind(&runtime_version)
    .bind(&entry_point)
    .bind(port)
    .bind(&req.env_vars.unwrap_or(serde_json::json!({})))
    .bind(&startup_mode)
    .bind(&req.args)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| map_app_insert_error(error, &req.name))?;
    tx.commit().await?;

    // Set up Nginx reverse proxy for this app using the actual domain name.
    if let Err(e) = setup_proxy(paths, &domain_name, port).await {
        tracing::warn!(error = %e, "Failed to set up Nginx proxy for app (non-fatal)");
    }

    Ok(app)
}

/// Update an existing app.
pub async fn update_app(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
    req: UpdateAppRequest,
) -> Result<App, AppError> {
    let existing = get_app(db, app_id, account_id).await?;

    if let Some(ref ep) = req.entry_point {
        if existing.app_type == "nodejs" {
            validate_node_entry(ep)?;
        } else if existing.app_type == "python" {
            validate_python_entry(ep)?;
        } else {
            validate_entry_point(ep)?;
        }
    }
    if let Some(ref ev) = req.env_vars {
        validate_env_vars(ev)?;
    }
    if let Some(ref sm) = req.startup_mode {
        validate_startup_mode(sm)?;
    }
    let mode_changed = req.startup_mode.is_some()
        && is_manual(req.startup_mode.as_deref()) != is_manual(existing.startup_mode.as_deref());
    if let Some(ref args) = req.args {
        validate_args(args)?;
    }
    if let Some(ref hcp) = req.health_check_path {
        if !hcp.starts_with('/') {
            return Err(AppError::Validation(
                "health_check_path must start with '/'".to_owned(),
            ));
        }
        if hcp.len() > 255 {
            return Err(AppError::Validation(
                "health_check_path must not exceed 255 characters".to_owned(),
            ));
        }
        if hcp.contains("..") {
            return Err(AppError::Validation(
                "health_check_path must not contain '..'".to_owned(),
            ));
        }
        if hcp.chars().any(|c| c.is_ascii_control()) {
            return Err(AppError::Validation(
                "health_check_path must not contain control characters".to_owned(),
            ));
        }
    }

    let entry_point = req.entry_point.or(existing.entry_point);
    let env_vars = req.env_vars.or(existing.env_vars);
    let startup_mode = req.startup_mode.or(existing.startup_mode);
    let runtime_version = req.runtime_version.or(existing.runtime_version);
    let args = req.args.or(existing.args);
    let health_check_path = req.health_check_path.or(existing.health_check_path);

    let app = sqlx::query_as::<_, App>(
        r#"UPDATE apps
           SET entry_point = $1, env_vars = $2, startup_mode = $3, runtime_version = $4,
               args = $5, health_check_path = $6, updated_at = NOW()
           WHERE id = $7 AND account_id = $8
           RETURNING *"#,
    )
    .bind(&entry_point)
    .bind(&env_vars)
    .bind(&startup_mode)
    .bind(&runtime_version)
    .bind(&args)
    .bind(&health_check_path)
    .bind(app_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // A new startup mode applies at once, not at the next start.
    if mode_changed {
        apply_startup_mode(db, &app).await?;
    }

    Ok(app)
}

/// Advisory lock namespace of a domain's app lifecycle (start, restart,
/// domain delete), keyed by the domain.
pub(crate) const DOMAIN_APPS_LOCK_NS: i32 = 4_829_372;

/// Take the domain's app lock in `tx` (released when it ends).
pub(crate) async fn lock_domain_apps(tx: &mut Transaction<'_, Postgres>, domain_id: Uuid) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2::text))")
        .bind(DOMAIN_APPS_LOCK_NS)
        .bind(domain_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// The domain's app lock held in a transaction of its own, for an MCP deploy:
/// from before it looks for the app until it has started the process,
/// written the row and the proxy, so a domain delete cannot run between
/// its reservation and its row. The domain must still exist once the lock
/// is held.
pub async fn hold_domain_apps(db: &PgPool, domain_id: Uuid) -> Result<Transaction<'static, Postgres>, AppError> {
    let mut tx = db.begin().await?;
    lock_domain_apps(&mut tx, domain_id).await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM domains WHERE id = $1)")
        .bind(domain_id)
        .fetch_one(&mut *tx)
        .await?;
    if !exists {
        return Err(AppError::NotFound);
    }
    Ok(tx)
}

/// The app's domain lock in a transaction of its own, after which the app
/// must still exist (its domain may have been deleted while it waited).
async fn lock_domain_apps_for(db: &PgPool, app: &App) -> Result<Transaction<'static, Postgres>, AppError> {
    let mut tx = db.begin().await?;
    lock_domain_apps(&mut tx, app.domain_id).await?;
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM apps WHERE id = $1 AND status <> 'deleted')")
        .bind(app.id)
        .fetch_one(&mut *tx)
        .await?;
    if !exists {
        return Err(AppError::NotFound);
    }
    Ok(tx)
}

/// Stop an app's processes and remove its unit and environment file: for
/// deleting the app, and for deleting its domain (the domain's rows go with
/// ON DELETE CASCADE, and no unit may keep listening on a port the next app
/// can be given).
pub async fn stop_app_processes(db: &PgPool, app: &App, system_user: &str) {
    let proc_name = process_name(system_user, &app.name);
    match app.app_type.as_str() {
        "nodejs" => {
            let deleted = pm2::delete_app_processes(
                system_user,
                &[proc_name.clone(), app.name.clone()],
                // By name only: a process that merely
                // shares the port is not this app's.
                None,
            )
            .await;
            tracing::info!(app = %app.name, ?deleted, "PM2 processes deleted");
        }
        "python" | "binary" => {
            // The recorded runner decides: a PM2 Python app (MCP
            // deploy_python) has no systemd unit, and stopping the unit
            // anyway logged two warnings about a unit that never existed.
            let runner = app_runner(db, &app, system_user)
                .await
                .unwrap_or_else(|_| Runner::Systemd(format!("amira-app-{proc_name}")));
            match &runner {
                Runner::Systemd(unit) => {
                    let _ = stop_systemd_unit(unit).await;
                    let _ = disable_systemd_unit(unit).await;
                    let _ = remove_systemd_unit(unit).await;
                }
                Runner::Pm2(_) => {}
            }
            // A PM2 app, or leftovers of one (only names that exist are
            // touched by delete_app_processes).
            let deleted = pm2::delete_app_processes(
                system_user,
                &[proc_name.clone(), app.name.clone()],
                // By name only: a process that merely
                // shares the port is not this app's.
                None,
            )
            .await;
            if !deleted.is_empty() {
                tracing::info!(app = %app.name, ?deleted, "PM2 processes deleted");
            }
        }
        _ => {}
    }
}

/// [`stop_app_processes`], then an error when its unit still runs (a domain
/// delete keeps the row then: the port must not go back to the pool while a
/// process listens on it).
pub async fn stop_app_processes_checked(db: &PgPool, app: &App, system_user: &str) -> Result<(), AppError> {
    stop_app_processes(db, app, system_user).await;
    if matches!(app.app_type.as_str(), "python" | "binary") {
        let unit = format!("amira-app-{}", process_name(system_user, &app.name));
        // `is-active` needs no root. (A raw `sudo -n /usr/bin/systemctl`
        // matches no sudo rule — systemctl goes through the root helper —
        // so it never answered and every delete of a domain with such an
        // app was refused as "may still run".)
        let out = tokio::process::Command::new("systemctl")
            .args(["is-active", "--", &unit])
            .output()
            .await
            .map_err(|e| AppError::SystemCommand(format!("systemctl is-active {unit}: {e}")))?;
        let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        // Fail closed: only a unit known to be down
        // counts as stopped — a refused or failed query is no answer.
        if !unit_state_is_down(&state) {
            return Err(AppError::SystemCommand(format!(
                "the app {} may still run ({unit}: {}{})",
                app.name,
                if state.is_empty() { "no answer" } else { state.as_str() },
                {
                    let err: String = String::from_utf8_lossy(&out.stderr).trim().chars().take(200).map(|c| if c == '\n' { ' ' } else { c }).collect();
                    if err.is_empty() { err } else { format!(": {err}") }
                }
            )));
        }
    }
    // Node.js apps, and Python apps deployed through MCP, run under PM2.
    if matches!(app.app_type.as_str(), "nodejs" | "python") {
        let names = [process_name(system_user, &app.name), app.name.clone()];
        let left = pm2::remaining_processes(system_user, &names, None).await?;
        if !left.is_empty() {
            return Err(AppError::SystemCommand(format!("the app {} did not stop (PM2 still lists {})", app.name, left.join(", "))));
        }
        if let Some(port) = app.port {
            let other = pm2::remaining_processes(system_user, &[], Some(port)).await?;
            if !other.is_empty() {
                return Err(AppError::Conflict(format!(
                    "port {port} of the app {} is used by another PM2 process of the account ({}); it was not stopped: stop it yourself",
                    app.name,
                    other.len()
                )));
            }
        }
    }
    Ok(())
}

/// Delete an app — stop process, remove from PM2/systemd, soft-delete in DB.
pub async fn delete_app(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
    paths: &PathsConfig,
) -> Result<(), AppError> {
    let app = get_app(db, app_id, account_id).await?;

    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;

    let system_user = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))?;
    stop_app_processes(db, &app, system_user).await;

    // The site goes back to what still serves the domain only when the app
    // IS what it serves now, through the same detach as containers and
    // stacks: the current-backend check, the shared choice (the local proxy,
    // a container, another app, else the files), the domain's lock held
    // until the row lets the port go, and nothing released when the web
    // server refuses.
    let soft_delete = || async {
        sqlx::query("UPDATE apps SET status = 'deleted', updated_at = NOW() WHERE id = $1")
            .bind(app_id)
            .execute(db)
            .await?;
        Ok::<(), AppError>(())
    };
    match app.port.and_then(|p| u16::try_from(p).ok()) {
        Some(port) => crate::services::site_backends::detach_and_release(db, paths, app.domain_id, &[port], soft_delete)
            .await
            .map_err(|e| AppError::Conflict(format!("The app was stopped, but its website could not be written back yet ({e}); delete it again.")))?,
        None => soft_delete().await?,
    }
    // Its port is free now: a load balancer of the account pointing at it
    // must not reach whatever takes the port next.
    crate::services::load_balancer::spawn_recheck_loopback_backends(db.clone(), paths.clone());

    Ok(())
}

// ── Process lifecycle ───────────────────────────────────────────────

/// Start an app.
pub async fn start_app(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
    paths: &PathsConfig,
) -> Result<App, AppError> {
    let app = get_app(db, app_id, account_id).await?;
    // Held to the end: a domain delete waits, and one that ran before finds
    // its way here as "not found".
    let _domain_lock = lock_domain_apps_for(db, &app).await?;

    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;

    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    let system_user = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))?;

    let entry_point = app.entry_point.as_deref().unwrap_or("index.js");
    let port = app.port.unwrap_or(APP_PORT_START);
    let app_dir = format!("{}/{}/apps/{}", paths.home_base, system_user, app.name);
    let proc_name = process_name(system_user, &app.name);
    let runner = app_runner(db, &app, system_user).await?;

    // "Running" is what the record says; an app that died (or was stopped
    // behind the panel's back) must be startable again.
    if app.status.as_deref() == Some("running") && runner_alive(system_user, &runner).await {
        return Err(AppError::Conflict("App is already running".to_owned()));
    }

    // A port another process holds: the app can never bind it, and a start
    // that "works" for three seconds would show it running while it
    // crash-loops.
    if port_in_use(port, std::time::Duration::ZERO).await && !own_process_runs(&app.app_type, system_user, &proc_name).await {
        return Err(AppError::Conflict(format!(
            "Port {port} of this app is in use by another process (an app left by a deleted domain? see /var/lib/amira-solo/orphan-apps.txt). Stop that process first."
        )));
    }

    // Parse env vars.
    let env_pairs = match &app.env_vars {
        // PM2 passes a JSON object (a name like 1KEY works there); systemd's
        // environment file cannot carry it.
        Some(v) => stored_env_vars(v, app.app_type == "nodejs"),
        _ => Vec::new(),
    };

    let pm2_known = match &runner {
        Runner::Pm2(n) => pm2::process_names(system_user).await.contains(n),
        Runner::Systemd(_) => false,
    };
    match app.app_type.as_str() {
        // A PM2 process PM2 already knows (an MCP deploy, or a stopped
        // panel app): start that process as it was defined.
        // A panel Node.js app: started again from a fresh ecosystem file,
        // so its current environment applies (a plain `pm2 restart`
        // keeps the environment the process was first started with).
        "nodejs" if pm2_known && runner.name() == proc_name => {
            let _ = pm2::delete(system_user, &proc_name).await;
            pm2::start(system_user, &proc_name, entry_point, &app_dir, port, &env_pairs).await?;
            save_pm2_list(db, system_user).await?;
            let _ = pm2::ensure_startup(system_user).await;
        }
        _ if pm2_known => {
            pm2::restart(system_user, runner.name()).await?;
            save_pm2_list(db, system_user).await?;
            let _ = pm2::ensure_startup(system_user).await;
        }
        // An MCP-deployed PM2 app PM2 has forgotten: its folder and command
        // are not the panel's ~/apps/<name>, so it is not rebuilt from here.
        // When its files are still in its site's folder
        // it is started there again, with the environment of its record.
        "python" | "nodejs" if matches!(&runner, Runner::Pm2(n) if *n != proc_name) || (app.app_type == "python" && matches!(runner, Runner::Pm2(_))) => {
            let Some(cwd) = site_app_folder(db, &app, system_user, runner.name(), paths).await? else {
                return Err(AppError::Conflict(format!(
                    "PM2 no longer knows the app '{}': deploy it again",
                    app.name
                )));
            };
            start_site_app(&app, system_user, runner.name(), &cwd).await?;
            save_pm2_list(db, system_user).await?;
            let _ = pm2::ensure_startup(system_user).await;
        }
        "nodejs" => {
            pm2::start(
                system_user,
                &proc_name,
                entry_point,
                &app_dir,
                port,
                &env_pairs,
            )
            .await?;
            // Online three seconds later, and listening.
            // Watched for the whole wait: online at
            // 3 s, still online with no new restart until it listens (or 15 s).
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            if !node_stays_up(system_user, &proc_name, port).await {
                let _ = pm2::stop(system_user, &proc_name).await;
                let log = pm2::plain_log(&pm2::logs(system_user, &proc_name, 12).await.unwrap_or_default());
                return Err(AppError::Validation(format!(
                    "The app did not stay running (PM2 does not list it online, or it restarted). Last log lines:\n{}",
                    if log.is_empty() { "(none)".to_owned() } else { log }
                )));
            }
            save_pm2_list(db, system_user).await?;
            // Ensure PM2 auto-starts on reboot for this user (idempotent).
            let _ = pm2::ensure_startup(system_user).await;
        }
        "python" => {
            create_python_systemd_unit(
                &proc_name,
                system_user,
                entry_point,
                &app_dir,
                port,
                &env_pairs,
            )
            .await?;
            start_systemd_unit(&format!("amira-app-{proc_name}")).await?;
            verify_unit_started(&format!("amira-app-{proc_name}"), app.port.unwrap_or(APP_PORT_START)).await?;
            set_unit_boot_logged(&format!("amira-app-{proc_name}"), !is_manual(app.startup_mode.as_deref())).await;
        }
        "binary" => {
            let entry = app.entry_point.as_deref().unwrap_or(&app.name);
            prepare_binary_entry(system_user, &app_dir, entry, &app.name).await?;
            create_binary_systemd_unit(
                &proc_name,
                system_user,
                entry,
                &app_dir,
                port,
                app.args.as_deref(),
                &env_pairs,
            )
            .await?;
            start_systemd_unit(&format!("amira-app-{proc_name}")).await?;
            verify_unit_started(&format!("amira-app-{proc_name}"), app.port.unwrap_or(APP_PORT_START)).await?;
            set_unit_boot_logged(&format!("amira-app-{proc_name}"), !is_manual(app.startup_mode.as_deref())).await;
        }
        other => {
            return Err(AppError::BadRequest(format!(
                "Unsupported app type: {other}"
            )));
        }
    }

    // If DB update fails, best-effort stop the process we just started.
    let db_result = sqlx::query_as::<_, App>(
        "UPDATE apps SET status = 'running', updated_at = NOW() WHERE id = $1 RETURNING *",
    )
    .bind(app_id)
    .fetch_one(db)
    .await;

    match db_result {
        Ok(app) => Ok(app),
        Err(e) => {
            tracing::error!(error = %e, "DB update failed after start, compensating stop");
            // The row is gone (its domain was deleted meanwhile):
            // nothing of the app may stay, not even at boot.
            let gone = matches!(e, sqlx::Error::RowNotFound);
            match app.app_type.as_str() {
                "nodejs" if gone => {
                    let _ = pm2::delete_app_processes(system_user, &[proc_name.clone()], None).await;
                }
                "nodejs" => {
                    let _ = pm2::stop(system_user, &proc_name).await;
                }
                "python" | "binary" if gone => discard_started_unit(&format!("amira-app-{proc_name}")).await,
                "python" | "binary" => {
                    let _ = stop_systemd_unit(&format!("amira-app-{proc_name}")).await;
                }
                _ => {}
            }
            Err(AppError::Database(e))
        }
    }
}

/// Stop an app.
pub async fn stop_app(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
    paths: &PathsConfig,
) -> Result<App, AppError> {
    let app = get_app(db, app_id, account_id).await?;

    if app.status.as_deref() == Some("stopped") {
        return Err(AppError::Conflict("App is already stopped".to_owned()));
    }

    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;

    let system_user = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))?;
    let proc_name = process_name(system_user, &app.name);

    match app_runner(db, &app, system_user).await? {
        Runner::Pm2(name) => {
            // A process PM2 no longer has is stopped already.
            if pm2::process_names(system_user).await.contains(&name) {
                pm2::stop(system_user, &name).await?;
            }
            save_pm2_list(db, system_user).await?;
        }
        Runner::Systemd(unit) => {
            stop_systemd_unit(&unit).await?;
            // Stopped stays stopped across a reboot, whatever the mode.
            set_unit_boot_logged(&unit, false).await;
        }
    }

    let app = sqlx::query_as::<_, App>(
        "UPDATE apps SET status = 'stopped', updated_at = NOW() WHERE id = $1 RETURNING *",
    )
    .bind(app_id)
    .fetch_one(db)
    .await?;

    Ok(app)
}

/// Restart an app.
pub async fn restart_app(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
    paths: &PathsConfig,
) -> Result<App, AppError> {
    let app = get_app(db, app_id, account_id).await?;
    let _domain_lock = lock_domain_apps_for(db, &app).await?;

    if app.status.as_deref() == Some("stopped") {
        return Err(AppError::Conflict(
            "App is stopped. Use start instead of restart.".to_owned(),
        ));
    }

    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;

    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    let system_user = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))?;

    match app_runner(db, &app, system_user).await? {
        Runner::Pm2(name) => {
            if !pm2::process_names(system_user).await.contains(&name) {
                return Err(AppError::Conflict(format!(
                    "PM2 no longer knows the app '{}': start or deploy it again",
                    app.name
                )));
            }
            let proc_name = process_name(system_user, &app.name);
            if app.app_type == "nodejs" && name == proc_name {
                // The app's current environment applies on restart
                // (a plain `pm2 restart` keeps the one it was started with).
                let env_pairs = match &app.env_vars {
                    Some(v) => stored_env_vars(v, app.app_type == "nodejs"),
                    _ => Vec::new(),
                };
                let entry_point = app.entry_point.as_deref().unwrap_or("index.js");
                let port = app.port.unwrap_or(APP_PORT_START);
                let app_dir = format!("{}/{}/apps/{}", paths.home_base, system_user, app.name);
                let _ = pm2::delete(system_user, &name).await;
                pm2::start(system_user, &name, entry_point, &app_dir, port, &env_pairs).await?;
            } else if matches!(app.app_type.as_str(), "nodejs" | "python") {
                // An MCP-deployed PM2 app (its PM2 name is not the
                // panel's): same environment rule, from PM2's own definition.
                let env_pairs = match &app.env_vars {
                    Some(v) => stored_env_vars(v, app.app_type == "nodejs"),
                    _ => Vec::new(),
                };
                pm2::restart_with_env(system_user, &name, app.port.unwrap_or(APP_PORT_START), &env_pairs).await?;
            } else {
                pm2::restart(system_user, &name).await?;
            }
            save_pm2_list(db, system_user).await?;
        }
        Runner::Systemd(unit) => {
            let proc_name = process_name(system_user, &app.name);
            let app_dir = format!("{}/{}/apps/{}", paths.home_base, system_user, app.name);
            let port = app.port.unwrap_or(APP_PORT_START);
            let env_pairs = match &app.env_vars {
                Some(v) => stored_env_vars(v, app.app_type == "nodejs"),
                _ => Vec::new(),
            };
            if app.app_type == "binary" {
                let entry = app.entry_point.as_deref().unwrap_or(&app.name);
                prepare_binary_entry(system_user, &app_dir, entry, &app.name).await?;
                // The unit is written again so the current environment applies.
                if unit == format!("amira-app-{proc_name}") {
                    create_binary_systemd_unit(&proc_name, system_user, entry, &app_dir, port, app.args.as_deref(), &env_pairs)
                        .await?;
                }
            } else if app.app_type == "python" && unit == format!("amira-app-{proc_name}") {
                let entry = app.entry_point.as_deref().unwrap_or("index.js");
                create_python_systemd_unit(&proc_name, system_user, entry, &app_dir, port, &env_pairs).await?;
            }
            restart_systemd_unit(&unit).await?;
            verify_unit_started(&unit, port).await?;
            set_unit_boot_logged(&unit, !is_manual(app.startup_mode.as_deref())).await;
        }
    }

    let app = sqlx::query_as::<_, App>(
        "UPDATE apps SET status = 'running', updated_at = NOW() WHERE id = $1 RETURNING *",
    )
    .bind(app_id)
    .fetch_one(db)
    .await?;

    Ok(app)
}

/// Get logs for an app.
pub async fn get_logs(
    db: &PgPool,
    app_id: Uuid,
    account_id: Uuid,
    paths: &PathsConfig,
    lines: u32,
) -> Result<String, AppError> {
    let app = get_app(db, app_id, account_id).await?;

    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;

    let system_user = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))?;
    let proc_name = process_name(system_user, &app.name);

    match app.app_type.as_str() {
        "nodejs" => pm2::logs(system_user, &proc_name, lines).await,
        "python" | "binary" => {
            let unit = format!("amira-app-{proc_name}");
            let lines_str = lines.to_string();
            // Argument order must match the sudoers rule
            // `journalctl --unit=* --no-pager *` exactly.
            let unit_arg = format!("--unit={unit}");
            let output = crate::sudo::Sudo::new()
                .args([
                    "journalctl",
                    &unit_arg,
                    "--no-pager",
                    "-n",
                    &lines_str,
                    "-o",
                    "short-iso",
                ])
                .output()
                .await
                .map_err(|e| AppError::SystemCommand(format!("Failed to read journalctl: {e}")))?;
            Ok(String::from_utf8_lossy(&output.stdout).to_string())
        }
        _ => Err(AppError::BadRequest("Unsupported app type".to_owned())),
    }
}

// ── Boot behaviour (startup mode) ───────────────────────────────────

/// PM2 names of the user's Manual apps.
async fn manual_pm2_names(db: &PgPool, system_user: &str) -> Result<Vec<String>, AppError> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT a.name FROM apps a JOIN accounts ac ON ac.id = a.account_id \
         WHERE ac.system_username = $1 AND a.status <> 'deleted' AND a.startup_mode = 'manual'",
    )
    .bind(system_user)
    .fetch_all(db)
    .await?;
    Ok(names.iter().flat_map(|n| pm2_names(system_user, n)).collect())
}

/// Keep the user's Manual apps from being started by `pm2 resurrect` at
/// boot (they stay known to PM2, stopped). Needed after every `pm2 save`.
/// Suspension: stop every running app of the account and remember which, so
/// unsuspend starts exactly those. Then stop whatever else PM2 still runs for
/// the user and save that list, so nothing comes back at boot while the
/// account is suspended. Best effort: each failure is logged.
pub async fn stop_for_suspension(db: &PgPool, account_id: Uuid, paths: &PathsConfig) {
    let running: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM apps WHERE account_id = $1 AND status = 'running'",
    )
    .bind(account_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for id in running {
        let _ = sqlx::query("UPDATE apps SET stopped_by_suspension = TRUE WHERE id = $1")
            .bind(id)
            .execute(db)
            .await;
        if let Err(e) = stop_app(db, id, account_id, paths).await {
            tracing::warn!(error = %e, %id, "could not stop a suspended account's app");
        }
    }
    let system_user: Option<String> =
        sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten()
            .flatten();
    if let Some(user) = system_user {
        if tokio::fs::metadata(format!("/home/{user}/.pm2")).await.is_ok()
            || run_as_user_ok(&user, &["test", "-d", &format!("/home/{user}/.pm2")]).await
        {
            if let Err(e) = pm2::stop_all(&user).await {
                tracing::debug!(user, error = %e, "pm2 stop all after suspension");
            }
            if let Err(e) = pm2::save(&user).await {
                tracing::warn!(user, error = %e, "PM2 list not saved after suspension");
            }
        }
    }
}

async fn run_as_user_ok(user: &str, args: &[&str]) -> bool {
    crate::services::system_user::run_as_user(user, args).await.is_ok()
}

/// Unsuspend: start again the apps [`stop_for_suspension`] stopped.
pub async fn start_after_suspension(db: &PgPool, account_id: Uuid, paths: &PathsConfig) {
    let stopped: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE apps SET stopped_by_suspension = FALSE \
         WHERE account_id = $1 AND stopped_by_suspension AND status IS DISTINCT FROM 'deleted' RETURNING id",
    )
    .bind(account_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for id in stopped {
        if let Err(e) = start_app(db, id, account_id, paths).await {
            tracing::warn!(error = %e, %id, "could not start an app after unsuspend");
        }
    }
}

pub(crate) async fn hold_manual_pm2_apps(db: &PgPool, system_user: &str) -> Result<(), AppError> {
    let held = manual_pm2_names(db, system_user).await?;
    pm2::hold_at_boot(system_user, &held).await
}

/// Whether what runs the app is up: its PM2 process is online (or on its
/// way), or its unit is active.
async fn runner_alive(system_user: &str, runner: &Runner) -> bool {
    match runner {
        Runner::Pm2(name) => pm2::procs(system_user).await.unwrap_or_default().iter().any(|p| p.name == *name && p.alive),
        Runner::Systemd(unit) => unit_is_active(unit).await,
    }
}

async fn unit_is_active(unit: &str) -> bool {
    tokio::process::Command::new("systemctl").args(["is-active", "--quiet", unit]).status().await.is_ok_and(|s| s.success())
}

/// An app no process runs is started in its site's folder only when that
/// folder holds it and the panel's own `apps/<name>` folder does not.
pub(crate) fn lives_in_site_folder(in_panel_folder: bool, in_site_folder: bool) -> bool {
    !in_panel_folder && in_site_folder
}

/// The site folder of an app an MCP deploy put there (PM2 name = the app's
/// name), when its files are still there: the entry point (Node.js) or its
/// ecosystem file (Python: `~/.amira-pm2/<name>.config.cjs`, or the one
/// older releases left in the site's folder).
async fn site_app_folder(db: &PgPool, app: &App, system_user: &str, pm2_name: &str, paths: &PathsConfig) -> Result<Option<String>, AppError> {
    let row: Option<(String, Option<String>)> = sqlx::query_as("SELECT domain, document_root FROM domains WHERE id = $1")
        .bind(app.domain_id)
        .fetch_optional(db)
        .await?;
    let Some((domain, document_root)) = row else { return Ok(None) };
    let docroot = document_root
        .filter(|d| d.starts_with(&format!("{}/{system_user}/", paths.home_base)))
        .unwrap_or_else(|| format!("{}/{}/public_html/{}", paths.home_base, system_user, domain));
    let app_dir = format!("{}/{}/apps/{}", paths.home_base, system_user, app.name);
    let mark = if app.app_type == "nodejs" { app.entry_point.as_deref().unwrap_or("index.js").to_owned() } else { "ecosystem.config.cjs".to_owned() };
    let in_panel = pm2::read_as_tenant(system_user, &format!("{app_dir}/{mark}")).await.is_some();
    let in_site = if app.app_type == "nodejs" {
        pm2::read_as_tenant(system_user, &format!("{docroot}/{mark}")).await.is_some()
    } else {
        pm2::read_as_tenant(system_user, &pm2::ecosystem_path(system_user, pm2_name)).await.is_some()
            || pm2::read_as_tenant(system_user, &format!("{docroot}/{mark}")).await.is_some()
    };
    Ok(lives_in_site_folder(in_panel, in_site).then_some(docroot))
}

/// (Re)start an app an MCP deploy put into a site's folder, under its PM2
/// name, with the environment of its record.
async fn start_site_app(app: &App, system_user: &str, name: &str, cwd: &str) -> Result<(), AppError> {
    let port = app.port.unwrap_or(APP_PORT_START);
    let env_pairs = match &app.env_vars {
        Some(v) => stored_env_vars(v, app.app_type == "nodejs"),
        _ => Vec::new(),
    };
    if cwd.is_empty() || !cwd.starts_with('/') {
        return Err(AppError::BadRequest("The app's folder is not known; deploy it again".to_owned()));
    }
    if app.app_type == "nodejs" {
        let entry_point = app.entry_point.as_deref().unwrap_or("index.js");
        let _ = pm2::delete(system_user, name).await;
        pm2::start(system_user, name, entry_point, cwd, port, &env_pairs).await?;
        return Ok(());
    }
    // Python under PM2: the server command is in the ecosystem file the
    // deploy wrote (outside the web root; older releases left it in the
    // site's folder, write_ecosystem moves it out).
    let current = pm2::ecosystem_path(system_user, name);
    let legacy = format!("{}/ecosystem.config.cjs", cwd.trim_end_matches('/'));
    let text = match pm2::read_as_tenant(system_user, &current).await {
        Some(t) => t,
        None => pm2::read_as_tenant(system_user, &legacy)
            .await
            .ok_or_else(|| AppError::BadRequest(format!("{current} is missing; deploy the app again")))?,
    };
    let updated = pm2::ecosystem_with_env(&text, port, &env_pairs).ok_or_else(|| {
        AppError::BadRequest("The app's ecosystem file was changed by hand and cannot be updated; deploy the app again".to_owned())
    })?;
    let eco = pm2::write_ecosystem(system_user, name, cwd, &updated).await?;
    let _ = pm2::delete(system_user, name).await;
    pm2::start_file(system_user, &eco).await?;
    Ok(())
}

/// Bring the status of listed apps in line with what really runs:
/// an app the record calls running whose process is gone
/// (crashed for good, or stopped behind the panel's back) is marked stopped
/// — the list says so and Start works. Only that direction, only for active
/// accounts, and never when the process list could not be read. An app of
/// a suspended account is shown as "suspended" (the stored status stays:
/// it is what unsuspending brings back).
pub async fn refresh_status(db: &PgPool, apps: &mut [App]) {
    let ids: Vec<Uuid> = apps.iter().map(|a| a.account_id).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    if !ids.is_empty() {
        let suspended: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM accounts WHERE id = ANY($1) AND status = 'suspended'")
            .bind(&ids)
            .fetch_all(db)
            .await
            .unwrap_or_default();
        for app in apps.iter_mut() {
            if suspended.contains(&app.account_id) && app.status.as_deref() != Some("deleted") {
                app.status = Some("suspended".to_owned());
            }
        }
    }
    let mut by_account: std::collections::BTreeMap<Uuid, Option<(String, Option<Vec<pm2::Proc>>)>> = std::collections::BTreeMap::new();
    for app in apps.iter_mut() {
        if app.status.as_deref() != Some("running") || !matches!(app.app_type.as_str(), "nodejs" | "python" | "binary") {
            continue;
        }
        if !by_account.contains_key(&app.account_id) {
            let user: Option<String> = sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1 AND status = 'active'")
                .bind(app.account_id)
                .fetch_optional(db)
                .await
                .ok()
                .flatten()
                .flatten();
            let entry = match user {
                Some(u) => {
                    let procs = pm2::procs(&u).await;
                    Some((u, procs))
                }
                None => None,
            };
            by_account.insert(app.account_id, entry);
        }
        let Some(Some((user, Some(procs)))) = by_account.get(&app.account_id) else { continue };
        let names: Vec<String> = procs.iter().map(|p| p.name.clone()).collect();
        let runner = detect_runner(&app.app_type, user, &app.name, (app.runner.as_deref(), app.process_name.as_deref()), &names);
        let alive = match &runner {
            Runner::Pm2(name) => procs.iter().any(|p| p.name == *name && p.alive),
            Runner::Systemd(unit) => unit_is_active(unit).await,
        };
        if alive {
            continue;
        }
        // Give a start that is under way its time (the record was just written).
        match sqlx::query(
            "UPDATE apps SET status = 'stopped', updated_at = NOW() WHERE id = $1 AND status = 'running' \
             AND COALESCE(updated_at, created_at, 'epoch'::timestamptz) < NOW() - INTERVAL '20 seconds'",
        )
        .bind(app.id)
        .execute(db)
        .await
        {
            Ok(r) if r.rows_affected() > 0 => {
                tracing::warn!(app = %app.name, user = %user, "app marked stopped: the record said running, nothing runs it");
                app.status = Some("stopped".to_owned());
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "could not update the status of a dead app"),
        }
    }
}

/// `pm2 save` for the user, then hold their Manual apps again (a save
/// writes every process's live status back). Holding is logged on failure:
/// the start/stop it follows did happen.
pub(crate) async fn save_pm2_list(db: &PgPool, system_user: &str) -> Result<(), AppError> {
    pm2::save(system_user).await?;
    if let Err(e) = hold_manual_pm2_apps(db, system_user).await {
        tracing::warn!(user = system_user, error = %e, "could not keep Manual apps from starting at boot");
    }
    Ok(())
}

/// Apply an app's startup mode to what runs it, right after it changed.
async fn apply_startup_mode(db: &PgPool, app: &App) -> Result<(), AppError> {
    let system_user: Option<String> =
        sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1")
            .bind(app.account_id)
            .fetch_optional(db)
            .await?
            .flatten();
    let Some(system_user) = system_user else {
        return Ok(());
    };
    let unit = format!("amira-app-{}", process_name(&system_user, &app.name));
    if unit_file_exists(&unit).await {
        set_unit_boot(&unit, starts_at_boot(app.startup_mode.as_deref(), app.status.as_deref())).await?;
    }
    if app.app_type == "nodejs" {
        // Back to Auto while running: a save writes it back as online.
        if !is_manual(app.startup_mode.as_deref()) && app.status.as_deref() == Some("running") {
            pm2::save(&system_user).await?;
        }
        hold_manual_pm2_apps(db, &system_user).await?;
    }
    Ok(())
}

/// Boot time of this server from `/proc/stat` (`btime`, epoch seconds).
pub(crate) fn parse_btime(stat: &str) -> Option<i64> {
    stat.lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok())
}

/// Run when the panel starts. Manual apps that were running before the
/// server rebooted were not started again: their status becomes 'stopped'
/// (so Start works instead of "already running"). Apps touched since the
/// boot are left alone — a panel restart is not a reboot. Then every
/// Python/binary unit is enabled exactly when its app should start at boot
/// (units of releases before this one were always enabled).
pub async fn reconcile_boot_state(db: &PgPool) {
    let btime = tokio::fs::read_to_string("/proc/stat").await.ok().as_deref().and_then(parse_btime);
    if let Some(btime) = btime {
        match sqlx::query(
            "UPDATE apps SET status = 'stopped', updated_at = NOW() \
             WHERE status = 'running' AND startup_mode = 'manual' \
               AND COALESCE(updated_at, created_at, 'epoch'::timestamptz) < to_timestamp($1::bigint)",
        )
        .bind(btime)
        .execute(db)
        .await
        {
            Ok(r) if r.rows_affected() > 0 => {
                tracing::info!(apps = r.rows_affected(), "Manual apps marked stopped after the reboot");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "could not update Manual apps after the reboot"),
        }
    } else {
        tracing::warn!("could not read the boot time from /proc/stat");
    }

    // Node.js apps (1.28.4): the account's PM2 daemon belongs in
    // pm2-<user>.service. After an upgrade from a release that ran it inside
    // the panel's own service (where this very restart has just killed it),
    // starting the unit brings the saved apps back; a daemon that still runs
    // outside is moved in (one restart of that account's apps, logged). Every
    // account with a saved PM2 list counts, not only those with a Node.js app
    // in the Apps table: apps deployed to a site through MCP (Node.js, and
    // Python, which MCP also runs under PM2) are PM2 processes too. A
    // suspended account's apps stay stopped.
    let pm2_users: Vec<String> = sqlx::query_scalar(
        "SELECT system_username FROM accounts \
         WHERE status = 'active' AND system_username IS NOT NULL ORDER BY system_username",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for user in pm2_users {
        if !pm2::has_saved_apps(&user).await {
            continue;
        }
        if let Err(e) = pm2::ensure_daemon_in_unit(&user).await {
            tracing::warn!(user, error = %e, "could not start the account's PM2 service");
        }
    }

    let rows: Vec<(String, Option<String>, Option<String>, Option<String>)> = match sqlx::query_as(
        "SELECT a.name, a.startup_mode, CASE WHEN ac.status = 'suspended' THEN 'stopped' ELSE a.status END, ac.system_username \
         FROM apps a JOIN accounts ac ON ac.id = a.account_id \
         WHERE a.status <> 'deleted' AND a.app_type IN ('python', 'binary')",
    )
    .fetch_all(db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "could not list apps to apply their startup mode");
            return;
        }
    };
    // A suspended account's units are not started at boot, and this
    // reconciliation does not enable them.
    for (name, mode, status, user) in rows {
        let Some(user) = user else { continue };
        let unit = format!("amira-app-{}", process_name(&user, &name));
        if !unit_file_exists(&unit).await {
            continue;
        }
        let want = starts_at_boot(mode.as_deref(), status.as_deref());
        if unit_enabled(&unit).await.is_some_and(|enabled| enabled != want) {
            set_unit_boot_logged(&unit, want).await;
        }
    }
}

// ── Python systemd helpers ──────────────────────────────────────────

/// The fields of an app's systemd unit, sent to the root helper as JSON
/// (`rootfs unit-install amira-app-<name>`). The helper writes the unit from
/// its own fixed template: the panel never sends unit text, so no value can
/// smuggle a directive (`User=root`, `ExecStartPre=+...`) into it.
#[derive(Debug, serde::Serialize, PartialEq)]
struct AppUnitSpec<'a> {
    user: &'a str,
    workdir: &'a str,
    exec: Vec<String>,
    env: Vec<[&'a str; 2]>,
    port: u16,
}

/// `program` plus the app's start arguments, split on white space (systemd
/// split `ExecStart=` the same way; the helper quotes every word).
fn exec_vector(program: &str, args: &str) -> Vec<String> {
    std::iter::once(program.to_owned())
        .chain(args.split_whitespace().map(str::to_owned))
        .collect()
}

async fn install_app_unit(unit_name: &str, spec: &AppUnitSpec<'_>) -> Result<(), AppError> {
    let json = serde_json::to_vec(spec)
        .map_err(|e| AppError::Internal(format!("unit fields: {e}")))?;
    install_unit_fields(unit_name, &json).await
}

/// `sudo rootfs unit-install <unit>` with the fields on stdin.
pub(crate) async fn install_unit_fields(unit_name: &str, json: &[u8]) -> Result<(), AppError> {
    let lock = app_unit_lock().await?;
    install_unit_fields_locked(unit_name, json, &lock).await
}

/// [`install_unit_fields`] for a caller that holds the app unit lock.
async fn install_unit_fields_locked(unit_name: &str, json: &[u8], lock: &std::fs::File) -> Result<(), AppError> {
    use tokio::io::AsyncWriteExt;
    let mut child = crate::sudo::Sudo::new()
        .args(["unit-install", unit_name])
        .stdin(std::process::Stdio::piped())
        // The helper holds the lock too (its standard output; it writes
        // nothing there): one that outlives its caller (a killed
        // migrate-app-env) still keeps other writers out until it has
        // renamed both files.
        .stdout(lock_stdout(lock)?)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("failed to install unit {unit_name}: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A helper that refused early closed its input: its own message
        // (stderr, below) says why, not "broken pipe".
        if let Err(e) = stdin.write_all(json).await {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                return Err(AppError::SystemCommand(format!("failed to install unit {unit_name}: {e}")));
            }
        }
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to install unit {unit_name}: {e}")))?;
    if !out.status.success() {
        return Err(AppError::SystemCommand(format!(
            "Failed to install unit file: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

// ── One writer of app units; the 1.28.6 move of variables out of units ──

/// Where an app's variables live: a root-only file the unit names
/// (EnvironmentFile=), written by the root helper with the unit
/// (installer sudoers.sh `unit_install`, APP_ENV_DIR).
pub const APP_ENV_DIR: &str = "/etc/amira-solo/app-env";

/// One writer of app units at a time, also across processes (the panel and
/// the upgrade's `migrate-app-env`): a lock on the panel's own private file,
/// which no hosting account can open and so hold.
async fn app_unit_lock() -> Result<std::fs::File, AppError> {
    let dir = if cfg!(test) { std::env::temp_dir() } else { std::path::PathBuf::from("/opt/amira-solo/tmp") };
    std::fs::create_dir_all(&dir).map_err(|e| AppError::Io(format!("{}: {e}", dir.display())))?;
    app_unit_lock_at(&dir.join(".app-units.lock"), 1200).await
}

async fn app_unit_lock_at(path: &std::path::Path, tries: u32) -> Result<std::fs::File, AppError> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let err = |e: std::io::Error| AppError::Io(format!("app unit lock {}: {e}", path.display()));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(err)?;
    if file.metadata().map_err(err)?.mode() & 0o077 != 0 {
        return Err(AppError::Io(format!("app unit lock {}: not private", path.display())));
    }
    for _ in 0..tries {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            Err(std::fs::TryLockError::Error(e)) => return Err(err(e)),
        }
    }
    Err(AppError::Conflict("another app unit is being written; try again".to_owned()))
}

/// A copy of the app unit lock for a root helper's standard output.
fn lock_stdout(lock: &std::fs::File) -> Result<std::process::Stdio, AppError> {
    lock.try_clone().map(std::process::Stdio::from).map_err(|e| AppError::Io(format!("app unit lock: {e}")))
}

/// Unicode noncharacters: not valid text to systemd. In a unit it ignored
/// such an assignment; in an environment file it refuses the whole file
/// — so such a value is never written.
fn is_noncharacter(c: char) -> bool {
    let n = c as u32;
    (0xFDD0..=0xFDEF).contains(&n) || (n & 0xFFFE) == 0xFFFE
}

// 1.28.5 wrote every variable inline into the unit. The upgrade runs `amira-solo
// migrate-app-env` (main.rs) as the panel's user: a unit that is byte for
// byte what 1.28.5's generator wrote for its app row, with no alias and no
// drop-in that touches the environment (systemd's own view), is written
// again by this version's writer (the root helper's fixed template:
// `Environment=PORT=`, `EnvironmentFile=`, the variables in the root-only
// file; unit and file replaced by rename). The process gets exactly the same
// environment and command. Every other unit is left EXACTLY as it is and
// named (no parsing of arbitrary unit syntax). This version adds two
// "left" reasons of its own: a stored PORT other than the panel's (only the
// panel's PORT is applied, so moving it would change the PORT in effect) and a start command
// this version would build differently (1.29 runs any `module:callable`
// under gunicorn; 1.28.5 only `:app`/`:application`/`.wsgi`). Such a unit
// takes this version's form at its next Start in the panel.

/// 1.28.5's quoting of one inline variable (`Environment="KEY=value"`).
fn legacy_environment_line(key: &str, value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%");
    format!("Environment=\"{key}={escaped}\"\n")
}

/// 1.28.5's unit of an app; `env_lines` is the block between `RestartSec=`
/// and `NoNewPrivileges=`.
fn legacy_unit_text(proc_name: &str, system_user: &str, app_dir: &str, exec_start: &str, env_lines: &str) -> String {
    format!(
        r#"[Unit]
Description=Amira App: {proc_name}
After=network.target

[Service]
Type=simple
User={system_user}
Group={system_user}
WorkingDirectory={app_dir}
ExecStart={exec_start}
Restart=on-failure
RestartSec=5
{env_lines}
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths={app_dir}
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
"#,
    )
}

/// 1.28.5's ExecStart of a Python app.
fn legacy_python_exec_start(entry_point: &str, port: i32) -> String {
    if entry_point.contains(":app") || entry_point.contains(":application") || entry_point.ends_with(".wsgi") {
        if entry_point.starts_with("uvicorn:") {
            let module = entry_point.trim_start_matches("uvicorn:");
            format!("/usr/local/bin/uvicorn {module} --host 127.0.0.1 --port {port} --workers 2")
        } else {
            format!("/usr/local/bin/gunicorn {entry_point} --bind 127.0.0.1:{port} --workers 2")
        }
    } else {
        format!("/usr/bin/python3 {entry_point}")
    }
}

/// 1.28.5's ExecStart of a binary app.
fn legacy_binary_exec_start(app_dir: &str, entry_point: &str, args: Option<&str>) -> String {
    match args {
        Some(a) => format!("{app_dir}/{entry_point} {a}"),
        None => format!("{app_dir}/{entry_point}"),
    }
}

/// 1.28.5's environment block: every variable inline in the unit.
fn legacy_env_lines(port: i32, env_vars: &[(String, String)]) -> String {
    let mut lines = format!("Environment=PORT={port}\n");
    for (key, value) in env_vars {
        lines.push_str(&legacy_environment_line(key, value));
    }
    lines
}

/// The variables of 1.28.5's environment block, read back exactly (the
/// inverse of `legacy_environment_line`); None for anything else.
fn parse_legacy_env_block(text: &str) -> Option<Vec<(String, String)>> {
    let start = text.find("\nRestartSec=5\n")? + "\nRestartSec=5\n".len();
    let mut lines = text[start..].split('\n');
    lines.next()?.strip_prefix("Environment=PORT=")?.parse::<i32>().ok()?;
    let mut pairs = Vec::new();
    for line in lines {
        if line.is_empty() {
            return Some(pairs);
        }
        let inner = line.strip_prefix("Environment=\"")?.strip_suffix('"')?;
        let (key, escaped) = inner.split_once('=')?;
        let mut value = String::new();
        let mut chars = escaped.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next()? {
                    n @ ('\\' | '"') => value.push(n),
                    _ => return None,
                },
                '%' => match chars.next()? {
                    '%' => value.push('%'),
                    _ => return None,
                },
                '"' => return None,
                c => value.push(c),
            }
        }
        pairs.push((key.to_owned(), value));
    }
    None
}

/// An app as the upgrade migrates it (a row of `apps` with its account).
#[derive(Debug, Clone)]
pub struct UnitApp {
    pub name: String,
    pub app_type: String,
    pub system_user: String,
    pub entry_point: Option<String>,
    pub args: Option<String>,
    pub port: Option<i32>,
}

/// What the migration does with one unit.
#[derive(Debug, PartialEq)]
pub enum UnitPlan {
    /// Exactly 1.28.5's rendering: the root helper's fields (JSON) for this
    /// version's unit and env file.
    Migrate { fields: Vec<u8> },
    AlreadyMigrated,
    /// Left exactly as it is, and why.
    Leave(String),
}

/// Decide for one unit (its bytes on disk): migrated only when it is byte
/// for byte what 1.28.5's generator wrote for this app and this version's
/// writer gives the process the same command and environment; anything else
/// is left alone.
pub fn plan_unit_migration(app: &UnitApp, home_base: &str, on_disk: &[u8]) -> UnitPlan {
    let proc_name = process_name(&app.system_user, &app.name);
    let unit_name = format!("amira-app-{proc_name}");
    let Ok(text) = std::str::from_utf8(on_disk) else {
        return UnitPlan::Leave("not UTF-8".to_owned());
    };
    if text.lines().any(|l| l == format!("EnvironmentFile={APP_ENV_DIR}/{unit_name}.env")) {
        return UnitPlan::AlreadyMigrated;
    }
    let Some(pairs) = parse_legacy_env_block(text) else {
        return UnitPlan::Leave("hand-edited or unusual (not the panel's environment block)".to_owned());
    };
    let port = app.port.unwrap_or(APP_PORT_START);
    let app_dir = format!("{home_base}/{}/apps/{}", app.system_user, app.name);
    let (legacy_exec, exec) = match app.app_type.as_str() {
        "python" => {
            let entry = app.entry_point.as_deref().unwrap_or("index.js");
            (legacy_python_exec_start(entry, port), python_exec(entry, port))
        }
        "binary" => {
            let entry = app.entry_point.as_deref().unwrap_or(&app.name);
            (legacy_binary_exec_start(&app_dir, entry, app.args.as_deref()), binary_exec(&app_dir, entry, app.args.as_deref()))
        }
        other => return UnitPlan::Leave(format!("app type {other} has no unit")),
    };
    if legacy_unit_text(&proc_name, &app.system_user, &app_dir, &legacy_exec, &legacy_env_lines(port, &pairs)) != text {
        return UnitPlan::Leave("hand-edited or unusual (not what 1.28.5 wrote for this app)".to_owned());
    }
    // The same command: systemd splits a plain ExecStart on white space; a
    // quote, backslash, specifier or variable would be read another way.
    if legacy_exec.contains(['"', '\'', '\\', '%', '$', ';']) {
        return UnitPlan::Leave("its start command has quotes or special characters".to_owned());
    }
    if legacy_exec.split_whitespace().collect::<Vec<_>>() != exec.iter().map(String::as_str).collect::<Vec<_>>() {
        return UnitPlan::Leave("this version builds its start command differently (it changes at the next Start)".to_owned());
    }
    // The same environment. systemd applied the inline assignments in
    // order: a stored PORT after the panel's won.
    let mut env: Vec<[&str; 2]> = Vec::new();
    for (key, value) in &pairs {
        if key.is_empty() || key.len() > 128 || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return UnitPlan::Leave(format!("a variable name the env file cannot carry ({:?})", key.chars().take(64).collect::<String>()));
        }
        if value.contains(['\n', '\r', '\0']) {
            return UnitPlan::Leave(format!("a value the env file cannot carry ({key})"));
        }
        // systemd 255 does not load a unit with such an assignment at all
        // ("not UTF-8 clean", then Invalid argument): moving it would make
        // an app start that never did. (systemd_view reports it too.)
        if value.chars().any(is_noncharacter) {
            return UnitPlan::Leave(format!("a value systemd refuses ({key}: a Unicode noncharacter); the unit does not load as it is"));
        }
        if key == "PORT" {
            if value.trim() != port.to_string() {
                return UnitPlan::Leave(format!("it stores its own PORT ({}), which this version no longer applies", value.chars().take(16).collect::<String>()));
            }
            continue;
        }
        // A name with a digit first: systemd never set it from the unit, and
        // the helper leaves it out.
        if key.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        env.push([key.as_str(), value.as_str()]);
    }
    let Ok(port16) = u16::try_from(port) else {
        return UnitPlan::Leave(format!("port {port}"));
    };
    let spec = AppUnitSpec { user: &app.system_user, workdir: &app_dir, exec, env, port: port16 };
    match serde_json::to_vec(&spec) {
        Ok(fields) => UnitPlan::Migrate { fields },
        Err(e) => UnitPlan::Leave(format!("unit fields: {e}")),
    }
}

/// Every drop-in folder systemd reads for `unit` (`<unit>.service.d`, the
/// prefix folders `amira-.service.d`, `amira-app-.service.d`, …, and
/// `service.d`) in the folders units are loaded from.
fn dropin_dirs(unit_name: &str) -> Vec<String> {
    let mut names = vec![format!("{unit_name}.service.d"), "service.d".to_owned()];
    for (i, c) in unit_name.char_indices() {
        if c == '-' {
            names.push(format!("{}.service.d", &unit_name[..=i]));
        }
    }
    let mut dirs = Vec::new();
    for base in ["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"] {
        for n in &names {
            dirs.push(format!("{base}/{n}"));
        }
    }
    dirs
}

/// A drop-in changes an app's variables only when it says something about
/// the environment (a container host's `service.d` file does not). One that
/// cannot be read counts.
fn touches_environment(path: &std::path::Path) -> bool {
    std::fs::read(path).map_or(true, |b| String::from_utf8_lossy(&b).to_ascii_lowercase().contains("environment"))
}

/// The drop-in files (under `root`) that can change the unit's variables; a
/// folder that cannot be listed counts as one.
fn dropins_present(root: &std::path::Path, unit_name: &str) -> Vec<String> {
    let mut found = Vec::new();
    for d in dropin_dirs(unit_name) {
        match std::fs::read_dir(root.join(d.trim_start_matches('/'))) {
            Ok(rd) => {
                for e in rd {
                    match e {
                        Ok(e) if !e.file_name().to_string_lossy().ends_with(".conf") => {}
                        Ok(e) if !touches_environment(&e.path()) => {}
                        Ok(e) => found.push(format!("{d}/{}", e.file_name().to_string_lossy())),
                        Err(_) => found.push(d.clone()),
                    }
                }
            }
            // Only "there is no such folder" means no drop-ins.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => found.push(d),
        }
    }
    found
}

/// What systemd itself says about the unit (`systemctl show`): other names
/// (aliases) and every drop-in that applies through any of them.
/// Err: why the unit stays as it is.
fn judge_systemd_view(unit_name: &str, show: &str) -> Result<(), String> {
    let get = |key: &str| show.lines().find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('='))).map(str::trim);
    let (Some(names), Some(dropins), Some(state)) = (get("Names"), get("DropInPaths"), get("LoadState")) else {
        return Err("systemd does not answer about it".to_owned());
    };
    if names != format!("{unit_name}.service") {
        return Err(format!("it has other names ({names})"));
    }
    if !matches!(state, "loaded" | "not-found") {
        return Err(format!("systemd reports it {state}"));
    }
    let touching: Vec<&str> = dropins.split_whitespace().filter(|d| touches_environment(std::path::Path::new(d))).collect();
    if !touching.is_empty() {
        return Err(format!("drop-ins apply ({})", touching.join(", ")));
    }
    Ok(())
}

async fn systemd_view(unit_name: &str) -> Result<(), String> {
    let mut reloaded = false;
    loop {
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::process::Command::new("systemctl")
                .args(["show", "-p", "Names", "-p", "DropInPaths", "-p", "LoadState", "-p", "NeedDaemonReload", "--", &format!("{unit_name}.service")])
                .output(),
        )
        .await;
        let text = match out {
            Ok(Ok(o)) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
            _ => return Err("systemd does not answer about it".to_owned()),
        };
        if text.lines().any(|l| l == "NeedDaemonReload=yes") && !reloaded {
            reloaded = true;
            daemon_reload().await.map_err(|e| e.to_string())?;
            continue;
        }
        return judge_systemd_view(unit_name, &text);
    }
}

/// An app's unit file as root reads it: 1.28.5 wrote units 0600 root (a
/// copy of its own 0600 temporary file), which the panel's user cannot.
#[derive(Debug)]
enum UnitFile {
    Missing,
    Bytes(Vec<u8>),
    Unreadable(String),
}

/// `rootfs cat -- /etc/systemd/system/amira-app-<name>.service`: the helper
/// opens it without following a link (an alias is a link: "cannot be read").
async fn read_app_unit(unit_name: &str) -> UnitFile {
    let path = format!("/etc/systemd/system/{unit_name}.service");
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return UnitFile::Missing,
        Ok(m) if m.file_type().is_symlink() => return UnitFile::Unreadable("a symbolic link".to_owned()),
        _ => {}
    }
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        crate::sudo::Sudo::new().args(["cat", "--", &path]).stdin(std::process::Stdio::null()).output(),
    )
    .await;
    match out {
        Ok(Ok(o)) if o.status.success() && o.stdout.len() <= 1 << 20 => UnitFile::Bytes(o.stdout),
        Ok(Ok(o)) if o.status.success() => UnitFile::Unreadable("larger than 1 MiB".to_owned()),
        Ok(Ok(o)) => UnitFile::Unreadable(String::from_utf8_lossy(&o.stderr).trim().chars().take(200).collect()),
        Ok(Err(e)) => UnitFile::Unreadable(e.to_string()),
        Err(_) => UnitFile::Unreadable("timed out".to_owned()),
    }
}

/// `amira-solo migrate-app-env` (run by the upgrade as the panel's user):
/// every app unit that is exactly 1.28.5's rendering gets its variables in
/// the root-only file; every other unit is left exactly as it is and named.
/// Lines: `MIGRATED <unit>`, `LEFT <unit>: <why>`, `FAILED <unit>: <why>`.
pub async fn migrate_app_env_units(db: &PgPool, home_base: &str, mut report: impl FnMut(String)) -> Result<(), AppError> {
    let rows: Vec<(String, String, String, Option<String>, Option<String>, Option<i32>)> = sqlx::query_as(
        "SELECT a.name, a.app_type, ac.system_username, a.entry_point, a.args, a.port
           FROM apps a JOIN accounts ac ON ac.id = a.account_id
          WHERE a.app_type IN ('python', 'binary') AND a.status IS DISTINCT FROM 'deleted'
            AND ac.system_username IS NOT NULL
          ORDER BY ac.system_username, a.name",
    )
    .fetch_all(db)
    .await?;
    let mut seen = std::collections::HashSet::new();
    let mut migrated = 0_usize;
    for (name, app_type, system_user, entry_point, args, port) in rows {
        let app = UnitApp { name, app_type, system_user, entry_point, args, port };
        let unit_name = format!("amira-app-{}", process_name(&app.system_user, &app.name));
        seen.insert(unit_name.clone());
        let lock = match app_unit_lock().await {
            Ok(l) => l,
            Err(e) => {
                report(format!("FAILED {unit_name}: {e}"));
                continue;
            }
        };
        let original = match read_app_unit(&unit_name).await {
            UnitFile::Missing => continue,
            UnitFile::Bytes(b) => b,
            UnitFile::Unreadable(e) => {
                report(format!("LEFT {unit_name}: cannot be read ({e})"));
                continue;
            }
        };
        let dropins = dropins_present(std::path::Path::new("/"), &unit_name);
        if !dropins.is_empty() {
            report(format!("LEFT {unit_name}: drop-ins apply ({})", dropins.join(", ")));
            continue;
        }
        if let Err(why) = systemd_view(&unit_name).await {
            report(format!("LEFT {unit_name}: {why}"));
            continue;
        }
        match plan_unit_migration(&app, home_base, &original) {
            UnitPlan::AlreadyMigrated => {}
            UnitPlan::Leave(why) => report(format!("LEFT {unit_name}: {why}")),
            // The helper writes the env file, then renames the new unit over
            // the old one: never half written. Until the rename nothing reads
            // the env file (the unit is exactly 1.28.5's and names none).
            UnitPlan::Migrate { fields } => match install_unit_fields_locked(&unit_name, &fields, &lock).await {
                Ok(()) => {
                    migrated += 1;
                    report(format!("MIGRATED {unit_name}"));
                }
                Err(e) => report(format!("FAILED {unit_name}: {e}")),
            },
        }
    }
    // Units no app of the panel uses (an app's site deleted on 1.28.5, or
    // made by hand): named, never changed.
    if let Ok(rd) = std::fs::read_dir("/etc/systemd/system") {
        let mut rest: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".service")).map(str::to_owned))
            .filter(|n| n.starts_with("amira-app-") && n.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) && !seen.contains(n))
            .collect();
        rest.sort();
        for n in rest {
            report(format!("LEFT {n}: no app in the panel uses it"));
        }
    }
    if migrated > 0 {
        daemon_reload().await?;
    }
    Ok(())
}

fn unit_port(port: i32) -> Result<u16, AppError> {
    u16::try_from(port)
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| AppError::Validation(format!("invalid app port {port}")))
}

fn env_pairs(env_vars: &[(String, String)]) -> Vec<[&str; 2]> {
    env_vars.iter().map(|(k, v)| [k.as_str(), v.as_str()]).collect()
}

/// ExecStart of a Python app, as words: WSGI (gunicorn) or ASGI (uvicorn)
/// for any `module:callable` (validate_python_entry), else a plain script.
fn python_exec(entry_point: &str, port: i32) -> Vec<String> {
    let (exec_path, exec_args) = if entry_point.contains(':') || entry_point.ends_with(".wsgi") {
        if entry_point.starts_with("uvicorn:") {
            let module = entry_point.trim_start_matches("uvicorn:");
            ("/usr/local/bin/uvicorn".to_owned(), format!("{module} --host 127.0.0.1 --port {port} --workers 2"))
        } else {
            ("/usr/local/bin/gunicorn".to_owned(), format!("{entry_point} --bind 127.0.0.1:{port} --workers 2"))
        }
    } else {
        ("/usr/bin/python3".to_owned(), entry_point.to_owned())
    };
    exec_vector(&exec_path, &exec_args)
}

/// ExecStart of a binary app, as words.
fn binary_exec(app_dir: &str, entry_point: &str, args: Option<&str>) -> Vec<String> {
    exec_vector(&format!("{app_dir}/{entry_point}"), args.unwrap_or(""))
}

/// Create a systemd unit file for a Python app.
async fn create_python_systemd_unit(
    proc_name: &str,
    system_user: &str,
    entry_point: &str,
    app_dir: &str,
    port: i32,
    env_vars: &[(String, String)],
) -> Result<(), AppError> {
    let unit_name = format!("amira-app-{proc_name}");

    let spec = AppUnitSpec {
        user: system_user,
        workdir: app_dir,
        exec: python_exec(entry_point, port),
        env: env_pairs(env_vars),
        port: unit_port(port)?,
    };
    install_app_unit(&unit_name, &spec).await?;

    // Enabled (start at boot) or not is the caller's call, from the app's
    // startup mode: see `set_unit_boot`.
    daemon_reload().await?;

    Ok(())
}

async fn daemon_reload() -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", "daemon-reload"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("daemon-reload failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "daemon-reload failed: {stderr}"
        )));
    }
    Ok(())
}

/// What a binary app's entry point is, from its first bytes: `Ok` for a
/// Linux executable of this server's CPU (or a `#!` script), otherwise what
/// to do about it. A macOS or Windows build, or one for another CPU, used to
/// be started anyway and crash-loop behind a "Running" status.
fn classify_executable(head: &[u8], host_arch: &str) -> Result<(), String> {
    let linux_hint = match host_arch {
        "aarch64" => "Linux arm64 (Go: GOOS=linux GOARCH=arm64; Rust: --target aarch64-unknown-linux-gnu)",
        _ => "Linux x86-64 (Go: GOOS=linux GOARCH=amd64; Rust: --target x86_64-unknown-linux-gnu or x86_64-unknown-linux-musl)",
    };
    if head.starts_with(b"#!") {
        return Ok(());
    }
    if head.starts_with(b"\x7fELF") {
        if head.len() < 20 {
            return Err("The file is a truncated ELF binary; upload it again.".to_owned());
        }
        let machine = if head[5] == 2 {
            u16::from_be_bytes([head[18], head[19]])
        } else {
            u16::from_le_bytes([head[18], head[19]])
        };
        let (arch, name) = match machine {
            0x3E => ("x86_64", "x86-64"),
            0xB7 => ("aarch64", "arm64"),
            0x03 => ("x86", "32-bit x86"),
            0x28 => ("arm", "32-bit ARM"),
            _ => ("?", "another CPU"),
        };
        return if arch == host_arch {
            Ok(())
        } else {
            Err(format!("This binary is built for {name}, but this server is {host_arch}. Build it for {linux_hint}."))
        };
    }
    let mach_o: [[u8; 4]; 5] = [
        [0xFE, 0xED, 0xFA, 0xCE], [0xFE, 0xED, 0xFA, 0xCF], [0xCE, 0xFA, 0xED, 0xFE],
        [0xCF, 0xFA, 0xED, 0xFE], [0xCA, 0xFE, 0xBA, 0xBE],
    ];
    if mach_o.iter().any(|m| head.starts_with(m)) {
        return Err(format!("This is a macOS binary; servers run Linux. Build it for {linux_hint}."));
    }
    if head.starts_with(b"MZ") {
        return Err(format!("This is a Windows program (.exe); servers run Linux. Build it for {linux_hint}."));
    }
    Err(format!("The entry point is not a Linux executable. Upload a binary built for {linux_hint}, or a script starting with #!."))
}

/// Before starting a binary app: the entry point exists, is a program this
/// server can run, and is executable (an upload through the File Manager
/// is not, and the unit then failed with 203/EXEC in a restart loop).
async fn prepare_binary_entry(system_user: &str, app_dir: &str, entry: &str, app_name: &str) -> Result<(), AppError> {
    if entry.is_empty() || entry.starts_with('/') || entry.split('/').any(|c| c == "..") {
        return Err(AppError::Validation("The entry point must be a file inside the app's folder".to_owned()));
    }
    let path = format!("{app_dir}/{entry}");
    let head = crate::sudo::Sudo::new()
        .args(["--non-interactive", "-u", system_user, "--", "head", "-c", "64", "--", &path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("cannot read {path}: {e}")))?;
    if !head.status.success() {
        return Err(AppError::Validation(format!(
            "{entry} was not found in ~/apps/{app_name}/. Upload your binary there (File Manager → apps/{app_name}) or set up Git deploy, then start the app."
        )));
    }
    classify_executable(&head.stdout, std::env::consts::ARCH).map_err(AppError::Validation)?;
    crate::services::system_user::run_as_user(system_user, &["chmod", "u+x", "--", &path]).await
}

/// A unit that `systemctl start` accepted can still die at once (missing
/// library, port in use, bad arguments) and loop on `Restart=on-failure`
/// while the panel said "Running". Wait a moment, and if it is not active,
/// stop it and report its last log lines.
/// Whether the app's own process runs (its unit active, or its PM2 process
/// online): then its port is taken by itself.
async fn own_process_runs(app_type: &str, system_user: &str, proc_name: &str) -> bool {
    match app_type {
        "python" | "binary" => crate::sudo::Sudo::new()
            .args(["-n", "/usr/bin/systemctl", "is-active", "--quiet", &format!("amira-app-{proc_name}")])
            .status()
            .await
            .is_ok_and(|s| s.success()),
        "nodejs" => pm2::is_online(system_user, &[proc_name.to_owned(), proc_name.strip_prefix(&format!("{system_user}-")).unwrap_or(proc_name).to_owned()]).await,
        _ => false,
    }
}

/// A unit that is active but already restarted did not stay up.
fn unit_stayed_up(state: &str, restarts: &str) -> bool {
    state == "active" && restarts.trim().parse::<u32>().is_ok_and(|n| n == 0)
}

/// Wait up to `wait` for `port` to listen. A unit (when given) that stops
/// or restarts meanwhile ends the wait: false. Not listening by then is
/// only logged (an app may listen late, or not on its PORT).
async fn wait_listening(port: i32, wait: std::time::Duration, unit: Option<&str>) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if listening_now().await.contains(&port) {
            return true;
        }
        if let Some(unit) = unit {
            let (state, restarts) = unit_state(unit).await;
            if !unit_stayed_up(&state, &restarts) {
                return false;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(port, "the app runs but does not listen on its port yet");
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// A PM2 app online now stays online, with no further restart, until its
/// port listens (or 15 seconds pass and it is still up).
async fn node_stays_up(system_user: &str, name: &str, port: i32) -> bool {
    let Some(first) = pm2::online_restarts(system_user, name).await else { return false };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let listening = listening_now().await.contains(&port);
        match pm2::online_restarts(system_user, name).await {
            Some(n) if n == first => {}
            _ => return false,
        }
        if listening {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(port, app = name, "the app runs but does not listen on its port yet");
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    }
}

/// `systemctl is-active` and NRestarts of a unit.
async fn unit_state(unit: &str) -> (String, String) {
    let state = crate::sudo::Sudo::new()
        .args(["-n", "/usr/bin/systemctl", "is-active", unit])
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    let restarts = tokio::process::Command::new("systemctl")
        .args(["show", "-p", "NRestarts", "--value", unit])
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    (state, restarts)
}

async fn verify_unit_started(unit: &str, port: i32) -> Result<(), AppError> {
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let state = crate::sudo::Sudo::new()
        .args(["-n", "/usr/bin/systemctl", "is-active", unit])
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    // NRestarts: a unit that crashed and came back within the three seconds
    // is "active" at the moment it is asked.
    let restarts = tokio::process::Command::new("systemctl")
        .args(["show", "-p", "NRestarts", "--value", unit])
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    if unit_stayed_up(&state, &restarts) && wait_listening(port, std::time::Duration::from_secs(15), Some(unit)).await {
        return Ok(());
    }
    let (state, restarts) = if unit_stayed_up(&state, &restarts) { unit_state(unit).await } else { (state, restarts) };
    let state = if state == "active" { format!("restarted {restarts} time(s)") } else { state };
    let log = crate::sudo::Sudo::new()
        .args(["-n", "/usr/bin/journalctl", &format!("--unit={unit}"), "--no-pager", "-n", "12", "-o", "cat"])
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    let _ = stop_systemd_unit(unit).await;
    Err(AppError::Validation(format!(
        "The app did not stay running ({state}). Last log lines:\n{}",
        if log.is_empty() { "(none)".to_owned() } else { log }
    )))
}

async fn start_systemd_unit(unit: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", "start", unit])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl start failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "Failed to start {unit}: {stderr}"
        )));
    }
    Ok(())
}

async fn stop_systemd_unit(unit: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", "stop", unit])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl stop failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // No such unit: nothing runs under it.
        if stop_refusal_means_stopped(&stderr) {
            return Ok(());
        }
        // A refused stop is not "stopped" (a unit with RefuseManualStop=yes
        // keeps running).
        return Err(AppError::SystemCommand(format!("{unit} did not stop: {}", stderr.trim())));
    }
    Ok(())
}

/// `systemctl stop` failed only because there is no such unit.
fn stop_refusal_means_stopped(stderr: &str) -> bool {
    stderr.contains("not loaded") || stderr.contains("not found")
}

async fn restart_systemd_unit(unit: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", "restart", unit])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl restart failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "Failed to restart {unit}: {stderr}"
        )));
    }
    Ok(())
}

/// Enable (start at boot) or disable an app's systemd unit.
pub(crate) async fn set_unit_boot(unit: &str, boot: bool) -> Result<(), AppError> {
    let action = if boot { "enable" } else { "disable" };
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", action, unit])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl {action} {unit} failed: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "systemctl {action} {unit} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// [`set_unit_boot`] after the app itself was already started or stopped:
/// a failure is logged rather than failing that action.
pub(crate) async fn set_unit_boot_logged(unit: &str, boot: bool) {
    if let Err(e) = set_unit_boot(unit, boot).await {
        tracing::warn!(unit, boot, error = %e, "could not apply the app's startup mode");
    }
}

/// Whether `systemctl` reports the unit enabled (`None`: neither enabled nor
/// disabled, or it cannot tell). Needs no privileges.
async fn unit_enabled(unit: &str) -> Option<bool> {
    let out = tokio::process::Command::new("systemctl")
        .args(["is-enabled", unit])
        .output()
        .await
        .ok()?;
    match String::from_utf8_lossy(&out.stdout).trim() {
        "enabled" => Some(true),
        "disabled" => Some(false),
        _ => None,
    }
}

/// Whether the app's unit file exists (/etc/systemd/system is world-readable).
async fn unit_file_exists(unit: &str) -> bool {
    tokio::fs::metadata(format!("/etc/systemd/system/{unit}.service")).await.is_ok()
}

async fn disable_systemd_unit(unit: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", "disable", unit])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl disable failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::warn!("Failed to disable {unit}: {stderr}");
    }
    Ok(())
}

async fn remove_systemd_unit(unit: &str) -> Result<(), AppError> {
    let path = format!("/etc/systemd/system/{unit}.service");
    let lock = app_unit_lock().await?;
    if std::path::Path::new(&path).exists() {
        // The helper holds the lock as its standard output (not `.output()`,
        // which puts a pipe there).
        let output = crate::sudo::Sudo::new()
            .args(["rm", "-f", "--", &path])
            .stdin(std::process::Stdio::null())
            .stdout(lock_stdout(&lock)?)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| AppError::SystemCommand(format!("rm unit file failed: {e}")))?
            .wait_with_output()
            .await
            .map_err(|e| AppError::SystemCommand(format!("rm unit file failed: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!("Failed to remove unit file: {stderr}");
            // The unit is still there and needs its environment file.
            return Err(AppError::SystemCommand(format!("the unit of {unit} could not be removed: {}", stderr.trim())));
        }
        daemon_reload().await?;
    }
    // Its environment file goes with it: the root helper removes
    // APP_ENV_DIR/<unit>.env with an app's unit (installer sudoers.sh,
    // remove_app_env).
    drop(lock);
    Ok(())
}

// ── Binary systemd helpers ──────────────────────────────────────────

/// Create a systemd unit file for a compiled binary app.
pub async fn create_binary_systemd_unit(
    proc_name: &str,
    system_user: &str,
    entry_point: &str,
    app_dir: &str,
    port: i32,
    args: Option<&str>,
    env_vars: &[(String, String)],
) -> Result<(), AppError> {
    let unit_name = format!("amira-app-{proc_name}");

    let spec = AppUnitSpec {
        user: system_user,
        workdir: app_dir,
        exec: binary_exec(app_dir, entry_point, args),
        env: env_pairs(env_vars),
        port: unit_port(port)?,
    };
    install_app_unit(&unit_name, &spec).await?;

    // Enabled (start at boot) or not is the caller's call, from the app's
    // startup mode: see `set_unit_boot`.
    daemon_reload().await?;

    Ok(())
}

// ── Nginx proxy helpers ─────────────────────────────────────────────

/// Set up Nginx reverse proxy for an app.
///
/// Creates a proxy server block that forwards requests to the app's port on localhost.
/// Uses the actual domain name (from the domains table) as the `server_name` so that
/// external traffic is properly routed to the app.
async fn setup_proxy(paths: &PathsConfig, domain_name: &str, port: i32) -> Result<(), AppError> {
    if let Err(e) =
        nginx::create_proxy_server_block(paths, domain_name, port as u16, None, None).await
    {
        tracing::warn!(error = %e, "Failed to create proxy server block for app");
    }

    // Reload Nginx.
    let _ = nginx::reload_nginx().await;

    Ok(())
}

/// Remove Nginx proxy config for an app.
async fn remove_proxy(paths: &PathsConfig, domain_name: &str) -> Result<(), AppError> {
    if let Err(e) = nginx::delete_server_block(paths, domain_name).await {
        tracing::warn!(error = %e, "Failed to delete proxy server block for app");
    }

    let _ = nginx::reload_nginx().await;

    Ok(())
}

// ── Defaults ────────────────────────────────────────────────────────

fn default_entry_point(app_type: &str) -> String {
    match app_type {
        "nodejs" => "index.js".to_owned(),
        "python" => "app:application".to_owned(),
        "binary" => "app".to_owned(),
        _ => "index.js".to_owned(),
    }
}

#[cfg(test)]
mod python_entry_tests {
    use super::{default_entry_point, validate_python_entry};

    /// The panel's own default for a Python app is accepted.
    #[test]
    fn the_default_and_the_usual_python_entry_points_are_accepted() {
        for ok in [default_entry_point("python").as_str(), "app:app", "wsgi:application", "uvicorn:main:app", "pkg.sub.wsgi:app", "main.py", "src/app.py"] {
            assert!(validate_python_entry(ok).is_ok(), "{ok}");
        }
        for bad in ["app:", ":app", "app:app --bind 0.0.0.0", "app:app;rm", "../x:app", "a/b:app", "-c:app", "app:a.b", "1app:app", "app:$(id)"] {
            assert!(validate_python_entry(bad).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod runner_tests {
    use super::{detect_runner, Runner};

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_recorded_runner_wins() {
        assert_eq!(
            detect_runner("python", "usr_x", "qa-py", (Some("pm2"), Some("qa-py")), &[]),
            Runner::Pm2("qa-py".into())
        );
        assert_eq!(
            detect_runner("binary", "usr_x", "b", (Some("systemd"), Some("amira-app-usr_x-b")), &[]),
            Runner::Systemd("amira-app-usr_x-b".into())
        );
    }

    #[test]
    fn mcp_and_panel_names_are_told_apart_by_pm2() {
        // MCP deploy_nodejs: PM2 name is the app name.
        assert_eq!(
            detect_runner("nodejs", "usr_x", "qa-node2", (None, None), &names(&["qa-node2"])),
            Runner::Pm2("qa-node2".into())
        );
        // Panel app: <user>-<app>, also when both exist.
        assert_eq!(
            detect_runner("nodejs", "usr_x", "api", (None, None), &names(&["usr_x-api", "api"])),
            Runner::Pm2("usr_x-api".into())
        );
        assert_eq!(detect_runner("nodejs", "usr_x", "api", (None, None), &[]), Runner::Pm2("usr_x-api".into()));
        // MCP deploy_python runs under PM2, not the panel's unit.
        assert_eq!(
            detect_runner("python", "usr_x", "qa-py", (None, None), &names(&["qa-py"])),
            Runner::Pm2("qa-py".into())
        );
        assert_eq!(
            detect_runner("python", "usr_x", "web", (None, None), &[]),
            Runner::Systemd("amira-app-usr_x-web".into())
        );
        assert_eq!(
            detect_runner("binary", "usr_x", "srv", (None, None), &names(&["srv"])),
            Runner::Systemd("amira-app-usr_x-srv".into())
        );
    }
}

#[cfg(test)]
mod startup_mode_tests {
    use super::*;

    #[test]
    fn only_running_auto_apps_start_at_boot() {
        assert!(starts_at_boot(Some("auto"), Some("running")));
        // NULL mode is the column default: auto.
        assert!(starts_at_boot(None, Some("running")));
        assert!(!starts_at_boot(Some("manual"), Some("running")));
        assert!(!starts_at_boot(Some("auto"), Some("stopped")));
        assert!(!starts_at_boot(Some("manual"), Some("stopped")));
        assert!(!starts_at_boot(Some("auto"), None));
    }

    #[test]
    fn modes_are_validated() {
        assert!(validate_startup_mode(STARTUP_AUTO).is_ok());
        assert!(validate_startup_mode(STARTUP_MANUAL).is_ok());
        assert!(validate_startup_mode("Auto").is_err());
        assert!(validate_startup_mode("").is_err());
    }

    #[test]
    fn pm2_knows_an_app_by_two_names() {
        assert_eq!(pm2_names("usr_a", "web"), ["usr_a-web".to_owned(), "web".to_owned()]);
    }

    #[test]
    fn boot_time_comes_from_proc_stat() {
        let stat = "cpu  1 2 3\nintr 5\nctxt 9\nbtime 1760600000\nprocesses 7\n";
        assert_eq!(parse_btime(stat), Some(1_760_600_000));
        assert_eq!(parse_btime("cpu 1\n"), None);
    }
}

#[cfg(test)]
mod executable_tests {
    use super::classify_executable;

    fn elf(machine: u16) -> Vec<u8> {
        let mut h = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        h.resize(18, 0);
        h.extend_from_slice(&machine.to_le_bytes());
        h
    }

    #[test]
    fn linux_binaries_for_this_cpu_and_scripts_run() {
        assert!(classify_executable(&elf(0x3E), "x86_64").is_ok());
        assert!(classify_executable(&elf(0xB7), "aarch64").is_ok());
        assert!(classify_executable(b"#!/bin/sh\necho hi", "x86_64").is_ok());
    }

    #[test]
    fn other_platforms_are_explained() {
        let e = classify_executable(&elf(0xB7), "x86_64").unwrap_err();
        assert!(e.contains("arm64") && e.contains("GOARCH=amd64"), "{e}");
        assert!(classify_executable(&[0xCF, 0xFA, 0xED, 0xFE, 7, 0, 0, 1], "x86_64").unwrap_err().contains("macOS"));
        assert!(classify_executable(b"MZ\x90\x00", "x86_64").unwrap_err().contains("Windows"));
        assert!(classify_executable(b"hello world", "x86_64").unwrap_err().contains("not a Linux executable"));
    }
}

/// Whether something still listens on 127.0.0.1:`port`, polling up to
/// `wait` for a process that is shutting down.
pub async fn port_in_use(port: i32, wait: std::time::Duration) -> bool {
    let Ok(port) = u16::try_from(port) else { return false };
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        // The kernel's tables see IPv6-only (::1) listeners too;
        // a connect covers another namespace's proxy.
        let busy = listening_now().await.contains(&i32::from(port)) || {
            let connect = tokio::net::TcpStream::connect(("127.0.0.1", port));
            matches!(tokio::time::timeout(std::time::Duration::from_millis(500), connect).await, Ok(Ok(_)))
        };
        if !busy || tokio::time::Instant::now() >= deadline {
            return busy;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

#[cfg(test)]
mod stored_env_tests {
    use super::*;

    #[test]
    fn a_stored_variable_that_cannot_be_carried_costs_only_itself() {
        let v = serde_json::json!({"1KEY": "x", "DATABASE_URL": "postgres://a", "API_KEY": "s3cret", "TABV": "a\tb", "BAD-NAME": "y", "NL": "a\nb"});
        let mut node = stored_env_vars(&v, true);
        node.sort();
        assert_eq!(node.first().map(|(k, _)| k.as_str()), Some("1KEY"), "PM2 carries a digit-leading name");
        let mut got = stored_env_vars(&v, false);
        got.sort();
        assert_eq!(got, vec![
            ("API_KEY".to_owned(), "s3cret".to_owned()),
            ("DATABASE_URL".to_owned(), "postgres://a".to_owned()),
            ("TABV".to_owned(), "a\tb".to_owned()),
        ]);
        assert!(validate_env_vars(&v).is_err(), "new input stays strict");
    }

    /// The `[[name, value]]` rows MCP
    /// deploys stored before 1.29 start with their variables.
    #[test]
    fn env_vars_stored_as_pairs_or_as_an_object_are_read_alike() {
        let pairs = serde_json::json!([["API_KEY", "s3cret"], ["PORT_X", 5], ["bad"], 7]);
        let obj = serde_json::json!({"API_KEY": "s3cret", "PORT_X": 5});
        let mut a = stored_env_vars(&pairs, false);
        let mut b = stored_env_vars(&obj, false);
        a.sort();
        b.sort();
        assert_eq!(a, b);
        assert_eq!(a, vec![("API_KEY".to_owned(), "s3cret".to_owned()), ("PORT_X".to_owned(), "5".to_owned())]);
        assert_eq!(env_object(&env_pairs_of(&pairs)), serde_json::json!({"API_KEY": "s3cret", "PORT_X": "5"}));
        assert!(env_entries(&serde_json::json!("x")).is_empty());
    }

    #[test]
    fn ports_taken_outside_the_panel_are_read_from_sockets_and_units() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:2EE4 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 1 1 0000000000000000 100 0 0 10 0\n   1: 0100007F:2EE6 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1001        0 2 1 0000000000000000 20 4 30 10 -1\n";
        assert_eq!(listening_ports(tcp), vec![12004], "only LISTEN sockets count");
        let tcp6 = "  sl  local_address remote_address st\n   0: 00000000000000000000000000000000:2EE6 00000000000000000000000000000000:0000 0A 0\n";
        assert_eq!(listening_ports(tcp6), vec![12006]);
        assert_eq!(unit_file_port("[Service]\nEnvironment=PORT=12001\nEnvironment=\"PORT=12004\"\n"), Some(12004), "the last one wins");
        assert_eq!(unit_file_port("[Service]\nEnvironmentFile=/x\n"), None);
    }

    /// Every MCP app deploy holds the
    /// domain's app lock before it starts a process or writes the row.
    #[test]
    fn mcp_deploys_hold_the_domain_lock_before_they_start_anything() {
        let deploy = include_str!("../mcp/tools/deploy.rs");
        for f in ["pub async fn deploy_nodejs(", "pub async fn deploy_python("] {
            let body = &deploy[deploy.find(f).unwrap()..];
            let body = &body[..body[1..].find("\npub async fn ").map_or(body.len(), |i| i + 1)];
            let lock = body.find("hold_domain_apps(").unwrap_or_else(|| panic!("{f}: no domain lock"));
            for later in ["pm2", "INSERT INTO apps"] {
                assert!(body.find(later).is_some_and(|i| i > lock), "{f}: {later} before the lock");
            }
        }
        // deploy_binary is in every edition since 1.30.2.
        let binary = include_str!("../mcp/tools/deploy_binary.rs");
        let lock = binary.find("hold_domain_apps(").expect("deploy_binary: no domain lock");
        assert!(binary.find("INSERT INTO apps").is_some_and(|i| i > lock));
        assert!(binary.find("reserve_app_port(").is_some_and(|i| i > lock));
    }

    /// Only "no such unit" is a stop.
    #[test]
    fn a_refused_stop_is_not_stopped() {
        assert!(stop_refusal_means_stopped("Failed to stop amira-app-x.service: Unit amira-app-x.service not loaded."));
        assert!(!stop_refusal_means_stopped("Failed to stop amira-app-x.service: Operation refused, unit amira-app-x.service may be requested by dependency only (it is configured to refuse manual start/stop)."));
        assert!(!stop_refusal_means_stopped(""));
    }

    #[test]
    fn a_unit_that_restarted_did_not_stay_up() {
        assert!(unit_stayed_up("active", "0"));
        assert!(!unit_stayed_up("active", "2"));
        assert!(!unit_stayed_up("active", ""));
        assert!(!unit_stayed_up("activating", "0"));
    }

    #[test]
    fn only_a_unit_known_to_be_down_counts_as_stopped() {
        assert!(unit_state_is_down("inactive") && unit_state_is_down("failed"));
        for s in ["", "active", "activating", "deactivating", "reloading", "unknown"] {
            assert!(!unit_state_is_down(s), "{s:?} is not stopped");
        }
    }
}

#[cfg(test)]
mod unit_migration_tests {
    use super::*;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn one_writer_of_app_units_at_a_time() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("l");
        let held = app_unit_lock_at(&path, 1).await.unwrap();
        assert!(app_unit_lock_at(&path, 3).await.is_err(), "waits");
        // A helper given the lock as its
        // standard output keeps it after its caller let go.
        let mut child = tokio::process::Command::new("sleep").arg("1").stdout(lock_stdout(&held).unwrap()).spawn().unwrap();
        drop(held);
        assert!(app_unit_lock_at(&path, 3).await.is_err(), "the helper still runs: still locked");
        child.wait().await.unwrap();
        app_unit_lock_at(&path, 3).await.unwrap();
        // Only a private file of the panel's, never through a link.
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        assert!(app_unit_lock_at(&path, 1).await.is_err());
        std::os::unix::fs::symlink(&path, d.path().join("k")).unwrap();
        assert!(app_unit_lock_at(&d.path().join("k"), 1).await.is_err());
    }

    const HOME: &str = "/home";

    fn app(app_type: &str, entry: Option<&str>, args: Option<&str>) -> UnitApp {
        UnitApp {
            name: "api".to_owned(),
            app_type: app_type.to_owned(),
            system_user: "usr_a".to_owned(),
            entry_point: entry.map(str::to_owned),
            args: args.map(str::to_owned),
            port: Some(12004),
        }
    }

    /// What 1.28.5 wrote for the app (its own code, kept for the match).
    fn legacy_unit(a: &UnitApp, pairs: &[(String, String)]) -> String {
        let proc_name = process_name(&a.system_user, &a.name);
        let app_dir = format!("{HOME}/{}/apps/{}", a.system_user, a.name);
        let port = a.port.unwrap();
        let exec = if a.app_type == "python" {
            legacy_python_exec_start(a.entry_point.as_deref().unwrap_or("index.js"), port)
        } else {
            legacy_binary_exec_start(&app_dir, a.entry_point.as_deref().unwrap_or(&a.name), a.args.as_deref())
        };
        legacy_unit_text(&proc_name, &a.system_user, &app_dir, &exec, &legacy_env_lines(port, pairs))
    }

    fn unquote(s: &str, specifiers: bool) -> String {
        let mut out = String::new();
        let mut it = s.chars();
        while let Some(c) = it.next() {
            match c {
                '\\' => out.push(it.next().unwrap()),
                '%' if specifiers => {
                    assert_eq!(it.next(), Some('%'));
                    out.push('%');
                }
                c => out.push(c),
            }
        }
        out
    }

    /// The environment systemd gives a 1.28.5 unit's process: inline
    /// assignments in order (a name starting with a digit ignored) — for the
    /// restricted syntax the panel wrote.
    fn effective_legacy(unit: &str) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for line in unit.lines() {
            let Some(rest) = line.strip_prefix("Environment=") else { continue };
            let assignment = match rest.strip_prefix('"') {
                Some(q) => unquote(q.strip_suffix('"').unwrap(), true),
                None => rest.to_owned(),
            };
            let (k, v) = assignment.split_once('=').unwrap();
            if !k.starts_with(|c: char| c.is_ascii_digit()) {
                env.insert(k.to_owned(), v.to_owned());
            }
        }
        env
    }

    /// What this version's unit gives the process: the root helper's
    /// template (`Environment=PORT=<port>`, then its env file), the file as
    /// the helper writes it from the fields (sudoers.sh `unit_install`:
    /// digit-first names and PORT left out, `\` and `"` escaped).
    fn effective_new(fields: &[u8]) -> BTreeMap<String, String> {
        let spec: serde_json::Value = serde_json::from_slice(fields).unwrap();
        let mut env = BTreeMap::new();
        env.insert("PORT".to_owned(), spec["port"].as_u64().unwrap().to_string());
        let mut file = String::new();
        for pair in spec["env"].as_array().unwrap() {
            let (k, v) = (pair[0].as_str().unwrap(), pair[1].as_str().unwrap());
            if k.starts_with(|c: char| c.is_ascii_digit()) || k == "PORT" {
                continue;
            }
            file.push_str(&format!("{k}=\"{}\"\n", v.replace('\\', "\\\\").replace('"', "\\\"")));
        }
        for line in file.lines() {
            let (k, v) = line.split_once('=').unwrap();
            env.insert(k.to_owned(), unquote(v.strip_prefix('"').unwrap().strip_suffix('"').unwrap(), false));
        }
        env
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    fn hard_values() -> Vec<(String, String)> {
        pairs(&[
            ("1KEY", "never applied"),
            ("API_KEY", "s3cret"),
            ("BACKSLASH", r"a\b\\c\"),
            ("DOLLAR", "$HOME and ${X} and `id`"),
            ("EMPTY", ""),
            ("EQ", "a=b=c"),
            ("PCT", "100% %n %%"),
            ("QUOTE", "say \"hi\""),
            ("TABCTL", "a\tb\u{1b}c"),
            ("UTF", "héllo ✓"),
            ("port", "8080"),
        ])
    }

    #[test]
    fn a_unit_exactly_as_1_28_5_wrote_it_moves_with_an_identical_environment() {
        let apps = [
            app("python", Some("main:app"), None),
            app("python", Some("uvicorn:main:app"), None),
            app("python", Some("app.py"), None),
            app("binary", Some("server"), Some("--flag x")),
            app("binary", None, None),
        ];
        for a in apps {
            for v in [hard_values(), { let mut v = hard_values(); v.push(("PORT".to_owned(), "12004".to_owned())); v }] {
                let old = legacy_unit(&a, &v);
                let UnitPlan::Migrate { fields } = plan_unit_migration(&a, HOME, old.as_bytes()) else {
                    panic!("not migrated: {a:?}\n{old}");
                };
                let spec: serde_json::Value = serde_json::from_slice(&fields).unwrap();
                assert_eq!(spec["user"], "usr_a");
                assert_eq!(spec["workdir"], "/home/usr_a/apps/api");
                assert_eq!(effective_legacy(&old), effective_new(&fields), "{a:?}");
                assert_eq!(effective_new(&fields)["port"], "8080", "lowercase port is the app's");
                // The same command, word for word.
                let exec_line = old.lines().find_map(|l| l.strip_prefix("ExecStart=")).unwrap();
                let words: Vec<&str> = spec["exec"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect();
                assert_eq!(exec_line.split_whitespace().collect::<Vec<_>>(), words, "{a:?}");
            }
        }
    }

    /// 1.29 applies only the panel's PORT: a unit whose stored PORT won on
    /// 1.28.5 keeps its form (the PORT in effect would change).
    #[test]
    fn a_stored_port_of_its_own_keeps_the_unit_as_it_was() {
        let a = app("python", Some("app.py"), None);
        let old = legacy_unit(&a, &pairs(&[("PORT", "12345"), ("TOKEN", "t")]));
        assert_eq!(effective_legacy(&old)["PORT"], "12345");
        assert!(matches!(plan_unit_migration(&a, HOME, old.as_bytes()), UnitPlan::Leave(w) if w.contains("PORT")));
    }

    /// 1.29 runs any `module:callable` under gunicorn; 1.28.5 ran
    /// `main:create` as a plain script: the command would change.
    #[test]
    fn a_start_command_this_version_builds_differently_keeps_the_unit_as_it_was() {
        let a = app("python", Some("main:create"), None);
        let old = legacy_unit(&a, &pairs(&[("TOKEN", "t")]));
        assert!(old.contains("ExecStart=/usr/bin/python3 main:create"), "{old}");
        assert!(matches!(plan_unit_migration(&a, HOME, old.as_bytes()), UnitPlan::Leave(w) if w.contains("start command")));
        let quoted = app("binary", Some("server"), Some("--name \"a b\""));
        let old = legacy_unit(&quoted, &[]);
        assert!(matches!(plan_unit_migration(&quoted, HOME, old.as_bytes()), UnitPlan::Leave(w) if w.contains("quotes")));
    }

    #[test]
    fn a_unit_in_this_versions_form_is_already_migrated() {
        let a = app("binary", Some("server"), None);
        let unit = "[Service]\nEnvironment=PORT=12004\nEnvironmentFile=/etc/amira-solo/app-env/amira-app-usr_a-api.env\n";
        assert_eq!(plan_unit_migration(&a, HOME, unit.as_bytes()), UnitPlan::AlreadyMigrated);
    }

    /// Anything that is not
    /// exactly the panel's rendering is left as it is.
    #[test]
    fn every_unusual_unit_is_left_unchanged() {
        let a = app("python", Some("main:app"), None);
        let base = legacy_unit(&a, &pairs(&[("TOKEN", "old"), ("B", "x")]));
        let env_line = "Environment=\"TOKEN=old\"\n";
        let cases: Vec<(&str, String)> = vec![
            ("quoted EnvironmentFile of ours", base.replace(env_line, &format!("{env_line}EnvironmentFile=\"/etc/amira-solo/app-env/amira-app-usr_a-api.env\"\n"))),
            ("optional EnvironmentFile of ours", base.replace(env_line, &format!("{env_line}EnvironmentFile=-/etc/amira-solo/app-env/amira-app-usr_a-api.env\n"))),
            ("an EnvironmentFile reset", base.replace(env_line, &format!("{env_line}EnvironmentFile=\n"))),
            ("a foreign EnvironmentFile", base.replace("RestartSec=5\n", "RestartSec=5\nEnvironmentFile=/srv/x.env\n")),
            ("an indented assignment", base.replace(env_line, &format!("{env_line} Environment=\"TOKEN=current\"\n"))),
            ("a spaced directive", base.replace(env_line, "Environment =\"TOKEN=old\"\n")),
            ("a C escape", base.replace(env_line, "Environment=\"TOKEN=a\\tb\"\n")),
            ("a specifier", base.replace(env_line, "Environment=\"TOKEN=%n\"\n")),
            ("two assignments on a line", base.replace(env_line, "Environment=\"TOKEN=old\" \"C=d\"\n")),
            ("an extra section", format!("{base}\n[X-Extra]\nEnvironment=\"Z=1\"\n")),
            ("another ExecStart", base.replace("--workers 2", "--workers 4")),
            ("Restart changed", base.replace("Restart=on-failure", "Restart=always")),
            ("a second PORT line", base.replace("Environment=PORT=12004\n", "Environment=PORT=12004\nEnvironment=PORT=9\n")),
            ("another port", base.replace("Environment=PORT=12004", "Environment=PORT=12005")),
            ("CRLF", base.replace('\n', "\r\n")),
            ("trailing text", format!("{base}# edited\n")),
            ("a comment line", base.replace("RestartSec=5\n", "RestartSec=5\n# tuned by hand\n")),
            ("a name the env file cannot carry", base.replace(env_line, "Environment=\"TO-KEN=old\"\n")),
            // systemd 255 does not load such a unit: it never started.
            ("a value with a noncharacter", base.replace(env_line, "Environment=\"TOKEN=x\u{ffff}y\"\n")),
        ];
        for (what, text) in cases {
            assert_ne!(text, base, "{what}: the case must change the unit");
            match plan_unit_migration(&a, HOME, text.as_bytes()) {
                UnitPlan::Leave(_) => {}
                other => panic!("{what}: {other:?}"),
            }
        }
        assert!(matches!(plan_unit_migration(&a, HOME, &[0xff, 0xfe]), UnitPlan::Leave(_)));
        // Another app's data (another port in the row) does not match either.
        let mut b = a.clone();
        b.port = Some(12005);
        assert!(matches!(plan_unit_migration(&b, HOME, base.as_bytes()), UnitPlan::Leave(_)));
        assert!(matches!(plan_unit_migration(&app("nodejs", None, None), HOME, base.as_bytes()), UnitPlan::Leave(_)));
    }

    /// An alias, and the drop-ins that
    /// apply through it, as systemd itself reports them.
    #[test]
    fn aliases_and_effective_drop_ins_keep_the_unit_as_it_was() {
        let d = tempfile::tempdir().unwrap();
        let (env, other) = (d.path().join("e.conf"), d.path().join("o.conf"));
        std::fs::write(&env, "[Service]\nEnvironment=TOKEN=current\n").unwrap();
        std::fs::write(&other, "[Service]\nNice=5\n").unwrap();
        let view = |names: &str, state: &str, drops: &str| judge_systemd_view("amira-app-usr_a-api", &format!("Names={names}\nLoadState={state}\nDropInPaths={drops}\nNeedDaemonReload=no\n"));
        let own = "amira-app-usr_a-api.service";
        assert_eq!(view(own, "loaded", ""), Ok(()));
        assert_eq!(view(own, "not-found", ""), Ok(()), "a new app");
        assert_eq!(view(own, "loaded", &other.display().to_string()), Ok(()));
        assert!(view(&format!("{own} api.service"), "loaded", "").unwrap_err().contains("other names"));
        assert!(view(own, "loaded", &format!("{} {}", other.display(), env.display())).unwrap_err().contains("e.conf"));
        assert!(view(own, "loaded", "/nonexistent/x.conf").is_err(), "one that cannot be read counts");
        assert!(view(own, "masked", "").is_err());
        assert!(judge_systemd_view("amira-app-usr_a-api", "").is_err());
    }

    /// Every drop-in folder systemd reads
    /// for the unit, in /etc, /run and /usr/lib, keeps it as it was.
    #[test]
    fn drop_ins_keep_the_unit_as_it_was() {
        let unit = "amira-app-usr_a-my-api";
        for dir in [
            "etc/systemd/system/amira-app-usr_a-my-api.service.d",
            "etc/systemd/system/amira-app-.service.d",
            "etc/systemd/system/amira-.service.d",
            "etc/systemd/system/amira-app-usr_a-my-.service.d",
            "etc/systemd/system/service.d",
            "run/systemd/system/amira-app-.service.d",
            "run/systemd/system/service.d",
            "usr/lib/systemd/system/amira-.service.d",
            "usr/lib/systemd/system/service.d",
        ] {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(root.path().join(dir)).unwrap();
            assert!(dropins_present(root.path(), unit).is_empty(), "{dir}: an empty folder changes nothing");
            std::fs::write(root.path().join(dir).join("override.conf"), "[Service]\nEnvironment=\"TOKEN=current\"\n").unwrap();
            assert_eq!(dropins_present(root.path(), unit).len(), 1, "{dir}");
        }
        // A drop-in folder that cannot be listed counts as drop-ins.
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
        std::fs::write(root.path().join("etc/systemd/system/service.d"), "").unwrap();
        assert!(!dropins_present(root.path(), unit).is_empty());
        // A drop-in that says nothing about the environment changes nothing.
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("run/systemd/system/service.d")).unwrap();
        std::fs::write(root.path().join("run/systemd/system/service.d/zzz-lxc.conf"), "[Service]\nProtectProc=default\n").unwrap();
        assert!(dropins_present(root.path(), unit).is_empty());
    }

    /// systemd itself reads both forms alike (run with a user manager:
    /// `cargo test -p amira-solo -- --ignored systemd_reads`).
    #[test]
    #[ignore]
    fn systemd_reads_the_same_environment_from_both_forms() {
        let ok = std::process::Command::new("systemctl").args(["--user", "is-system-running"]).output().map(|o| !o.stdout.is_empty()).unwrap_or(false);
        if !ok {
            eprintln!("SKIP: no systemd user manager");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let v = hard_values();
        let a = app("binary", Some("server"), None);
        let UnitPlan::Migrate { fields } = plan_unit_migration(&a, HOME, legacy_unit(&a, &v).as_bytes()) else { panic!() };
        let spec: serde_json::Value = serde_json::from_slice(&fields).unwrap();
        let tag = std::process::id();
        let envf = dir.path().join("app.env");
        let mut file = String::from("# Managed by Amira Solo\n");
        for pair in spec["env"].as_array().unwrap() {
            let (k, val) = (pair[0].as_str().unwrap(), pair[1].as_str().unwrap());
            if !k.starts_with(|c: char| c.is_ascii_digit()) {
                file.push_str(&format!("{k}=\"{}\"\n", val.replace('\\', "\\\\").replace('"', "\\\"")));
            }
        }
        std::fs::write(&envf, file).unwrap();
        let blocks = [legacy_env_lines(12004, &v), format!("Environment=PORT=12004\nEnvironmentFile={}\n", envf.display())];
        let mut got = Vec::new();
        for (i, block) in blocks.iter().enumerate() {
            let out = dir.path().join(format!("out{i}"));
            let name = format!("amira-envtest-{tag}-{i}.service");
            let path = dir.path().join(&name);
            std::fs::write(&path, format!("[Service]\nType=oneshot\nStandardOutput=file:{}\nExecStart=/usr/bin/env -0\n{block}", out.display())).unwrap();
            assert!(std::process::Command::new("systemctl").args(["--user", "link", path.to_str().unwrap()]).status().unwrap().success());
            let started = std::process::Command::new("systemctl").args(["--user", "start", &name]).status().unwrap().success();
            let _ = std::process::Command::new("systemctl").args(["--user", "disable", &name]).status();
            assert!(started, "{name}");
            let text = std::fs::read(&out).unwrap();
            let mut env: Vec<String> = text
                .split(|b| *b == 0)
                .filter_map(|e| std::str::from_utf8(e).ok())
                .map(str::to_owned)
                .filter(|e| v.iter().any(|(k, _)| e.starts_with(&format!("{k}="))) || e.starts_with("PORT="))
                .collect();
            env.sort();
            got.push(env);
        }
        let _ = std::process::Command::new("systemctl").args(["--user", "daemon-reload"]).status();
        assert_eq!(got[0], got[1]);
        for want in ["PORT=12004", "PCT=100% %n %%", "DOLLAR=$HOME and ${X} and `id`", "port=8080", "TABCTL=a\tb\u{1b}c"] {
            assert!(got[1].iter().any(|e| e == want), "{want} in {:?}", got[1]);
        }
    }
}
