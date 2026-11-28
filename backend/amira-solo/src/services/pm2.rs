//! PM2 process manager wrapper for Node.js applications.
//!
//! All commands run via `sudo -u {user}` with argument arrays (never shell
//! strings) to prevent command injection.
//!
//! Environment variables are passed via a temporary ecosystem.config.cjs file
//! (PM2 has no `--env KEY=VALUE` CLI flag).

use crate::error::AppError;

const PM2_PATH: &str = "/usr/local/bin/pm2";
const NPM_PATH: &str = "/usr/local/bin/npm";

/// Entry point meaning "run the package.json start script" (`npm start`).
pub const NPM_START: &str = "npm start";

/// Run a PM2 command as the given system user.
///
/// A command that starts processes first makes sure the user's PM2 daemon
/// runs inside its own systemd unit ([`ensure_daemon_in_unit`]). `pm2` starts
/// its daemon on demand as a child of whoever calls it: called from the
/// panel, the daemon and every app under it lived in the panel service's
/// control group, and a panel restart or upgrade killed them all.
async fn pm2_cmd(system_user: &str, args: &[&str]) -> Result<String, AppError> {
    if matches!(args.first().copied(), Some("start" | "restart" | "reload" | "resurrect")) {
        // The account's PM2 runs in its own confined service, or not at all
        // (never a daemon the PM2 CLI starts in the panel's own service).
        ensure_daemon_in_unit(system_user).await.map_err(|e| {
            AppError::SystemCommand(format!("PM2 could not be started in the account's own service (pm2-{system_user}): {e}"))
        })?;
    } else if !daemon_running(system_user).await {
        // Any other PM2 command starts a daemon when none runs — outside the
        // account's service. Nothing runs, so there is nothing to ask:
        // `jlist` is an empty list; `save` must never write an empty list.
        return Ok(if args.first().copied() == Some("jlist") { "[]".to_owned() } else { String::new() });
    }
    pm2_raw(system_user, args).await
}

/// Whether the account's PM2 daemon runs (its service, or a daemon outside it).
async fn daemon_running(system_user: &str) -> bool {
    unit_active(&format!("pm2-{system_user}")).await || daemon_outside_unit(system_user).await
}

/// `pm2 <args>` as the user, with no preparation.
async fn pm2_raw(system_user: &str, args: &[&str]) -> Result<String, AppError> {
    let mut cmd_args = vec!["-u", system_user, PM2_PATH];
    cmd_args.extend_from_slice(args);

    let output = crate::sudo::Sudo::new()
        .args(&cmd_args)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute pm2: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(AppError::SystemCommand(format!(
            "pm2 exited with {}: {stderr}",
            output.status
        )))
    }
}

/// Validate that an environment variable key is safe for interpolation into
/// a JS/JSON context: ASCII alphanumeric and underscores only, 1-128 chars.
///
/// This is defense-in-depth — callers should also validate before reaching
/// this layer.
fn validate_env_key(key: &str) -> Result<(), AppError> {
    if key.is_empty() || key.len() > 128 {
        return Err(AppError::Validation(
            "env var key must be 1-128 characters".to_owned(),
        ));
    }
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(AppError::Validation(format!(
            "env var key '{key}' contains invalid characters; only A-Z, a-z, 0-9, _ allowed"
        )));
    }
    Ok(())
}

/// Start a Node.js app with PM2 using an ecosystem config file for env vars.
pub async fn start(
    system_user: &str,
    app_name: &str,
    entry_point: &str,
    cwd: &str,
    port: i32,
    env_vars: &[(String, String)],
) -> Result<String, AppError> {
    // Build ecosystem.config.cjs with env vars (PM2 has no --env CLI flag).
    // Use serde_json for proper JSON-encoding of all values to prevent
    // JS object injection via crafted keys or values.
    let mut env_map = serde_json::Map::new();
    env_map.insert(
        "PORT".to_owned(),
        serde_json::Value::String(port.to_string()),
    );
    for (key, value) in env_vars {
        validate_env_key(key)?;
        // PORT is the panel's: an app's own PORT never replaces the port
        // the panel gave it.
        if key == "PORT" {
            continue;
        }
        env_map.insert(key.clone(), serde_json::Value::String(value.clone()));
    }

    let env_json = serde_json::to_string_pretty(&serde_json::Value::Object(env_map))
        .map_err(|e| AppError::Internal(format!("failed to serialize env vars: {e}")))?;

    // JSON-escape the string values used in the JS object literal.
    let app_name_json = serde_json::to_string(app_name)
        .map_err(|e| AppError::Internal(format!("failed to serialize app_name: {e}")))?;
    // `npm start` runs npm itself with the `start` argument.
    let (script, script_args) = if entry_point == NPM_START {
        (NPM_PATH, "start")
    } else {
        (entry_point, "")
    };
    let entry_point_json = serde_json::to_string(script)
        .map_err(|e| AppError::Internal(format!("failed to serialize entry_point: {e}")))?;
    let args_line = if script_args.is_empty() {
        String::new()
    } else {
        format!("\n    args: {},", serde_json::Value::String(script_args.to_owned()))
    };
    let cwd_json = serde_json::to_string(cwd)
        .map_err(|e| AppError::Internal(format!("failed to serialize cwd: {e}")))?;

    let ecosystem = format!(
        r#"module.exports = {{
  apps: [{{
    name: {app_name_json},
    script: {entry_point_json},{args_line}
    cwd: {cwd_json},
    env: {env_json}
  }}]
}};"#,
    );

    let eco_path = write_ecosystem(system_user, app_name, cwd, &ecosystem).await?;

    // Start via ecosystem file.
    pm2_cmd(system_user, &["start", &eco_path]).await
}

/// Where an app's PM2 ecosystem file lives: in the account's home, outside
/// any web root (`~/.amira-pm2/<app>.config.cjs`). `.cjs` because PM2 loads
/// it with require() and a package.json "type": "module" would break `.js`.
#[must_use]
pub fn ecosystem_path(system_user: &str, app_name: &str) -> String {
    let safe: String = app_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    format!("/home/{system_user}/.amira-pm2/{safe}.config.cjs")
}

/// Write an app's ecosystem file (it holds the app's environment, secrets
/// included) as the account, 0600, outside the web root, and remove the
/// `ecosystem.config.cjs` older releases left in `cwd` (often the document
/// root, served 0644). The file is created empty and narrowed before the
/// content goes in; no /tmp copy is ever made.
pub async fn write_ecosystem(system_user: &str, app_name: &str, cwd: &str, ecosystem: &str) -> Result<String, AppError> {
    use crate::services::system_user::{run_as_user, write_file_as_user};
    let eco_path = ecosystem_path(system_user, app_name);
    let dir = format!("/home/{system_user}/.amira-pm2");
    run_as_user(system_user, &["mkdir", "-p", "--", &dir]).await?;
    run_as_user(system_user, &["chmod", "700", "--", &dir]).await?;
    write_file_as_user(system_user, &eco_path, b"").await?;
    run_as_user(system_user, &["chmod", "600", "--", &eco_path]).await?;
    write_file_as_user(system_user, &eco_path, ecosystem.as_bytes()).await?;
    let legacy = format!("{}/ecosystem.config.cjs", cwd.trim_end_matches('/'));
    let _ = run_as_user(system_user, &["rm", "-f", "--", &legacy]).await;
    Ok(eco_path)
}

/// Names of the user's PM2 processes (empty when PM2 cannot be asked).
pub async fn process_names(system_user: &str) -> Vec<String> {
    // Through [`procs`]: `pm2 jlist` with no daemon running would start one
    // inside the panel's own service (merge 1.29).
    procs(system_user).await.unwrap_or_default().into_iter().map(|p| p.name).collect()
}

/// How PM2 runs process `name`: (script, working folder, arguments), from a
/// `pm2 jlist` output.
pub fn process_definition(jlist: &str, name: &str) -> Option<(String, String, Vec<String>)> {
    let list = serde_json::from_str::<Vec<serde_json::Value>>(jlist).ok()?;
    let p = list.iter().find(|p| p.get("name").and_then(serde_json::Value::as_str) == Some(name))?;
    let env = p.get("pm2_env")?;
    let script = env.get("pm_exec_path")?.as_str()?.to_owned();
    let cwd = env.get("pm_cwd")?.as_str()?.to_owned();
    let args = match env.get("args") {
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect(),
        Some(serde_json::Value::String(s)) => s.split_whitespace().map(str::to_owned).collect(),
        _ => Vec::new(),
    };
    Some((script, cwd, args))
}

/// Restart PM2 process `name` with `env`: started again from a fresh
/// ecosystem file with the script and folder PM2 already runs it with, so the
/// app's current environment applies (a plain `pm2 restart` keeps the one
/// it was started with; `--update-env` would put secrets on a command line).
/// Falls back to a plain restart for a process with other arguments.
pub async fn restart_with_env(system_user: &str, name: &str, port: i32, env: &[(String, String)]) -> Result<String, AppError> {
    let jlist = pm2_cmd(system_user, &["jlist"]).await.unwrap_or_default();
    let Some((script, cwd, args)) = process_definition(&jlist, name) else {
        return restart(system_user, name).await;
    };
    let entry = if args == ["start"] && script.ends_with("npm-cli.js") || (args == ["start"] && script == NPM_PATH) {
        NPM_START.to_owned()
    } else if args.is_empty() {
        script
    } else {
        // A process with arguments (deploy_python runs
        // gunicorn/uvicorn with `interpreter: none`) is started again from an
        // ecosystem file with the same script, arguments and interpreter.
        let interpreter = process_interpreter(&jlist, name);
        let mut env_map = serde_json::Map::new();
        env_map.insert("PORT".to_owned(), serde_json::json!(port.to_string()));
        for (k, v) in env {
            validate_env_key(k)?;
            if k != "PORT" {
                env_map.insert(k.clone(), serde_json::json!(v));
            }
        }
        let mut app = serde_json::json!({ "name": name, "script": script, "args": args, "cwd": cwd, "env": env_map });
        if let Some(i) = interpreter {
            app["interpreter"] = serde_json::json!(i);
        }
        let ecosystem = format!("module.exports = {{ apps: [{}] }};", serde_json::to_string_pretty(&app).unwrap_or_default());
        let eco_path = write_ecosystem(system_user, name, &cwd, &ecosystem).await?;
        let _ = delete(system_user, name).await;
        return pm2_cmd(system_user, &["start", &eco_path]).await;
    };
    let _ = delete(system_user, name).await;
    start(system_user, name, &entry, &cwd, port, env).await
}

/// The interpreter PM2 runs process `name` with ("none" for a binary).
fn process_interpreter(jlist: &str, name: &str) -> Option<String> {
    let list = serde_json::from_str::<Vec<serde_json::Value>>(jlist).ok()?;
    let p = list.iter().find(|p| p.get("name").and_then(serde_json::Value::as_str) == Some(name))?;
    p.get("pm2_env")?.get("exec_interpreter")?.as_str().map(str::to_owned)
}

/// The `name` of every process of a `pm2 jlist` output.
pub fn names_in_jlist(jlist: &str) -> Vec<String> {
    serde_json::from_str::<Vec<serde_json::Value>>(jlist)
        .unwrap_or_default()
        .iter()
        .filter_map(|p| p.get("name").and_then(serde_json::Value::as_str).map(str::to_owned))
        .collect()
}

/// Stop every PM2 app of the user (account suspension).
pub async fn stop_all(system_user: &str) -> Result<String, AppError> {
    pm2_cmd(system_user, &["stop", "all"]).await
}

/// One process of a user's PM2 list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub name: String,
    /// Its working directory.
    pub cwd: String,
    /// Running, or on its way there (`online`, `launching`, `waiting
    /// restart`); `stopped` and `errored` are not.
    pub alive: bool,
}

/// `pm2 jlist` as [`Proc`]s.
pub fn parse_procs(jlist: &str) -> Vec<Proc> {
    let Ok(list) = serde_json::from_str::<Vec<serde_json::Value>>(jlist) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?.to_owned();
            let env = p.get("pm2_env");
            let cwd = env.and_then(|e| e.get("pm_cwd")).and_then(serde_json::Value::as_str).unwrap_or("").to_owned();
            let status = env.and_then(|e| e.get("status")).and_then(serde_json::Value::as_str).unwrap_or("");
            Some(Proc { name, cwd, alive: matches!(status, "online" | "launching" | "waiting restart") })
        })
        .collect()
}

/// The user's PM2 processes; `None` when PM2 could not be asked. No daemon
/// means no process — and none is started just to ask (`pm2 jlist` would
/// start one, inside the panel's own service).
pub async fn procs(system_user: &str) -> Option<Vec<Proc>> {
    crate::services::system_user::validate_username(system_user).ok()?;
    if !unit_active(&format!("pm2-{system_user}")).await && !daemon_outside_unit(system_user).await {
        return Some(Vec::new());
    }
    pm2_raw(system_user, &["jlist"]).await.ok().map(|j| parse_procs(&j))
}

/// The ecosystem file MCP `deploy_python` writes (`module.exports = { apps:
/// [ <JSON> ] };`) with the environment replaced: `PORT` and `env`. `None`
/// when the file is not in that form (the owner changed it by hand).
pub fn ecosystem_with_env(text: &str, port: i32, env: &[(String, String)]) -> Option<String> {
    let start = text.find('[')?;
    let end = text.rfind(']')?;
    let mut apps: Vec<serde_json::Value> = serde_json::from_str(text.get(start..=end)?).ok()?;
    if apps.len() != 1 || !apps[0].is_object() {
        return None;
    }
    let mut map = serde_json::Map::new();
    map.insert("PORT".to_owned(), serde_json::Value::String(port.to_string()));
    for (k, v) in env {
        validate_env_key(k).ok()?;
        if k != "PORT" {
            map.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
    }
    apps[0].as_object_mut()?.insert("env".to_owned(), serde_json::Value::Object(map));
    Some(format!("module.exports = {{ apps: [{}] }};", serde_json::to_string_pretty(&apps[0]).ok()?))
}

/// A file of the tenant, read as the tenant.
pub async fn read_as_tenant(system_user: &str, path: &str) -> Option<String> {
    // Bounded: a FIFO or an endless file must not hold the panel.
    as_tenant(system_user, &["/usr/bin/timeout", "10", "/usr/bin/head", "-c", "4194304", "--", path], None).await.ok()
}

/// `pm2 start <ecosystem file>` (the daemon in the account's own service).
pub async fn start_file(system_user: &str, eco_path: &str) -> Result<String, AppError> {
    pm2_cmd(system_user, &["start", eco_path]).await
}

/// Stop a PM2 app by name.
pub async fn stop(system_user: &str, app_name: &str) -> Result<String, AppError> {
    pm2_cmd(system_user, &["stop", app_name]).await
}

/// Restart a PM2 app by name.
pub async fn restart(system_user: &str, app_name: &str) -> Result<String, AppError> {
    pm2_cmd(system_user, &["restart", app_name]).await
}

/// Delete a PM2 app (stop + remove from PM2 list).
pub async fn delete(system_user: &str, app_name: &str) -> Result<String, AppError> {
    pm2_cmd(system_user, &["delete", app_name]).await
}

/// Get PM2 process info as JSON for a specific app.
pub async fn describe(system_user: &str, app_name: &str) -> Result<String, AppError> {
    pm2_cmd(system_user, &["describe", app_name]).await
}

/// Get logs for a PM2 app (last N lines).
pub async fn logs(system_user: &str, app_name: &str, lines: u32) -> Result<String, AppError> {
    let lines_str = lines.to_string();
    pm2_cmd(
        system_user,
        &["logs", app_name, "--lines", &lines_str, "--nostream"],
    )
    .await
}

/// PM2's CLI output without the ASCII-art banner, the process table and
/// colour codes: only its `[PM2]` status lines (and error lines). The raw
/// output of a first `pm2 start` is ~3 KB of banner, useless to an agent.
pub fn clean_output(raw: &str) -> String {
    let mut text = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI sequence: ESC [ ... final byte in @..~
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if ('@'..='~').contains(&n) {
                        break;
                    }
                }
            }
            continue;
        }
        text.push(c);
    }
    text.lines()
        .map(str::trim)
        .filter(|l| {
            l.starts_with("[PM2]") || l.starts_with("[PM2][ERROR]") || l.to_ascii_lowercase().starts_with("error")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The process list in `pm2 jlist` output (or a saved dump). PM2 may print
/// notices ("[PM2] In-memory PM2 is out-of-date …") before the JSON line;
/// `None` when no list can be read, an empty list for empty output.
pub fn jlist_array(raw: &str) -> Option<Vec<serde_json::Value>> {
    if raw.trim().is_empty() {
        return Some(Vec::new());
    }
    if let Ok(list) = serde_json::from_str::<Vec<serde_json::Value>>(raw.trim()) {
        return Some(list);
    }
    raw.lines()
        .rev()
        .filter(|l| l.trim_start().starts_with('['))
        .find_map(|l| serde_json::from_str::<Vec<serde_json::Value>>(l.trim()).ok())
}

/// Of `names`, the processes PM2 lists as "online" (a stopped or errored
/// entry is not running).
pub fn online_in(jlist: &str, names: &[String]) -> Vec<String> {
    jlist_array(jlist)
        .unwrap_or_default()
        .iter()
        .filter(|p| p.get("pm2_env").and_then(|e| e.get("status")).and_then(serde_json::Value::as_str) == Some("online"))
        .filter_map(|p| p.get("name").and_then(serde_json::Value::as_str))
        .filter(|n| names.iter().any(|x| x == n))
        .map(str::to_owned)
        .collect()
}

/// The restart count of `name` when PM2 lists it online; None otherwise.
pub fn online_restarts_in(jlist: &str, name: &str) -> Option<u64> {
    jlist_array(jlist)?
        .iter()
        .find(|p| p.get("name").and_then(serde_json::Value::as_str) == Some(name))
        .and_then(|p| p.get("pm2_env"))
        .filter(|e| e.get("status").and_then(serde_json::Value::as_str) == Some("online"))
        .map(|e| e.get("restart_time").and_then(serde_json::Value::as_u64).unwrap_or(0))
}

/// [`online_restarts_in`] for the user's PM2 (asked only when a daemon runs).
pub async fn online_restarts(system_user: &str, name: &str) -> Option<u64> {
    if !unit_active(&format!("pm2-{system_user}")).await && !daemon_outside_unit(system_user).await {
        return None;
    }
    match tokio::time::timeout(std::time::Duration::from_secs(20), pm2_raw(system_user, &["jlist"])).await {
        Ok(Ok(j)) => online_restarts_in(&j, name),
        _ => None,
    }
}

/// PM2's log lines as they are, only terminal escapes taken out (the app's
/// own error lines are part of the answer, not only the "[PM2]" ones).
pub fn plain_log(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\n' || c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out.trim().to_owned()
}

/// Whether one of `names` is online in the user's PM2. PM2 is asked only
/// when a daemon runs (`pm2 jlist` would start one), within 20 seconds.
pub async fn is_online(system_user: &str, names: &[String]) -> bool {
    if !unit_active(&format!("pm2-{system_user}")).await && !daemon_outside_unit(system_user).await {
        return false;
    }
    match tokio::time::timeout(std::time::Duration::from_secs(20), pm2_raw(system_user, &["jlist"])).await {
        Ok(Ok(j)) => !online_in(&j, names).is_empty(),
        _ => false,
    }
}

/// Names of the user's PM2 processes that belong to an app: any of `names`,
/// or a process whose `PORT` environment variable is `port`.
pub fn matching_processes(jlist: &str, names: &[String], port: Option<i32>) -> Vec<String> {
    let Some(list) = jlist_array(jlist) else {
        return Vec::new();
    };
    let port = port.map(|p| p.to_string());
    let mut out = Vec::new();
    for p in &list {
        let Some(name) = p.get("name").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let env = p.get("pm2_env");
        let env_port = env
            .and_then(|e| e.get("PORT").or_else(|| e.get("env").and_then(|v| v.get("PORT"))))
            .map(|v| v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string()));
        let by_name = names.iter().any(|n| n == name);
        let by_port = port.is_some() && env_port == port;
        if (by_name || by_port) && !out.iter().any(|o| o == name) {
            out.push(name.to_owned());
        }
    }
    out
}

/// Stop and delete every PM2 process of an app (as the app's user, whose
/// HOME — and so PM2_HOME — sudo sets), then `pm2 save` so it does not come
/// back at boot. Returns the deleted process names.
///
/// MCP `deploy_nodejs` names the process after the app (`api-example-com`)
/// while the panel uses `<user>-<app>`; deleting only one of the two names
/// left the other process running after `delete_app` said it was deleted.
/// The PM2 processes of an app (by name or port) that still exist after a
/// delete; an error when PM2 cannot be asked while the account's PM2 service
/// runs ("nothing listed" is not "stopped").
pub async fn remaining_processes(system_user: &str, names: &[String], port: Option<i32>) -> Result<Vec<String>, AppError> {
    // No PM2 daemon at all (its service down — known, not "no answer" — and
    // none outside it): nothing of it runs; the port must be free too.
    // Every other case asks PM2, and an answer that
    // cannot be read is an error, never "stopped".
    let unit = format!("pm2-{system_user}.service");
    let state = tokio::process::Command::new("systemctl")
        .args(["is-active", &unit])
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    if matches!(state.as_str(), "inactive" | "failed") && !daemon_outside_unit(system_user).await {
        if let Some(p) = port {
            if crate::services::apps::port_in_use(p, std::time::Duration::from_secs(3)).await {
                return Err(AppError::SystemCommand(format!("port {p} still answers although PM2 of {system_user} does not run")));
            }
        }
        return Ok(Vec::new());
    }
    let jlist = pm2_raw(system_user, &["jlist"])
        .await
        .map_err(|e| AppError::SystemCommand(format!("PM2 of {system_user} cannot be asked whether the app stopped: {e}")))?;
    if jlist_array(&jlist).is_none() {
        return Err(AppError::SystemCommand(format!("pm2 jlist of {system_user} cannot be read")));
    }
    Ok(matching_processes(&jlist, names, port))
}

pub async fn delete_app_processes(system_user: &str, names: &[String], port: Option<i32>) -> Vec<String> {
    let jlist = pm2_cmd(system_user, &["jlist"]).await.unwrap_or_default();
    let mut targets = matching_processes(&jlist, names, port);
    if targets.is_empty() {
        // jlist unavailable: try the names directly.
        targets = names.to_vec();
    }
    let mut deleted = Vec::new();
    for name in &targets {
        if pm2_cmd(system_user, &["delete", name]).await.is_ok() {
            deleted.push(name.clone());
        }
    }
    let _ = save(system_user).await;
    deleted
}

/// Names of the user's PM2 processes that run from inside `dir` (their
/// working directory is `dir` or below it).
pub fn processes_in_dir(jlist: &str, dir: &str) -> Vec<String> {
    let Some(list) = jlist_array(jlist) else {
        return Vec::new();
    };
    let dir = dir.trim_end_matches('/');
    if dir.is_empty() {
        return Vec::new();
    }
    list.iter()
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?;
            let cwd = p.get("pm2_env")?.get("pm_cwd")?.as_str()?.trim_end_matches('/');
            (cwd == dir || cwd.starts_with(&format!("{dir}/"))).then(|| name.to_owned())
        })
        .collect()
}

/// A deleted site's apps: apps deployed to it (Deploy page, MCP
/// `deploy_nodejs` / `deploy_python`) run from its folder under PM2 without
/// an Apps entry, so they are not stopped with an Apps entry.
/// Deletes the processes whose working directory is in `docroot`, and the
/// default MCP name (`<domain with dashes>`).
pub async fn delete_site_processes(system_user: &str, docroot: &str, domain: &str) -> Vec<String> {
    let jlist = pm2_cmd(system_user, &["jlist"]).await.unwrap_or_default();
    let mut targets = processes_in_dir(&jlist, docroot);
    for n in matching_processes(&jlist, &[domain.replace('.', "-")], None) {
        if !targets.contains(&n) {
            targets.push(n);
        }
    }
    let mut deleted = Vec::new();
    for name in &targets {
        if pm2_cmd(system_user, &["delete", name]).await.is_ok() {
            deleted.push(name.clone());
        }
    }
    if !deleted.is_empty() {
        let _ = save(system_user).await;
    }
    deleted
}

/// Save the current PM2 process list so it persists across reboots.
///
/// `--force`: without it PM2 refuses to save an empty list ("PM2 is not
/// managing any process, skipping save"), so the account's last app stayed
/// in the saved list after it was deleted — and the account's PM2 service
/// would start it again at the next boot.
pub async fn save(system_user: &str) -> Result<String, AppError> {
    pm2_cmd(system_user, &["save", "--force"]).await
}

/// Marks the unit text of this version; an older unit file is rewritten.
const PM2_UNIT_MARK: &str = "# amira-pm2-unit 2";

/// `pm2-<user>.service`: the user's PM2 daemon and, under it, the user's
/// Node.js apps — in their own control group, started at boot.
///
/// `ExecStart` is `pm2 ping`: it starts the daemon and succeeds also when
/// nothing is saved yet (`pm2 resurrect` fails then, and with it the unit —
/// systemd would kill the daemon). The saved apps come back in
/// `ExecStartPost`, whose failure is ignored.
///
/// The file itself is written by root: the root helper (`rootfs
/// unit-install pm2-<user>`, its own template) for the panel, `upgrade.sh`
/// for servers that are upgraded. This is the reference text; the tests
/// check that both write exactly it (and run it).
#[cfg_attr(not(test), allow(dead_code))]
#[must_use]
pub fn unit_text(system_user: &str) -> String {
    let user_home = format!("/home/{system_user}");
    format!(
        "{PM2_UNIT_MARK}\n\
         [Unit]\n\
         Description=PM2 process manager for {system_user}\n\
         After=network.target\n\
         \n\
         [Service]\n\
         Type=forking\n\
         User={system_user}\n\
         Group={system_user}\n\
         Environment=PM2_HOME={user_home}/.pm2\n\
         Environment=PATH=/usr/local/bin:/usr/bin:/bin\n\
         PIDFile={user_home}/.pm2/pm2.pid\n\
         Restart=on-failure\n\
         ExecStart=/usr/local/bin/pm2 ping\n\
         ExecStartPost=-/usr/local/bin/pm2 resurrect\n\
         ExecReload=/usr/local/bin/pm2 reload all\n\
         ExecStop=/usr/local/bin/pm2 kill\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         ReadWritePaths={user_home}\n\
         PrivateTmp=yes\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

#[cfg(test)]
mod list_tests {
    use super::*;

    #[test]
    fn a_notice_before_the_list_is_skipped_and_ports_are_read_from_jlist_and_dump() {
        let jlist = "[PM2] In-memory PM2 is out-of-date, do:\n[PM2] $ pm2 update\n[{\"name\":\"a\",\"pm2_env\":{\"PORT\":\"12004\"}},{\"name\":\"b\",\"pm2_env\":{\"env\":{\"PORT\":12006}}}]\n";
        assert_eq!(jlist_array(jlist).map(|l| l.len()), Some(2));
        assert_eq!(matching_processes(jlist, &["a".to_owned()], None), vec!["a".to_owned()]);
        assert_eq!(online_in(jlist, &["a".to_owned(), "b".to_owned()]), Vec::<String>::new(), "no status: not online");
        let j2 = "[{\"name\":\"a\",\"pm2_env\":{\"status\":\"stopped\"}},{\"name\":\"b\",\"pm2_env\":{\"status\":\"online\"}}]";
        assert_eq!(online_in(j2, &["a".to_owned(), "b".to_owned()]), vec!["b".to_owned()], "a stopped entry is not running");
        assert_eq!(processes_in_dir("[PM2] notice\n[{\"name\":\"s\",\"pm2_env\":{\"pm_cwd\":\"/home/u/public_html\"}}]", "/home/u/public_html"), vec!["s".to_owned()]);
        assert_eq!(jlist_array(""), Some(Vec::new()));
        assert!(jlist_array("error: daemon not running").is_none());
        let j3 = "[{\"name\":\"n\",\"pm2_env\":{\"status\":\"online\",\"restart_time\":2}},{\"name\":\"m\",\"pm2_env\":{\"status\":\"errored\"}}]";
        assert_eq!(online_restarts_in(j3, "n"), Some(2));
        assert_eq!(online_restarts_in(j3, "m"), None, "errored is not online");
        assert_eq!(plain_log("\u{1b}[31m0|usr_a-app | Error: listen EADDRINUSE\u{1b}[39m\n"), "0|usr_a-app | Error: listen EADDRINUSE", "the app's own line stays");
    }
}

async fn unit_active(service_name: &str) -> bool {
    tokio::process::Command::new("systemctl")
        .args(["is-active", "--quiet", service_name])
        .status()
        .await
        .is_ok_and(|s| s.success())
}

/// Make the user's PM2 daemon run inside `pm2-<user>.service`. Returns
/// `true` when a daemon that ran outside the unit (started by an older
/// panel) was moved: its apps are saved, stopped and started again by the
/// unit — one restart, logged.
pub async fn ensure_daemon_in_unit(system_user: &str) -> Result<bool, AppError> {
    ensure_startup(system_user).await?;
    let service_name = format!("pm2-{system_user}");
    if unit_active(&service_name).await {
        return Ok(false);
    }
    // A daemon outside the unit? `pm2 ping` would start one, so look for the
    // process instead.
    let outside = daemon_outside_unit(system_user).await;
    if outside {
        let _ = pm2_raw(system_user, &["save", "--force"]).await;
        let _ = pm2_raw(system_user, &["kill"]).await;
    }
    let start = crate::sudo::Sudo::new()
        .args(["systemctl", "start", &service_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl start {service_name} failed: {e}")))?;
    if !start.status.success() {
        return Err(AppError::SystemCommand(format!("systemctl start {service_name} failed: {}", String::from_utf8_lossy(&start.stderr).trim())));
    }
    if outside {
        tracing::warn!(user = system_user, "PM2 moved into {service_name}: this account's Node.js apps were restarted once; from now on a panel restart does not touch them");
    } else {
        tracing::info!(user = system_user, "{service_name} started");
    }
    Ok(outside)
}

/// Whether the user has a saved PM2 process list with at least one process
/// (`pm2 save` writes `~/.pm2/dump.pm2`; the unit brings it back at boot).
pub async fn has_saved_apps(system_user: &str) -> bool {
    let dump = format!("/home/{system_user}/.pm2/dump.pm2");
    as_tenant(system_user, &["/usr/bin/grep", "-q", "--", "\"pm_exec_path\"", &dump], None).await.is_ok()
}

fn unit_path(system_user: &str) -> String {
    format!("/etc/systemd/system/pm2-{system_user}.service")
}

async fn daemon_outside_unit(system_user: &str) -> bool {
    as_tenant(system_user, &["pgrep", "-u", system_user, "-f", "PM2 v.*God Daemon"], None).await.is_ok_and(|out| !out.trim().is_empty())
}

async fn systemctl_logged(action: &str, service_name: &str) {
    match crate::sudo::Sudo::new().args(["systemctl", action, service_name]).output().await {
        Ok(out) if out.status.success() => {}
        Ok(out) => tracing::warn!(unit = service_name, action, error = %String::from_utf8_lossy(&out.stderr).trim(), "systemctl failed for the PM2 service"),
        Err(e) => tracing::warn!(unit = service_name, action, error = %e, "systemctl failed for the PM2 service"),
    }
}

/// Stop the user's PM2 daemon wherever it runs (its unit, or outside it),
/// and keep the unit from starting at boot.
async fn stop_daemon(system_user: &str) {
    let service_name = format!("pm2-{system_user}");
    if tokio::fs::metadata(unit_path(system_user)).await.is_ok() {
        systemctl_logged("stop", &service_name).await;
        systemctl_logged("disable", &service_name).await;
    }
    if daemon_outside_unit(system_user).await {
        let _ = pm2_raw(system_user, &["kill"]).await;
    }
}

/// Account suspended: its Node.js apps stop and do not start at boot. The
/// saved list stays, for [`resume_after_suspension`].
pub async fn stop_for_suspension(system_user: &str) {
    if crate::services::system_user::validate_username(system_user).is_err() {
        return;
    }
    stop_daemon(system_user).await;
}

/// Account unsuspended: its saved Node.js apps start again, and at boot.
pub async fn resume_after_suspension(system_user: &str) {
    if crate::services::system_user::validate_username(system_user).is_err() || !has_saved_apps(system_user).await {
        return;
    }
    match ensure_daemon_in_unit(system_user).await {
        Ok(_) => systemctl_logged("enable", &format!("pm2-{system_user}")).await,
        Err(e) => tracing::warn!(user = system_user, error = %e, "could not start the account's PM2 service"),
    }
}

/// Account deleted: stop the daemon and remove its unit (before `userdel`,
/// which refuses a user that still has processes).
pub async fn remove_unit(system_user: &str) {
    if crate::services::system_user::validate_username(system_user).is_err() {
        return;
    }
    stop_daemon(system_user).await;
    if tokio::fs::metadata(unit_path(system_user)).await.is_err() {
        return;
    }
    // `rm -f` and `daemon-reload` through the root helper (rootfs), which
    // accepts exactly /etc/systemd/system/pm2-usr_<name>.service (merge
    // 1.29: the variant's account-units.sh pm2-remove did the same).
    // account-user.sh delete removes it too, for accounts deleted elsewhere.
    match crate::sudo::Sudo::new().args(["rm", "-f", "--", &unit_path(system_user)]).output().await {
        Ok(out) if out.status.success() => {
            let _ = crate::sudo::Sudo::new().args(["systemctl", "daemon-reload"]).output().await;
        }
        Ok(out) => tracing::warn!(user = system_user, error = %String::from_utf8_lossy(&out.stderr).trim(), "could not remove the PM2 unit"),
        Err(e) => tracing::warn!(user = system_user, error = %e, "could not remove the PM2 unit"),
    }
}


/// Ensure PM2 startup systemd unit exists for this user.
/// Creates a systemd service that auto-starts PM2 and resurrects saved apps on boot.
/// Idempotent — safe to call multiple times.
pub async fn ensure_startup(system_user: &str) -> Result<(), AppError> {
    crate::services::system_user::validate_username(system_user)?;
    let service_name = format!("pm2-{system_user}");
    let service_path = unit_path(system_user);

    // Skip if the unit of this version is already there (the helper writes
    // it world-readable; an older unit, or one left unreadable by an older
    // build, is written again).
    if tokio::fs::read_to_string(&service_path).await.is_ok_and(|text| text.starts_with(PM2_UNIT_MARK)) {
        return Ok(());
    }

    // The helper writes the unit from its own template; only the user is
    // sent (no caller unit text).
    let fields = serde_json::json!({ "user": system_user }).to_string();
    crate::services::apps::install_unit_fields(&format!("pm2-{system_user}"), fields.as_bytes())
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to install PM2 unit: {e}")))?;

    let reload = crate::sudo::Sudo::new()
        .args(["systemctl", "daemon-reload"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl daemon-reload failed: {e}")))?;
    if !reload.status.success() {
        return Err(AppError::SystemCommand(format!(
            "systemctl daemon-reload failed: {}",
            String::from_utf8_lossy(&reload.stderr).trim()
        )));
    }

    let enable = crate::sudo::Sudo::new()
        .args(["systemctl", "enable", &service_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl enable failed: {e}")))?;
    if !enable.status.success() {
        return Err(AppError::SystemCommand(format!(
            "systemctl enable failed: {}",
            String::from_utf8_lossy(&enable.stderr).trim()
        )));
    }

    tracing::info!(user = system_user, "PM2 startup service enabled");
    Ok(())
}

// ── Boot behaviour (Apps "Startup Mode") ────────────────────────────

/// Run a command as the hosting user and return its stdout.
async fn as_tenant(system_user: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<String, AppError> {
    use tokio::io::AsyncWriteExt;
    crate::services::system_user::validate_username(system_user)?;
    let mut child = crate::sudo::Sudo::new()
        .args(["--non-interactive", "-u", system_user, "--"])
        .args(args)
        .stdin(if stdin.is_some() { std::process::Stdio::piped() } else { std::process::Stdio::null() })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("{} as {system_user}: {e}", args[0])))?;
    if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(data)
            .await
            .map_err(|e| AppError::SystemCommand(format!("{} as {system_user}: {e}", args[0])))?;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("{} as {system_user}: {e}", args[0])))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(AppError::SystemCommand(format!(
            "{} as {system_user} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Status that `pm2 resurrect` registers without launching.
const DUMP_STOPPED: &str = "stopped";

/// Mark the processes named in `held` as stopped in a PM2 dump.
///
/// `~/.pm2/dump.pm2` (written by `pm2 save`) is a JSON array of each
/// process's `pm2_env`, with its `name` and `status`. On `pm2 resurrect`
/// (the per-user `pm2-<user>` unit at boot) PM2 registers an entry whose
/// status is `stopped` without launching it (`God.prepare`, PM2 6). So a
/// held app stays known to PM2 (`pm2 start <name>`, `pm2 ls`, logs and the
/// panel's Start keep working) but no longer comes back by itself after a
/// reboot. Removing the entry instead would make PM2 forget the app.
///
/// Returns the new dump, or `None` when nothing had to change.
pub fn hold_in_dump(dump: &str, held: &[String]) -> Result<Option<String>, serde_json::Error> {
    let mut entries: Vec<serde_json::Value> = serde_json::from_str(dump)?;
    let mut changed = false;
    for entry in &mut entries {
        let Some(obj) = entry.as_object_mut() else {
            continue;
        };
        let is_held = obj
            .get("name")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|name| held.iter().any(|h| h == name));
        if is_held && obj.get("status").and_then(serde_json::Value::as_str) != Some(DUMP_STOPPED) {
            obj.insert("status".to_owned(), serde_json::Value::String(DUMP_STOPPED.to_owned()));
            changed = true;
        }
    }
    if !changed {
        return Ok(None);
    }
    serde_json::to_string_pretty(&entries).map(Some)
}

/// Keep the PM2 processes named in `held` from starting at boot, by marking
/// them stopped in the user's saved process list (see [`hold_in_dump`]).
/// Call it after every `pm2 save` for the user: a save writes each
/// process's live status back. Everything runs as the hosting user (the
/// dump lives in their home). No dump yet means nothing to hold.
pub async fn hold_at_boot(system_user: &str, held: &[String]) -> Result<(), AppError> {
    crate::services::system_user::validate_username(system_user)?;
    if held.is_empty() {
        return Ok(());
    }
    let dump = format!("/home/{system_user}/.pm2/dump.pm2");
    if as_tenant(system_user, &["/usr/bin/test", "-f", &dump], None).await.is_err() {
        return Ok(());
    }
    let current = as_tenant(system_user, &["/usr/bin/timeout", "10", "/usr/bin/head", "-c", "16777216", "--", &dump], None).await?;
    let Some(updated) = hold_in_dump(&current, held)
        .map_err(|e| AppError::Internal(format!("could not read the PM2 process list {dump}: {e}")))?
    else {
        return Ok(());
    };
    // Written next to it and renamed over it: a half-written dump would be
    // ignored by `pm2 resurrect`. 0600 before any content: it holds env vars.
    let tmp = format!("{dump}.amira-tmp");
    as_tenant(system_user, &["/usr/bin/tee", "--", &tmp], Some(b"")).await?;
    as_tenant(system_user, &["/usr/bin/chmod", "600", "--", &tmp], None).await?;
    as_tenant(system_user, &["/usr/bin/tee", "--", &tmp], Some(updated.as_bytes())).await?;
    as_tenant(system_user, &["/usr/bin/mv", "-f", "--", &tmp, &dump], None).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pm2_unit_starts_the_daemon_even_with_nothing_saved() {
        let unit = super::unit_text("usr_demo");
        assert!(unit.starts_with(super::PM2_UNIT_MARK));
        assert!(unit.contains("\nUser=usr_demo\n") && unit.contains("PIDFile=/home/usr_demo/.pm2/pm2.pid\n"));
        assert!(unit.contains("\nExecStart=/usr/local/bin/pm2 ping\n"), "resurrect must not be what decides whether the unit starts");
        assert!(unit.contains("\nExecStartPost=-/usr/local/bin/pm2 resurrect\n"));
        assert!(unit.contains("\nWantedBy=multi-user.target\n"));
        assert!(!unit.contains("KillMode=process"));
    }

    /// The upgrader writes the unit too (installer/solo/upgrade.sh,
    /// `pm2_unit_text`: it moves the running apps before the panel stops).
    /// Both texts must be the same, or the panel would rewrite the file.
    #[test]
    fn upgrade_script_writes_the_same_pm2_unit() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../installer/solo/upgrade.sh");
        let script = std::fs::read_to_string(path).expect("installer/solo/upgrade.sh");
        let body = &script[script.find("\npm2_unit_text() {").expect("pm2_unit_text in upgrade.sh")..];
        let from = body.find("<<EOF\n").expect("heredoc") + "<<EOF\n".len();
        let to = body.find("\nEOF\n").expect("heredoc end") + 1;
        assert_eq!(body[from..to].replace("${user}", "usr_demo"), super::unit_text("usr_demo"));
    }

    /// The root helper that installs the unit for the panel (rootfs
    /// `unit-install pm2-<user>`, installer/solo/lib/sudoers.sh) writes this
    /// text: run in its dry-run mode, it prints the unit it would write.
    #[test]
    fn root_helper_writes_the_same_pm2_unit() {
        let out = crate::sudo::helper_unit_text("pm2-usr_demo", r#"{"user":"usr_demo"}"#).expect("rootfs unit-install");
        assert_eq!(out, super::unit_text("usr_demo"));
    }

    /// The unit text is read by systemd's own linter (`systemd-analyze
    /// verify`, no root needed): no unknown key, no value it cannot parse.
    /// With `AMIRA_PM2_UNIT_DUMP=<file>` the text is also written there, for
    /// `scripts/pm2-unit-test.sh`, which runs it under `systemd --user`.
    #[test]
    fn pm2_unit_passes_systemd_analyze_verify() {
        let unit = super::unit_text("usr_demo");
        if let Some(path) = std::env::var_os("AMIRA_PM2_UNIT_DUMP") {
            std::fs::write(&path, &unit).unwrap();
        }
        let lint = |text: &str| -> Option<Vec<String>> {
            let dir = tempfile::tempdir().ok()?;
            let file = dir.path().join("pm2-usr_demo.service");
            std::fs::write(&file, text).ok()?;
            let out = std::process::Command::new("systemd-analyze").arg("verify").arg(&file).output().ok()?;
            let name = file.to_string_lossy().into_owned();
            // Only what is said about THIS file (the linter also reports
            // other units of the machine), and not "pm2 is not installed".
            Some(
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .filter(|l| l.contains(&name) || l.contains("pm2-usr_demo.service"))
                    .filter(|l| !l.contains("is not executable") && !l.contains("No such file or directory"))
                    .map(str::to_owned)
                    .collect(),
            )
        };
        let Some(problems) = lint(&unit) else {
            eprintln!("SKIPPED: systemd-analyze is not available");
            return;
        };
        // The linter must be one that finds mistakes at all.
        let broken = unit.replace("Restart=on-failure", "Restart=sometimes").replace("ProtectSystem=strict", "ProtectSystm=strict");
        let found = lint(&broken).unwrap_or_default();
        if found.len() < 2 {
            eprintln!("SKIPPED: this systemd-analyze does not report a broken unit ({found:?})");
            return;
        }
        assert_eq!(problems, Vec::<String>::new(), "systemd-analyze verify complains about the PM2 unit");
    }

    #[test]
    fn pm2_process_definition_comes_from_jlist() {
        let jlist = r#"[{"name":"api","pm2_env":{"pm_exec_path":"/home/usr_a/public_html/a.la/server.js","pm_cwd":"/home/usr_a/public_html/a.la","args":[]}},
                       {"name":"web","pm2_env":{"pm_exec_path":"/usr/local/lib/node_modules/npm/bin/npm-cli.js","pm_cwd":"/x","args":["start"]}}]"#;
        let (script, cwd, args) = process_definition(jlist, "api").unwrap();
        assert_eq!((script.as_str(), cwd.as_str(), args.len()), ("/home/usr_a/public_html/a.la/server.js", "/home/usr_a/public_html/a.la", 0));
        assert_eq!(process_definition(jlist, "web").unwrap().2, ["start"]);
        assert!(process_definition(jlist, "nope").is_none());
    }

    const DUMP: &str = r#"[
  {"name": "usr_a-web", "status": "online", "autostart": true, "env": {"PORT": "12000"}, "pm_uptime": 1760600000000},
  {"name": "usr_a-api", "status": "stopped", "env": {"PORT": "12001"}},
  {"name": "mine", "status": "online"}
]"#;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn held_apps_are_marked_stopped_and_the_rest_is_kept() {
        let out = hold_in_dump(DUMP, &names(&["usr_a-web", "web"])).unwrap().unwrap();
        let v: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        assert_eq!(v.len(), 3, "entries are kept, never removed");
        assert_eq!(v[0]["status"], "stopped");
        assert_eq!(v[0]["env"]["PORT"], "12000");
        assert_eq!(v[0]["pm_uptime"], 1_760_600_000_000_u64);
        assert_eq!(v[1]["status"], "stopped");
        assert_eq!(v[2]["status"], "online", "processes the panel does not hold are untouched");
    }

    #[test]
    fn nothing_to_change_writes_nothing() {
        assert_eq!(hold_in_dump(DUMP, &names(&["usr_a-api"])).unwrap(), None);
        assert_eq!(hold_in_dump(DUMP, &[]).unwrap(), None);
        assert_eq!(hold_in_dump("[]", &names(&["x"])).unwrap(), None);
    }

    #[test]
    fn a_broken_dump_is_an_error() {
        assert!(hold_in_dump("{not json", &names(&["x"])).is_err());
        assert!(hold_in_dump(r#"{"name":"x"}"#, &names(&["x"])).is_err());
    }
}

#[cfg(test)]
mod process_match_tests {
    use super::*;

    #[test]
    fn output_keeps_status_lines_only() {
        let raw = "\u{1b}[1m\n                        -------------\n__/\\\\\\\\\\\\\\____/\\\\____\n Runtime Edition\n[PM2] Spawning PM2 daemon with pm2_home=/home/usr_admin/.pm2\n[PM2] PM2 Successfully daemonized\n[PM2] App [api] launched (1 instances)\n\u{1b}[90m┌────┬──────┐\u{1b}[39m\n│ id │ name │\n└────┴──────┘\n";
        assert_eq!(
            clean_output(raw),
            "[PM2] Spawning PM2 daemon with pm2_home=/home/usr_admin/.pm2\n[PM2] PM2 Successfully daemonized\n[PM2] App [api] launched (1 instances)"
        );
    }

    #[test]
    fn matches_either_name_or_the_app_port() {
        let jlist = r#"[
            {"name":"api-qa2-example-com","pm2_env":{"PORT":"4001","status":"online"}},
            {"name":"usr_admin-blog","pm2_env":{"env":{"PORT":4002}}},
            {"name":"other","pm2_env":{"PORT":"5000"}}
        ]"#;
        let names = vec!["usr_admin-api-qa2-example-com".to_owned(), "api-qa2-example-com".to_owned()];
        assert_eq!(matching_processes(jlist, &names, Some(4001)), vec!["api-qa2-example-com".to_owned()]);
        assert_eq!(matching_processes(jlist, &[], Some(4002)), vec!["usr_admin-blog".to_owned()]);
        assert!(matching_processes(jlist, &[], None).is_empty());
        assert!(matching_processes("not json", &names, Some(1)).is_empty());
    }
}

#[cfg(test)]
mod site_process_tests {
    use super::processes_in_dir;

    #[test]
    fn processes_inside_the_site_folder_only() {
        let j = r#"[{"name":"a","pm2_env":{"pm_cwd":"/home/u/public_html/x.com"}},{"name":"b","pm2_env":{"pm_cwd":"/home/u/public_html/x.com/app"}},{"name":"c","pm2_env":{"pm_cwd":"/home/u/public_html/x.com.au"}},{"name":"d","pm2_env":{"pm_cwd":"/home/u/apps/x"}}]"#;
        assert_eq!(processes_in_dir(j, "/home/u/public_html/x.com/"), vec!["a".to_owned(), "b".to_owned()]);
        assert!(processes_in_dir(j, "").is_empty());
    }

    #[test]
    fn process_list_knows_who_is_alive_and_where() {
        let jlist = r#"[
            {"name":"usr_a-shop","pm2_env":{"pm_cwd":"/home/usr_a/apps/shop","status":"online"}},
            {"name":"api-example-com","pm2_env":{"pm_cwd":"/home/usr_a/public_html/api.example.com","status":"stopped"}},
            {"name":"crashy","pm2_env":{"pm_cwd":"/home/usr_a/x","status":"errored"}},
            {"name":"starting","pm2_env":{"pm_cwd":"/home/usr_a/y","status":"launching"}}
        ]"#;
        let p = super::parse_procs(jlist);
        assert_eq!(p.len(), 4);
        assert_eq!(p[0], super::Proc { name: "usr_a-shop".into(), cwd: "/home/usr_a/apps/shop".into(), alive: true });
        assert!(!p[1].alive && !p[2].alive && p[3].alive);
        assert!(super::parse_procs("not json").is_empty());
    }

    #[test]
    fn a_python_ecosystem_file_gets_the_new_environment_and_nothing_else() {
        let file = "module.exports = { apps: [{\n  \"name\": \"t-py\",\n  \"script\": \"/home/usr_b/public_html/t/.venv/bin/gunicorn\",\n  \"args\": \"app:app -b 127.0.0.1:3010\",\n  \"cwd\": \"/home/usr_b/public_html/t\",\n  \"interpreter\": \"none\",\n  \"env\": {\n    \"PORT\": \"3010\",\n    \"OLD\": \"gone\"\n  }\n}] };";
        let env = vec![("QA_VAR".to_owned(), "two \"quoted\" `x` ${y}".to_owned()), ("PORT".to_owned(), "1".to_owned())];
        let out = super::ecosystem_with_env(file, 3010, &env).expect("rewritten");
        let json: serde_json::Value = serde_json::from_str(&out[out.find('[').unwrap()..=out.rfind(']').unwrap()]).unwrap();
        assert_eq!(json[0]["env"], serde_json::json!({ "PORT": "3010", "QA_VAR": "two \"quoted\" `x` ${y}" }));
        assert_eq!(json[0]["script"], "/home/usr_b/public_html/t/.venv/bin/gunicorn");
        assert_eq!(json[0]["args"], "app:app -b 127.0.0.1:3010");
        assert_eq!(json[0]["interpreter"], "none");
        // A file in another form, two apps, or a bad variable name: not touched.
        assert!(super::ecosystem_with_env("module.exports = { apps: [{ name: 'x' }] };", 1, &[]).is_none());
        assert!(super::ecosystem_with_env("module.exports = { apps: [{\"name\":\"a\"},{\"name\":\"b\"}] };", 1, &[]).is_none());
        assert!(super::ecosystem_with_env(file, 1, &[("BAD-NAME".to_owned(), "x".to_owned())]).is_none());
    }
}
