//! Terminal and code-server session lifecycle management.
//!
//! Spawns ttyd (web terminal) or code-server (VS Code) processes as the
//! hosting account's system user.  Each session is assigned a unique port from
//! a configurable range and tracked in the `terminal_sessions` table.
//!
//! Security measures:
//! - Processes are spawned via `sudo -u {user}` with argument arrays (no shell
//!   string interpolation) to prevent command injection.
//! - **Bubblewrap sandbox** (when `sandbox_enabled = true`): sessions run in a
//!   restricted mount namespace — users can only see their home dir, `/usr`,
//!   and safe `/etc` files.  `/opt/amira/`, other users' homes, and sensitive
//!   system configs are hidden.
//! - **Admin-managed extensions**: code-server uses a shared read-only extensions
//!   directory so users cannot install arbitrary VS Code extensions.
//! - ttyd binds to 127.0.0.1 only — Nginx reverse proxy exposes ports publicly.
//! - Spawned child handles are reaped via a background tokio task to avoid
//!   zombie processes.
//! - Port allocation uses INSERT-first with a partial unique index to prevent
//!   TOCTOU race conditions.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand::{rngs::OsRng, RngCore};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::TerminalConfig;
use crate::error::AppError;
use crate::models::terminal::TerminalSession;
use crate::services::sandbox;

/// Run a command and return its stdout on success.
async fn run_cmd(program: &str, args: &[&str]) -> Result<String, AppError> {
    let output = crate::sudo::command(program)
        .args(crate::sudo::route(program, args))
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute {program}: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(AppError::SystemCommand(format!(
            "{program} exited with {}: {stderr}",
            output.status
        )))
    }
}

/// Validate that a system username is safe for use as a process argument.
fn validate_system_username(username: &str) -> Result<(), AppError> {
    if username.is_empty() || username.len() > 32 {
        return Err(AppError::Validation(
            "System username must be 1-32 characters".to_owned(),
        ));
    }
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(AppError::Validation(
            "System username contains unsafe characters".to_owned(),
        ));
    }
    Ok(())
}

/// List active sessions for an account.
pub async fn list_sessions(
    db: &PgPool,
    account_id: Uuid,
) -> Result<Vec<TerminalSession>, AppError> {
    let sessions = sqlx::query_as::<_, TerminalSession>(
        "SELECT * FROM terminal_sessions WHERE account_id = $1 AND status = 'active' ORDER BY created_at DESC",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(sessions)
}

/// Get a single session by ID, scoped to account.
pub async fn get_session(
    db: &PgPool,
    session_id: Uuid,
    account_id: Uuid,
) -> Result<TerminalSession, AppError> {
    sqlx::query_as::<_, TerminalSession>(
        "SELECT * FROM terminal_sessions WHERE id = $1 AND account_id = $2",
    )
    .bind(session_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Find a free port and atomically reserve it by inserting a session record.
///
/// Uses the partial unique index `idx_terminal_sessions_active_port` to prevent
/// TOCTOU race conditions — if two requests pick the same port, only one INSERT
/// succeeds.
async fn reserve_session(
    db: &PgPool,
    config: &TerminalConfig,
    account_id: Uuid,
    session_type: &str,
) -> Result<TerminalSession, AppError> {
    if !matches!(session_type, "terminal" | "codeserver") {
        return Err(AppError::Validation(
            "Invalid terminal session type".to_owned(),
        ));
    }

    let mut tx = db.begin().await?;

    // Serialize reservations for one account. This makes the per-account
    // session limit authoritative even when several create requests arrive at
    // the same time. Re-check authorization while the account row is locked so
    // suspension or plan removal cannot race session creation.
    let account: Option<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT role, plan_id FROM accounts WHERE id = $1 AND status = 'active' FOR UPDATE",
    )
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;

    let (role, plan_id) = account.ok_or(AppError::Forbidden)?;
    if role != "admin" {
        let plan_id = plan_id.ok_or(AppError::Forbidden)?;
        let permission: Option<(bool, bool)> = sqlx::query_as(
            "SELECT allow_terminal, allow_codeserver FROM plans WHERE id = $1 AND is_active = TRUE FOR SHARE",
        )
        .bind(plan_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (allow_terminal, allow_codeserver) = permission.ok_or(AppError::Forbidden)?;
        if (session_type == "terminal" && !allow_terminal)
            || (session_type == "codeserver" && !allow_codeserver)
        {
            return Err(AppError::Forbidden);
        }
    }

    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM terminal_sessions WHERE account_id = $1 AND status = 'active'",
    )
    .bind(account_id)
    .fetch_one(&mut *tx)
    .await?;
    if count.0 >= config.max_sessions_per_account as i64 {
        return Err(AppError::Conflict(format!(
            "Session limit reached ({} of {})",
            count.0, config.max_sessions_per_account
        )));
    }

    let used_ports: Vec<(i32,)> =
        sqlx::query_as("SELECT port FROM terminal_sessions WHERE status = 'active'")
            .fetch_all(&mut *tx)
            .await?;

    let used: std::collections::HashSet<i32> = used_ports.into_iter().map(|(p,)| p).collect();

    let session_token = generate_session_token();
    let lifetime = chrono::TimeDelta::seconds(config.session_lifetime_secs as i64);
    let expires_at = chrono::Utc::now() + lifetime;

    for port in config.port_range_start..=config.port_range_end {
        let port_i32 = port as i32;
        if used.contains(&port_i32) {
            continue;
        }

        // Never reserve a database port that is already occupied by an
        // unrelated host service. Holding this listener until the INSERT is
        // committed also closes the allocator's cross-request OS-level race.
        let port_guard = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => listener,
            Err(_) => continue,
        };

        // Try to INSERT — the partial unique index prevents duplicates
        let result = sqlx::query_as::<_, TerminalSession>(
            r#"
            INSERT INTO terminal_sessions (account_id, session_token, session_type, port, pid, status, expires_at)
            VALUES ($1, $2, $3, $4, NULL, 'active', $5)
            ON CONFLICT DO NOTHING
            RETURNING *
            "#,
        )
        .bind(account_id)
        .bind(&session_token)
        .bind(session_type)
        .bind(port_i32)
        .bind(expires_at)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(session) = result {
            tx.commit().await?;
            drop(port_guard);
            return Ok(session);
        }
        // Port was taken by a concurrent request — try next port
    }

    Err(AppError::Conflict(
        "No free ports available for terminal sessions".to_owned(),
    ))
}

/// Generate a 256-bit URL-safe bearer token for terminal authentication.
fn generate_session_token() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Validate account and plan permissions, then return the system username.
async fn check_session_permissions(
    db: &PgPool,
    account_id: Uuid,
    require_codeserver: bool,
) -> Result<(String, Option<String>), AppError> {
    let account = crate::services::accounts::get_account(db, account_id).await?;

    // Check account is active
    if account.status != "active" {
        return Err(AppError::Forbidden);
    }

    let system_username = account.system_username.clone().ok_or_else(|| {
        AppError::Validation("Account has no system user — cannot launch session".to_owned())
    })?;
    validate_system_username(&system_username)?;

    // Admins are explicitly privileged. Every non-admin account must have an
    // active plan that grants the requested feature; missing plans fail closed.
    if account.role != "admin" {
        let plan_id = account.plan_id.ok_or(AppError::Forbidden)?;
        let plan = crate::services::plans::get_plan(db, plan_id).await?;
        if !plan.is_active {
            return Err(AppError::Forbidden);
        }
        if require_codeserver && !plan.allow_codeserver {
            return Err(AppError::Forbidden);
        }
        if !require_codeserver && !plan.allow_terminal {
            return Err(AppError::Forbidden);
        }
    }

    Ok((system_username, account.home_directory))
}

/// Validate that a home directory path is safe for use in sandbox/process args.
///
/// Rejects paths that are not absolute, don't start with `/home/`, or contain
/// path traversal sequences. This prevents a compromised DB value from
/// escaping the sandbox.
fn validate_home_dir(home_dir: &str) -> Result<(), AppError> {
    if !home_dir.starts_with('/') {
        return Err(AppError::Validation(
            "Home directory must be an absolute path".to_owned(),
        ));
    }
    if !home_dir.starts_with("/home/") {
        return Err(AppError::Validation(
            "Home directory must be under /home/".to_owned(),
        ));
    }
    if home_dir.contains("..") {
        return Err(AppError::Validation(
            "Home directory must not contain path traversal (..)".to_owned(),
        ));
    }
    // Reject shell metacharacters that could be dangerous in any context
    if home_dir.chars().any(|c| {
        matches!(
            c,
            ';' | '&' | '|' | '$' | '`' | '\'' | '"' | '\\' | '\n' | '\r' | '\0'
        )
    }) {
        return Err(AppError::Validation(
            "Home directory contains unsafe characters".to_owned(),
        ));
    }
    Ok(())
}

/// Spawn a process and reap it in the background to prevent zombies.
fn spawn_and_reap(mut child: tokio::process::Child) -> Option<i32> {
    let pid = child.id().map(|p| p as i32);
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    pid
}

const TERMINAL_RUNTIME_DIR: &str = "/run/amira-solo-terminal";

/// Create a private, per-session code-server data directory below a root-owned
/// runtime parent. Hosting users cannot pre-create or redirect these paths.
async fn prepare_codeserver_data_dir(
    session_id: Uuid,
    system_username: &str,
) -> Result<String, AppError> {
    run_cmd(
        "sudo",
        &[
            "install",
            "-d",
            "-o",
            "root",
            "-g",
            "root",
            "-m",
            "0711",
            TERMINAL_RUNTIME_DIR,
        ],
    )
    .await?;

    let data_dir = format!("{TERMINAL_RUNTIME_DIR}/{session_id}");
    run_cmd(
        "sudo",
        &[
            "install",
            "-d",
            "-o",
            system_username,
            "-g",
            system_username,
            "-m",
            "0700",
            &data_dir,
        ],
    )
    .await?;
    Ok(data_dir)
}

async fn remove_codeserver_data_dir(session: &TerminalSession) {
    if session.session_type == "codeserver" {
        let data_dir = format!("{TERMINAL_RUNTIME_DIR}/{}", session.id);
        if let Err(error) = run_cmd("sudo", &["rm", "-rf", "--", &data_dir]).await {
            tracing::warn!(session_id = %session.id, %error, "Failed to remove code-server runtime directory");
        }
    }
}

/// Send SIGTERM to `pids` AS `system_username` (`sudo -u usr_x kill PID...`).
///
/// The panel has no root `kill` grant: terminal and code-server processes run
/// as the session's hosting user, so the signal is sent as that user and the
/// kernel refuses it for any PID that belongs to someone else (a reused PID,
/// a root-owned `sudo` parent, a system service).
async fn kill_as_user(system_username: &str, pids: &[i32]) -> Result<(), AppError> {
    validate_system_username(system_username)?;
    if pids.is_empty() {
        return Ok(());
    }
    let pid_args: Vec<String> = pids.iter().map(ToString::to_string).collect();
    let mut args: Vec<&str> = vec!["--non-interactive", "-u", system_username, "--", "kill"];
    args.extend(pid_args.iter().map(String::as_str));
    run_cmd("sudo", &args).await.map(|_| ())
}

/// From `ps -e -o pid=,ppid=,user:64=` output, collect every descendant of
/// `root_pid` that is owned by `user`. `root_pid` itself is the root-owned
/// `sudo` the panel spawned and is never returned (unless it is owned by
/// `user`, which sudo never is).
fn owned_descendants(ps_output: &str, root_pid: i32, user: &str) -> Vec<i32> {
    let procs: Vec<(i32, i32, &str)> = ps_output
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let pid = f.next()?.parse().ok()?;
            let ppid = f.next()?.parse().ok()?;
            let owner = f.next()?;
            Some((pid, ppid, owner))
        })
        .collect();
    let mut frontier = vec![root_pid];
    let mut seen = vec![root_pid];
    let mut owned = Vec::new();
    while let Some(parent) = frontier.pop() {
        for &(pid, ppid, owner) in &procs {
            if ppid == parent && !seen.contains(&pid) {
                seen.push(pid);
                frontier.push(pid);
                if owner == user {
                    owned.push(pid);
                }
            }
        }
    }
    owned
}

/// Tear down a session whose process never came up. `pid` is the `sudo`
/// process the panel spawned (root-owned, so not signalled directly): its
/// descendants owned by the session user are killed as that user, then any
/// listener the user already bound on the session port.
async fn cleanup_failed_spawn(
    db: &PgPool,
    session: &TerminalSession,
    pid: Option<i32>,
    system_username: &str,
) {
    if let Some(pid) = pid {
        match run_cmd("ps", &["-e", "-o", "pid=,ppid=,user:64="]).await {
            Ok(ps_output) => {
                let pids = owned_descendants(&ps_output, pid, system_username);
                if let Err(error) = kill_as_user(system_username, &pids).await {
                    tracing::warn!(session_id = %session.id, %error, "Failed to stop terminal process tree");
                }
            }
            Err(error) => {
                tracing::warn!(session_id = %session.id, %error, "Failed to list processes for terminal cleanup");
            }
        }
    }
    // bwrap --new-session re-parents the sandbox away from sudo, so the tree
    // walk can miss it; the port owner check catches whatever is listening.
    if let Err(error) = stop_owned_listener(session.port, system_username).await {
        tracing::warn!(session_id = %session.id, %error, "Failed to stop terminal listener");
    }
    remove_codeserver_data_dir(session).await;
    if let Err(error) = sqlx::query("DELETE FROM terminal_sessions WHERE id = $1")
        .bind(session.id)
        .execute(db)
        .await
    {
        tracing::error!(session_id = %session.id, %error, "Failed to remove unusable terminal session record");
    }
}

async fn record_and_verify_spawn(
    db: &PgPool,
    session: &TerminalSession,
    pid: Option<i32>,
    system_username: &str,
) -> Result<TerminalSession, AppError> {
    let updated = match sqlx::query_as::<_, TerminalSession>(
        "UPDATE terminal_sessions SET pid = $2 WHERE id = $1 RETURNING *",
    )
    .bind(session.id)
    .bind(pid)
    .fetch_one(db)
    .await
    {
        Ok(updated) => updated,
        Err(error) => {
            cleanup_failed_spawn(db, session, pid, system_username).await;
            return Err(error.into());
        }
    };

    if !wait_for_port(session.port).await {
        cleanup_failed_spawn(db, session, pid, system_username).await;
        return Err(AppError::SystemCommand(format!(
            "terminal process did not start listening on port {}",
            session.port
        )));
    }

    Ok(updated)
}

/// Create a new terminal (ttyd) session.
///
/// ttyd is spawned via `sudo -u {user}` with explicit argument arrays to
/// prevent command injection.  Authentication is enforced via ttyd's built-in
/// credential system using the session_token.
///
/// When `sandbox_enabled` is true, the session runs inside a bubblewrap mount
/// namespace that restricts filesystem access to the user's home directory and
/// essential system paths.
pub async fn create_terminal_session(
    db: &PgPool,
    account_id: Uuid,
    config: &TerminalConfig,
) -> Result<TerminalSession, AppError> {
    let (system_username, home_dir_opt) = check_session_permissions(db, account_id, false).await?;

    let home_dir = home_dir_opt.unwrap_or_else(|| format!("/home/{system_username}"));
    validate_home_dir(&home_dir)?;

    // Reserve a port atomically via DB INSERT
    let session = reserve_session(db, config, account_id, "terminal").await?;
    let port_str = session.port.to_string();
    // The session token is NOT a ttyd argument: every local user can read a
    // process's command line (/proc/<pid>/cmdline), and `-b /<token>` let
    // any account with a shell or PHP read another account's token and open
    // its terminal through the panel URL. The secret lives only in the
    // panel's database and in the root-only Nginx location
    // (`/terminal/<port>/<token>/`, see build_session_proxy_config), which
    // strips it before proxying; ttyd serves at `/`. Website code (any
    // hosting uid) cannot reach the ttyd port on loopback directly
    // (installer/solo/lib/sandbox_firewall.sh, ports 10000-10999).

    // Build command args depending on sandbox mode
    let mut args: Vec<String> = Vec::new();

    if config.sandbox_enabled {
        // Sandboxed: sudo -u {user} bwrap --unshare-user ... -- ttyd ...
        // bwrap runs as the target user (not root) so file ownership is correct
        // and iptables --uid-owner rules can match the user's UID.
        args.extend(["-u".to_owned(), system_username.clone()]);
        let bwrap_args = sandbox::build_bwrap_args(&config.bwrap_path, &home_dir, &[], &[]);
        args.extend(bwrap_args);
    } else {
        // Non-sandboxed: sudo -u {user} ttyd ...
        args.extend(["-u".to_owned(), system_username.clone()]);
    }

    // ttyd arguments — bind to loopback only; Nginx reverse proxy handles public access.
    // Security via secret base-path (random UUID) + Nginx proxy.
    args.extend([
        config.ttyd_path.clone(),
        "-i".to_owned(),
        "127.0.0.1".to_owned(),
        "-p".to_owned(),
        port_str.clone(),
        "-W".to_owned(),
        "-t".to_owned(),
        "fontSize=14".to_owned(),
        // The shell starts in the site user's home: ttyd's own working folder
        // is the panel's (/opt/amira-solo) when it is not sandboxed. The home
        // is an argument, never part of the script.
        "/bin/bash".to_owned(),
        "-c".to_owned(),
        "cd -- \"$1\" 2>/dev/null; exec /bin/bash".to_owned(),
        "bash".to_owned(),
        home_dir.clone(),
    ]);

    // Spawn ttyd as the system user — arg array prevents injection
    let child_result = crate::sudo::Sudo::new()
        .args(&args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .stdin(std::process::Stdio::null())
        .spawn();

    match child_result {
        Ok(child) => {
            let pid = spawn_and_reap(child);
            record_and_verify_spawn(db, &session, pid, &system_username).await
        }
        Err(e) => {
            // Cleanup the reserved session
            let _ = sqlx::query("DELETE FROM terminal_sessions WHERE id = $1")
                .bind(session.id)
                .execute(db)
                .await;
            Err(AppError::SystemCommand(format!(
                "failed to spawn ttyd on port {port_str}: {e}"
            )))
        }
    }
}

/// Create a new code-server session.
///
/// code-server is spawned via `sudo -u {user}` with explicit argument arrays.
/// It binds to 127.0.0.1; Nginx reverse proxy handles public access.
///
/// When `sandbox_enabled` is true, code-server runs inside a bubblewrap mount
/// namespace.  The shared extensions directory is mounted read-only so users
/// can use pre-installed extensions but cannot install their own.
pub async fn create_codeserver_session(
    db: &PgPool,
    account_id: Uuid,
    config: &TerminalConfig,
) -> Result<TerminalSession, AppError> {
    let (system_username, home_dir_opt) = check_session_permissions(db, account_id, true).await?;

    let home_dir = home_dir_opt
        .ok_or_else(|| AppError::Validation("Account has no home directory".to_owned()))?;
    validate_home_dir(&home_dir)?;

    // Without the binary the spawn "succeeds" and the session times out as a
    // generic 500; say what is actually wrong.
    if !std::path::Path::new(&config.code_server_path).exists() {
        return Err(AppError::Validation(format!(
            "VS Code (code-server) is not installed on this server ({} is missing). Re-run the installer's tools step: install.sh --component tools",
            config.code_server_path
        )));
    }

    // Reserve a port atomically via DB INSERT
    let session = reserve_session(db, config, account_id, "codeserver").await?;
    let bind_addr = format!("127.0.0.1:{}", session.port);
    let data_dir = match prepare_codeserver_data_dir(session.id, &system_username).await {
        Ok(path) => path,
        Err(error) => {
            let _ = sqlx::query("DELETE FROM terminal_sessions WHERE id = $1")
                .bind(session.id)
                .execute(db)
                .await;
            return Err(error);
        }
    };

    // ── Sandbox path remapping ──
    // When sandboxed, remap /opt/amira/ paths to safe internal locations so
    // users cannot see panel internals.  Code-server args must reference the
    // SANDBOX paths (which differ from host paths in sandbox mode).
    let ext_sandbox_path = "/run/code-server/extensions";
    // Build code-server arguments — use sandbox paths when sandboxed
    let mut cs_args: Vec<String> = vec![
        config.code_server_path.clone(),
        "--bind-addr".to_owned(),
        bind_addr.clone(),
        "--auth".to_owned(),
        "password".to_owned(),
        "--user-data-dir".to_owned(),
        data_dir.clone(),
    ];

    // Shared extensions dir — read-only, admin-managed
    if let Some(ref ext_dir) = config.shared_extensions_dir {
        cs_args.extend([
            "--extensions-dir".to_owned(),
            if config.sandbox_enabled {
                ext_sandbox_path.to_owned()
            } else {
                ext_dir.clone()
            },
        ]);
    }

    // TLS: code-server binds to localhost without TLS. Nginx terminates TLS
    // on the standalone server block using the panel SSL certificate.
    // Do NOT pass --cert/--cert-key to code-server — the proxy_pass uses http://.

    // The folder to open
    cs_args.push(home_dir.clone());

    if config.sandbox_enabled {
        // Sandboxed mode: sudo --preserve-env=PASSWORD -u {user} bwrap [...] -- code-server [...]
        // bwrap runs as the target user (not root) so file ownership is correct.
        // Paths are remapped so /opt/amira/ is never visible inside the sandbox.
        let mut extra_ro: Vec<(&str, &str)> = Vec::new();

        // Shared extensions dir → /usr/lib/code-server/extensions
        if let Some(ref ext_dir) = config.shared_extensions_dir {
            extra_ro.push((ext_dir.as_str(), ext_sandbox_path));
        }

        // TLS certs are copied to the user-owned data_dir (which is in
        // extra_rw), so no extra_ro entries needed for certs.

        let extra_rw: Vec<(&str, &str)> = vec![(data_dir.as_str(), data_dir.as_str())];

        let bwrap_args =
            sandbox::build_bwrap_args(&config.bwrap_path, &home_dir, &extra_rw, &extra_ro);

        // sudo --preserve-env=PASSWORD -u {user} bwrap ... -- code-server ...
        // PASSWORD is passed via Command::env() so it lives in the process
        // environment (readable only by root / owning user via /proc/PID/environ)
        // rather than in /proc/PID/cmdline which is world-readable.
        // bwrap inherits its parent's environment, so code-server sees PASSWORD.
        let mut args: Vec<String> = vec![
            "--preserve-env=PASSWORD".to_owned(),
            "-u".to_owned(),
            system_username.clone(),
        ];
        args.extend(bwrap_args);
        args.extend(cs_args);

        let child_result = crate::sudo::Sudo::new()
            .env("PASSWORD", &session.session_token)
            .args(&args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .stdin(std::process::Stdio::null())
            .spawn();

        return match child_result {
            Ok(child) => {
                let pid = spawn_and_reap(child);
                record_and_verify_spawn(db, &session, pid, &system_username).await
            }
            Err(e) => {
                remove_codeserver_data_dir(&session).await;
                let _ = sqlx::query("DELETE FROM terminal_sessions WHERE id = $1")
                    .bind(session.id)
                    .execute(db)
                    .await;
                Err(AppError::SystemCommand(format!(
                    "failed to spawn code-server (sandboxed): {e}"
                )))
            }
        };
    }

    // Non-sandboxed fallback: use sudo -u {user} with argument arrays
    // (avoid shell string interpolation to prevent command injection)
    // PASSWORD is passed via Command::env() + sudo --preserve-env=PASSWORD so it
    // lives in the process environment (only readable via /proc/PID/environ by
    // root / owning user) rather than in /proc/PID/cmdline which is world-readable.
    let mut args: Vec<String> = vec![
        "--preserve-env=PASSWORD".to_owned(),
        "-u".to_owned(),
        system_username.clone(),
    ];
    args.extend(cs_args);

    let child_result = crate::sudo::Sudo::new()
        .env("PASSWORD", &session.session_token)
        .args(&args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .stdin(std::process::Stdio::null())
        .spawn();

    match child_result {
        Ok(child) => {
            let pid = spawn_and_reap(child);
            record_and_verify_spawn(db, &session, pid, &system_username).await
        }
        Err(e) => {
            remove_codeserver_data_dir(&session).await;
            let _ = sqlx::query("DELETE FROM terminal_sessions WHERE id = $1")
                .bind(session.id)
                .execute(db)
                .await;
            Err(AppError::SystemCommand(format!(
                "failed to spawn code-server: {e}"
            )))
        }
    }
}

/// Check whether something is listening on the given port.
///
/// We use this instead of PID-based checks because `sudo -u {user}` exits
/// after spawning code-server, so the recorded PID (sudo's) is stale while
/// the actual code-server child runs under a different PID.
async fn is_port_alive(port: i32) -> bool {
    tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .is_ok()
}

async fn wait_for_port(port: i32) -> bool {
    for _ in 0..50 {
        if is_port_alive(port).await {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    false
}

/// Stop only listener processes owned by the session's hosting user. This
/// avoids `fuser -k` killing an unrelated service if a stale database row's
/// port was reused outside Amira.
async fn stop_owned_listener(port: i32, system_username: &str) -> Result<(), AppError> {
    validate_system_username(system_username)?;
    if !is_port_alive(port).await {
        return Ok(());
    }

    let port_arg = format!("{port}/tcp");
    let pid_output = match run_cmd("sudo", &["fuser", &port_arg]).await {
        Ok(output) => output,
        Err(error) if !is_port_alive(port).await => return Ok(()),
        Err(error) => return Err(error),
    };
    let pids: Vec<i32> = pid_output
        .split_whitespace()
        .filter_map(|value| value.parse::<i32>().ok())
        .collect();
    if pids.is_empty() {
        return Err(AppError::SystemCommand(format!(
            "could not identify the process listening on terminal port {port}"
        )));
    }

    for pid in &pids {
        let pid_text = pid.to_string();
        let owner = run_cmd("ps", &["-o", "user:64=", "-p", &pid_text]).await?;
        if owner.trim() != system_username {
            return Err(AppError::SystemCommand(format!(
                "refusing to stop non-session process on terminal port {port}"
            )));
        }
    }
    kill_as_user(system_username, &pids).await?;
    for _ in 0..20 {
        if !is_port_alive(port).await {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Err(AppError::SystemCommand(format!(
        "terminal process on port {port} did not stop"
    )))
}

/// Get an existing active code-server session, or create a new one.
///
/// - Always checks permissions first (account active, plan allows code-server).
/// - Verifies the existing session's process is still alive before reusing it.
/// - Uses a check-then-create-then-recheck pattern to handle concurrent
///   requests safely.
pub async fn get_or_create_codeserver_session(
    db: &PgPool,
    account_id: Uuid,
    config: &TerminalConfig,
) -> Result<TerminalSession, AppError> {
    // 1. Always check permissions (account active, plan allows codeserver)
    check_session_permissions(db, account_id, true).await?;

    // 2. Check for an existing active code-server session
    let existing = sqlx::query_as::<_, TerminalSession>(
        "SELECT * FROM terminal_sessions \
         WHERE account_id = $1 AND session_type = 'codeserver' AND status = 'active' \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?;

    if let Some(session) = existing {
        // Verify code-server is still listening on its port
        if is_port_alive(session.port).await {
            return Ok(session);
        }
        // Process is dead — mark session as terminated so create_codeserver_session
        // won't count it toward the session limit.
        sqlx::query("UPDATE terminal_sessions SET status = 'terminated' WHERE id = $1")
            .bind(session.id)
            .execute(db)
            .await?;
    }

    // 3. No active session (or previous one was dead) — try to create a new one
    match create_codeserver_session(db, account_id, config).await {
        Ok(session) => Ok(session),
        Err(AppError::Conflict(_)) => {
            // A concurrent request may have created a session between our
            // SELECT and INSERT — re-check before giving up.
            sqlx::query_as::<_, TerminalSession>(
                "SELECT * FROM terminal_sessions \
                 WHERE account_id = $1 AND session_type = 'codeserver' AND status = 'active' \
                 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or_else(|| {
                AppError::Conflict("No free ports available for terminal sessions".to_owned())
            })
        }
        Err(e) => Err(e),
    }
}

/// Kill a session's process and mark it as terminated.
///
/// Stops the processes listening on the session port, after checking each is
/// owned by the session's hosting user, and signals them as that user.
pub async fn kill_session(
    db: &PgPool,
    session_id: Uuid,
    account_id: Uuid,
) -> Result<TerminalSession, AppError> {
    let mut tx = db.begin().await?;
    let session = sqlx::query_as::<_, TerminalSession>(
        "SELECT * FROM terminal_sessions WHERE id = $1 AND account_id = $2 AND status = 'active' FOR UPDATE",
    )
    .bind(session_id)
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;

    let system_username: Option<(String,)> = sqlx::query_as(
        "SELECT system_username FROM accounts WHERE id = $1 AND system_username IS NOT NULL",
    )
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (system_username,) = system_username.ok_or_else(|| {
        AppError::Validation("Account has no system user for terminal cleanup".to_owned())
    })?;

    stop_owned_listener(session.port, &system_username).await?;

    remove_codeserver_data_dir(&session).await;

    // Mark as terminated in DB
    sqlx::query(
        "UPDATE terminal_sessions SET status = 'terminated' WHERE id = $1 AND account_id = $2",
    )
    .bind(session_id)
    .bind(account_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(session)
}

/// Sessions whose terminal no longer listens: those not in `listening`.
fn dead_sessions(sessions: &[TerminalSession], listening: &std::collections::HashSet<i32>) -> Vec<Uuid> {
    sessions.iter().filter(|s| !listening.contains(&s.port)).map(|s| s.id).collect()
}

/// Mark "active" sessions whose terminal is gone as terminated (after a
/// panel restart its terminals are gone; rows left active would count
/// against the session limit until closed by hand).
/// Only rows created before `created_before` are judged: a session being
/// created right now does not listen yet. Liveness is the session's port
/// (the recorded PID is sudo's, see [`is_port_alive`]). Returns the ports of
/// the ended sessions, for their proxies.
pub async fn end_dead_sessions(db: &PgPool, created_before: chrono::DateTime<chrono::Utc>) -> Result<Vec<i32>, AppError> {
    let mut listening = std::collections::HashSet::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(t) = tokio::fs::read_to_string(table).await {
            listening.extend(crate::services::apps::listening_ports(&t));
        }
    }
    let mut tx = db.begin().await?;
    let active = sqlx::query_as::<_, TerminalSession>(
        "SELECT * FROM terminal_sessions WHERE status = 'active' AND created_at < $1 FOR UPDATE",
    )
    .bind(created_before)
    .fetch_all(&mut *tx)
    .await?;
    let dead = dead_sessions(&active, &listening);
    if dead.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query("UPDATE terminal_sessions SET status = 'terminated' WHERE id = ANY($1) AND status = 'active'")
        .bind(&dead)
        .execute(&mut *tx)
        .await?;
    let ports: Vec<i32> = active.iter().filter(|s| dead.contains(&s.id)).map(|s| s.port).collect();
    // Their proxies go BEFORE the commit: until then the rows are active for
    // everybody else, so no new session is given one of these ports and
    // the proxy removed by port is never a new session's.
    if let Err(error) = teardown_session_proxies(&ports).await {
        tracing::error!(?ports, %error, "Failed to remove the proxies of ended terminal sessions");
    }
    tx.commit().await?;
    for session in active.iter().filter(|s| dead.contains(&s.id)) {
        remove_codeserver_data_dir(session).await;
    }
    tracing::info!(count = dead.len(), "terminal sessions whose process is gone marked as ended (proxies removed)");
    Ok(ports)
}

#[cfg(test)]
mod dead_session_tests {
    use super::*;

    fn session(port: i32) -> TerminalSession {
        TerminalSession {
            id: Uuid::new_v4(),
            account_id: Uuid::new_v4(),
            session_token: String::new(),
            session_type: "terminal".to_owned(),
            port,
            pid: Some(1),
            status: Some("active".to_owned()),
            created_at: None,
            expires_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn a_session_whose_port_no_longer_listens_is_ended_and_a_live_one_is_kept() {
        let (gone, live) = (session(7681), session(7682));
        let listening: std::collections::HashSet<i32> = [7682, 22].into_iter().collect();
        assert_eq!(dead_sessions(&[gone.clone(), live.clone()], &listening), vec![gone.id]);
        let table = "  sl  local_address rem_address   st\n   0: 0100007F:1E02 00000000:0000 0A 0\n";
        let from_proc: std::collections::HashSet<i32> = crate::services::apps::listening_ports(table).into_iter().collect();
        assert_eq!(dead_sessions(&[gone.clone(), live], &from_proc), vec![gone.id], "7682 = 0x1E02 listens");
    }
}

/// Clean up expired sessions — called periodically by the daemon or on-demand.
///
/// Also kills orphaned processes on terminal ports that are not tracked by any
/// active DB session (e.g. leftover bwrap/ttyd after a panel restart).
/// Returns the ports of expired sessions so the caller can tear down Nginx proxies.
pub async fn cleanup_expired_sessions(db: &PgPool) -> Result<Vec<i32>, AppError> {
    // Find expired active sessions
    let mut tx = db.begin().await?;
    let expired = sqlx::query_as::<_, TerminalSession>(
        "SELECT * FROM terminal_sessions WHERE status = 'active' AND expires_at < NOW() FOR UPDATE",
    )
    .fetch_all(&mut *tx)
    .await?;

    let expired_ports: Vec<i32> = expired.iter().map(|s| s.port).collect();

    for session in &expired {
        let system_username: Option<(String,)> = sqlx::query_as(
            "SELECT system_username FROM accounts WHERE id = $1 AND system_username IS NOT NULL",
        )
        .bind(session.account_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (system_username,) = system_username.ok_or_else(|| {
            AppError::Validation("Account has no system user for terminal cleanup".to_owned())
        })?;
        stop_owned_listener(session.port, &system_username).await?;
        remove_codeserver_data_dir(session).await;
    }

    // Bulk-update status
    sqlx::query(
        "UPDATE terminal_sessions SET status = 'terminated' WHERE status = 'active' AND expires_at < NOW()",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    if !expired_ports.is_empty() {
        tracing::info!(
            "Cleaned up {} expired terminal sessions",
            expired_ports.len()
        );
    }

    Ok(expired_ports)
}

// ---------------------------------------------------------------------------
// Nginx reverse proxy for terminal/code-server sessions
// ---------------------------------------------------------------------------

static TERMINAL_PROXY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn validate_proxy_value(value: &str, label: &str) -> Result<(), AppError> {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '{' | '}' | ';' | '<' | '>'))
    {
        return Err(AppError::Validation(format!(
            "{label} contains characters unsafe for Nginx configuration"
        )));
    }
    Ok(())
}

fn build_session_proxy_config(
    port: i32,
    session_token: &str,
    server_name: &str,
    ssl_cert: &str,
    ssl_key: &str,
    session_type: &str,
) -> Result<(String, &'static str), AppError> {
    let internal_port = u16::try_from(port)
        .map_err(|_| AppError::Validation("Terminal port is out of range".to_owned()))?;
    // URL-safe base64 of 32 random bytes (generate_session_token).
    if session_token.len() < 32
        || session_token.len() > 128
        || !session_token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(AppError::Validation("Invalid terminal session token".to_owned()));
    }
    validate_proxy_value(server_name, "Terminal proxy hostname")?;
    if server_name.len() > 253
        || server_name.starts_with('.')
        || server_name.ends_with('.')
        || server_name.contains("..")
        || !server_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(AppError::Validation(
            "Terminal proxy hostname is invalid".to_owned(),
        ));
    }

    // ttyd stays a location in the panel vhost (/terminal/<port>/), so it
    // works wherever the panel does — also behind a Cloudflare Tunnel. What
    // answers on the session port runs as the site user, and website code
    // runs as that user too, so it can take the port over and serve its own
    // page. That page must not be able to act as the panel origin:
    //   * `Content-Security-Policy: sandbox …` without allow-same-origin gives
    //     the document an opaque origin: no access to the panel's
    //     localStorage, cookies or DOM, and the browser does not treat its
    //     requests to the panel as same-origin (no credentials, the panel's
    //     same-origin checks refuse them); no allow-top-navigation, so it
    //     cannot replace the panel tab either;
    //   * no Cookie goes up, no Set-Cookie comes down;
    //   * ttyd's own `fetch('token')` from that opaque origin carries
    //     `Origin: null`: allowed for exactly this location, without
    //     credentials (ttyd runs without --check-origin, so its WebSocket
    //     accepts it too).
    if session_type == "terminal" {
        return Ok((
            format!(
                "# Auto-generated by Amira Solo for ttyd on port {internal_port}\n\
                 # The path holds the session secret (this file is root-only);\n\
                 # it is stripped before ttyd, which serves at /.\n\
                 location ^~ /terminal/{internal_port}/{session_token}/ {{\n\
                 \x20   proxy_pass http://127.0.0.1:{internal_port}/;\n\
                 \x20   proxy_http_version 1.1;\n\
                 \x20   proxy_set_header Cookie \"\";\n\
                 \x20   proxy_hide_header Set-Cookie;\n\
                 \x20   proxy_hide_header Content-Security-Policy;\n\
                 \x20   proxy_hide_header Access-Control-Allow-Origin;\n\
                 \x20   proxy_hide_header Access-Control-Allow-Credentials;\n\
                 \x20   add_header Content-Security-Policy \"sandbox allow-scripts allow-forms allow-modals allow-downloads\" always;\n\
                 \x20   add_header X-Content-Type-Options nosniff always;\n\
                 \x20   add_header X-Frame-Options DENY always;\n\
                 \x20   add_header Access-Control-Allow-Origin \"null\" always;\n\
                 \x20   add_header Referrer-Policy no-referrer always;\n\
                 \x20   proxy_set_header Upgrade $http_upgrade;\n\
                 \x20   proxy_set_header Connection \"upgrade\";\n\
                 \x20   proxy_set_header Host $host;\n\
                 \x20   proxy_set_header X-Real-IP $remote_addr;\n\
                 \x20   proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
                 \x20   proxy_set_header X-Forwarded-Proto $scheme;\n\
                 \x20   proxy_read_timeout 3600s;\n\
                 \x20   proxy_send_timeout 3600s;\n\
                 \x20   proxy_buffering off;\n\
                 }}\n"
            ),
            "ttyd",
        ));
    }

    // code-server gets its own TLS server on port+1000 (its assets use
    // absolute paths, so it cannot live under a path prefix). It keeps only
    // its own session cookie, never the panel's: cookies ignore ports, so a
    // process on the session port (website code can bind it once code-server
    // is gone) could otherwise set or overwrite cookies of the panel host.
    // Every upstream Set-Cookie is dropped and only `code-server-session` is
    // re-emitted, Secure/HttpOnly. (`$upstream_http_set_cookie` holds all the
    // upstream's Set-Cookie lines; checked with nginx 1.24.)
    let (what, cookie_rules) = match session_type {
        "codeserver" => (
            "code-server",
            format!(
                "\x20       # Cookies ignore ports: only code-server's own session\n\
                 \x20       # cookie goes on, never another of the panel host's.\n\
                 \x20       proxy_set_header Cookie $amira_cs_req_cookie_{internal_port};\n"
            ),
        ),
        _ => {
            return Err(AppError::Validation(
                "Invalid terminal session type".to_owned(),
            ));
        }
    };
    let external_port = internal_port.checked_add(1000).ok_or_else(|| {
        AppError::Validation("Terminal proxy port is out of range".to_owned())
    })?;
    validate_proxy_value(ssl_cert, "TLS certificate path")?;
    validate_proxy_value(ssl_key, "TLS key path")?;
    if !std::path::Path::new(ssl_cert).is_absolute() || !std::path::Path::new(ssl_key).is_absolute() {
        return Err(AppError::Validation(
            "Terminal proxy TLS paths must be absolute".to_owned(),
        ));
    }

    // Prefix "cs": the http-level include for standalone session servers
    // (installer/solo/lib/nginx.sh) is `amira.d/terminal/cs_*.conf`.
    Ok((
        format!(
            "# Auto-generated by Amira Solo for {what} on port {internal_port}\n\
             map $http_cookie $amira_cs_req_cookie_{internal_port} {{\n\
             \x20   \"~(?:^|;\\s*)(?<c>code-server-session=[^;]*)\" \"$c\";\n\
             \x20   default \"\";\n\
             }}\n\
             map $upstream_http_set_cookie $amira_cs_cookie_{internal_port} {{\n\
             \x20   \"~(?:^|[;,]\\s*)code-server-session=(?<v>[^;,]*)\" \"code-server-session=$v; Path=/; HttpOnly; Secure; SameSite=Lax\";\n\
             \x20   default \"\";\n\
             }}\n\
             server {{\n\
             \x20   listen 0.0.0.0:{external_port} ssl;\n\
             \x20   listen [::]:{external_port} ssl;\n\
             \x20   server_name {server_name};\n\n\
             \x20   ssl_certificate     {ssl_cert};\n\
             \x20   ssl_certificate_key {ssl_key};\n\
             \x20   ssl_protocols       TLSv1.2 TLSv1.3;\n\
             \x20   ssl_ciphers         HIGH:!aNULL:!MD5;\n\n\
             \x20   location / {{\n\
             \x20       proxy_pass http://127.0.0.1:{internal_port};\n\
             \x20       proxy_http_version 1.1;\n\
             \x20       proxy_hide_header Set-Cookie;\n\
             \x20       add_header Set-Cookie $amira_cs_cookie_{internal_port} always;\n\
             {cookie_rules}\
             \x20       proxy_set_header Upgrade $http_upgrade;\n\
             \x20       proxy_set_header Connection \"upgrade\";\n\
             \x20       proxy_set_header Host $host;\n\
             \x20       proxy_set_header X-Real-IP $remote_addr;\n\
             \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
             \x20       proxy_set_header X-Forwarded-Proto https;\n\
             \x20       proxy_read_timeout 3600s;\n\
             \x20       proxy_send_timeout 3600s;\n\
             \x20       proxy_buffering off;\n\
             \x20   }}\n\
             }}\n"
        ),
        "cs",
    ))
}

/// Write an Nginx reverse proxy config for a terminal session port.
///
/// Creates a proxy config for a terminal/code-server session.
///
/// - **ttyd**: Uses a `location` block inside the panel vhost, routing through
///   port 443 via `/terminal/{port}/`. No separate port or SSL needed.
/// - **code-server**: Uses a standalone `server` block on the session port because
///   code-server serves assets at absolute root paths and cannot be sub-path proxied.
///   Uses the panel SSL certificate for HTTPS.
pub async fn setup_session_proxy(
    port: i32,
    session_token: &str,
    server_name: &str,
    ssl_cert: &str,
    ssl_key: &str,
    session_type: &str,
) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        // One route under the panel for either kind, on port 443: the
        // session's secret is the route's prefix and MiraServe removes it
        // (`strip-prefix`). No listener per session, no certificate.
        let internal_port = u16::try_from(port).map_err(|_| AppError::Validation("Terminal port is out of range".to_owned()))?;
        let _guard = TERMINAL_PROXY_LOCK.lock().await;
        crate::services::webserver::miraserve::add_terminal(internal_port, session_token, session_type).await?;
        if let Err(error) = crate::services::nginx::reload_nginx().await {
            let _ = crate::services::webserver::miraserve::remove_terminals(&[internal_port]).await;
            let _ = crate::services::nginx::reload_nginx().await;
            return Err(error);
        }
        tracing::info!(port, session_type, "MiraServe route for the session created");
        return Ok(());
    }
    let _guard = TERMINAL_PROXY_LOCK.lock().await;
    let (config, prefix) =
        build_session_proxy_config(port, session_token, server_name, ssl_cert, ssl_key, session_type)?;
    let path = format!("/etc/nginx/amira.d/terminal/{prefix}_{port}.conf");
    crate::services::nginx::sudo_write_config(&path, &config).await?;
    if let Err(error) = crate::services::nginx::reload_nginx().await {
        let _ = run_cmd("sudo", &["rm", "-f", "--", &path]).await;
        let _ = crate::services::nginx::reload_nginx().await;
        return Err(error);
    }
    if session_type == "terminal" {
        wait_until_location_live(port, session_token).await;
    }
    tracing::info!(port, session_type, "Nginx proxy for session created");
    Ok(())
}

/// After the reload: ask Nginx on loopback for the new location until it
/// answers with the terminal's sandbox header (the reload is asynchronous:
/// the panel opened the tab right away and 1 in 3 times the request reached
/// an old worker, which served the panel SPA, on the panel origin, without
/// the sandbox). Gives up after 5 s; a URL that is not live yet then gets the
/// `/terminal/` fallback's 404, never panel content.
async fn wait_until_location_live(port: i32, session_token: &str) {
    let Ok(client) = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(std::time::Duration::from_secs(2))
        .build()
    else {
        return;
    };
    let url = format!("https://127.0.0.1/terminal/{port}/{session_token}/");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if let Ok(resp) = client.get(&url).send().await {
            if location_is_terminal(resp.headers().get("content-security-policy").and_then(|v| v.to_str().ok())) {
                return;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tracing::warn!(port, "terminal location did not answer within 5 s after the nginx reload");
}

/// Only the session location adds the sandbox CSP (the SPA and the
/// `/terminal/` 404 fallback do not).
fn location_is_terminal(csp: Option<&str>) -> bool {
    csp.is_some_and(|c| c.trim_start().starts_with("sandbox"))
}

/// Remove the Nginx proxy config for a terminal session port.
///
/// Does NOT reload Nginx — caller should batch removals and reload once.
/// Removes both ttyd and code-server config variants (and legacy format).
pub async fn teardown_session_proxies(ports: &[i32]) -> Result<(), AppError> {
    if crate::services::webserver::is_miraserve() {
        if ports.is_empty() {
            return Ok(());
        }
        let _guard = TERMINAL_PROXY_LOCK.lock().await;
        let ports: Vec<u16> = ports.iter().filter_map(|p| u16::try_from(*p).ok()).collect();
        crate::services::webserver::miraserve::remove_terminals(&ports).await?;
        return crate::services::nginx::reload_nginx().await;
    }
    if ports.is_empty() {
        return Ok(());
    }
    let _guard = TERMINAL_PROXY_LOCK.lock().await;
    for port in ports {
        let internal_port = u16::try_from(*port)
            .map_err(|_| AppError::Validation("Terminal port is out of range".to_owned()))?;
        let ttyd_path = format!("/etc/nginx/amira.d/terminal/ttyd_{internal_port}.conf");
        let cs_path = format!("/etc/nginx/amira.d/terminal/cs_{internal_port}.conf");
        let legacy_path = format!("/etc/nginx/amira.d/terminal/{internal_port}.conf");
        run_cmd("sudo", &["rm", "-f", "--", &ttyd_path, &cs_path, &legacy_path]).await?;
    }
    crate::services::nginx::reload_nginx().await?;
    tracing::debug!(?ports, "Nginx terminal proxy configs removed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{build_session_proxy_config, generate_session_token, owned_descendants};

    /// Terminal and code-editor proxies pass the root helper.
    #[test]
    fn session_proxies_pass_the_root_helper() {
        for kind in ["terminal", "codeserver"] {
            let (config, prefix) = build_session_proxy_config(10_042, TOKEN, "panel.example.com",
                "/opt/amira-solo/ssl/cert.pem", "/opt/amira-solo/ssl/key.pem", kind).unwrap();
            crate::sudo::helper_accepts(&format!("/etc/nginx/amira.d/terminal/{prefix}_10042.conf"), &config)
                .unwrap_or_else(|e| panic!("{kind}: {e}\n{config}"));
        }
    }

    #[test]
    fn only_the_sandboxed_location_counts_as_live() {
        assert!(super::location_is_terminal(Some("sandbox allow-scripts allow-forms")));
        assert!(!super::location_is_terminal(None));
        assert!(!super::location_is_terminal(Some("default-src 'self'")));
    }

    #[test]
    fn owned_descendants_skips_root_sudo_and_foreign_processes() {
        // 100 = root sudo (spawned by amira), 101 = root sudo monitor (use_pty),
        // 102 = ttyd as the tenant, 103 = its shell, 104 = a root helper the
        // shell somehow parented, 200 = unrelated tenant process elsewhere.
        let ps = "\
              1     0 root
            100    50 root
            101   100 root
            102   101 usr_admin
            103   102 usr_admin
            104   103 root
            200     1 usr_admin
            201   200 usr_admin
        ";
        let mut pids = owned_descendants(ps, 100, "usr_admin");
        pids.sort_unstable();
        assert_eq!(pids, vec![102, 103]);
        assert!(owned_descendants(ps, 100, "usr_other").is_empty());
        assert!(owned_descendants(ps, 999, "usr_admin").is_empty());
        assert!(owned_descendants("garbage line\n", 100, "usr_admin").is_empty());
    }

    #[test]
    fn session_tokens_have_256_bits_of_random_input() {
        let first = generate_session_token();
        let second = generate_session_token();
        assert_eq!(first.len(), 43);
        assert_eq!(second.len(), 43);
        assert_ne!(first, second);
        assert!(first
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn codeserver_proxy_uses_tls_and_loopback_backend() {
        let (config, prefix) = build_session_proxy_config(
            10_042,
            TOKEN,
            "panel.example.com",
            "/opt/amira-solo/ssl/cert.pem",
            "/opt/amira-solo/ssl/key.pem",
            "codeserver",
        )
        .expect("valid config");
        assert_eq!(prefix, "cs");
        assert!(config.contains("listen 0.0.0.0:11042 ssl"));
        assert!(config.contains("proxy_pass http://127.0.0.1:10042"));
        assert!(!config.contains("proxy_pass http://0.0.0.0"));
        // Only code-server's own cookie goes on (an allowlist: the panel's
        // refresh cookie, old or new name, never does).
        assert!(config.contains("map $http_cookie $amira_cs_req_cookie_10042 {"), "{config}");
        assert!(config.contains("(?<c>code-server-session=[^;]*)"), "{config}");
        assert!(config.contains("proxy_set_header Cookie $amira_cs_req_cookie_10042;"), "{config}");
        assert!(!config.contains("amira_panel_refresh"), "{config}");
        // Only code-server's own cookie comes back down, never another name.
        assert!(config.contains("proxy_hide_header Set-Cookie;"), "{config}");
        assert!(config.contains("map $upstream_http_set_cookie $amira_cs_cookie_10042 {"), "{config}");
        assert!(config.contains("add_header Set-Cookie $amira_cs_cookie_10042 always;"), "{config}");
    }

    const TOKEN: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd";

    /// The ttyd command line carries no secret; the secret is
    /// the Nginx location path, stripped before ttyd.
    #[test]
    fn ttyd_secret_is_in_the_location_not_the_command_line() {
        let (config, _) = build_session_proxy_config(10_043, TOKEN, "panel.example.com", "", "", "terminal").unwrap();
        assert!(config.contains(&format!("location ^~ /terminal/10043/{TOKEN}/ {{")), "{config}");
        assert!(config.contains("proxy_pass http://127.0.0.1:10043/;"), "{config}");
        assert!(!config.contains("location ^~ /terminal/10043/ {"), "{config}");
        assert!(build_session_proxy_config(10_043, "short", "h", "", "", "terminal").is_err());
        assert!(build_session_proxy_config(10_043, &format!("{TOKEN}/../x"), "h", "", "", "terminal").is_err());
        let src = include_str!("terminal.rs");
        let spawn = &src[src.find("pub async fn create_terminal_session").unwrap()..src.find("pub async fn create_codeserver_session").unwrap()];
        assert!(!spawn.contains("\"-b\""), "ttyd must not get a base path");
    }

    #[test]
    fn ttyd_proxy_passes_no_cookies() {
        let (config, prefix) =
            build_session_proxy_config(10_043, TOKEN, "panel.example.com", "", "", "terminal")
                .expect("valid config");
        // A location in the panel vhost (works behind a Cloudflare Tunnel) …
        assert_eq!(prefix, "ttyd");
        assert!(config.contains(&format!("location ^~ /terminal/10043/{TOKEN}/ {{")), "{config}");
        // … whose document is sandboxed to an opaque origin.
        assert!(
            config.contains("add_header Content-Security-Policy \"sandbox allow-scripts allow-forms allow-modals allow-downloads\" always;"),
            "{config}"
        );
        assert!(!config.contains("allow-same-origin"), "{config}");
        assert!(!config.contains("allow-top-navigation"), "{config}");
        assert!(config.contains("proxy_set_header Cookie \"\";"), "{config}");
        assert!(config.contains("proxy_hide_header Set-Cookie;"), "{config}");
        assert!(config.contains("add_header Access-Control-Allow-Origin \"null\" always;"), "{config}");
        assert!(!config.contains("Access-Control-Allow-Credentials \"true\""), "{config}");
    }

    #[test]
    fn proxy_config_rejects_injected_hostname() {
        assert!(build_session_proxy_config(
            10_000,
            TOKEN,
            "panel.example.com; include /tmp/evil",
            "/cert",
            "/key",
            "codeserver",
        )
        .is_err());
    }
}
