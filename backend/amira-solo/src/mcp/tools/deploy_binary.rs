//! MCP tool `deploy_binary`: deploy a compiled binary as a systemd
//! service (every edition, like the panel's own binary apps).
//!
//! The binary is written before the domain's app lock is taken, as the
//! account's user, into a new file renamed into place
//! (`system_user::install_file_as_user`, bounded in time): nothing the
//! account placed at the path is opened, and no lock or database
//! connection waits on a write.

use std::sync::Arc;

use base64::Engine;
use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{schema, str_map_type, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "deploy_binary".to_owned(),
            description: "Deploy a compiled binary application (Rust, Go, C++, Zig, etc.) \
                          managed via systemd. The binary runs directly — no container overhead. \
                          The binary is sent base64-encoded inside this request, and an MCP request \
                          is limited to 64 KB: put a larger binary into the app's folder (~/apps/<name>/) with the \
                          panel's File Manager or over SSH, then create it as a Binary app on the panel's Apps page."
                .to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Target domain name (must be owned by you)", str_type()),
                    ("binary", "Base64-encoded compiled binary file", str_type()),
                ],
                &[
                    ("name", "App name (default: domain name)", str_type()),
                    ("entry_point", "Binary filename (default: app name)", str_type()),
                    ("port", "Port the binary listens on (auto-allocated if omitted)", str_type()),
                    ("env_vars", "Environment variables as key-value object", str_map_type()),
                    ("args", "Command-line arguments for the binary", str_type()),
                    ("health_check_path", "HTTP health check path (e.g. '/health')", str_type()),
                ],
            ),
        },
    ]
}

pub async fn deploy_binary(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let binary_b64 = args
        .get("binary")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("binary (base64-encoded) is required".to_owned()))?;

    // Decode the binary.
    if binary_b64.len() > super::deploy::MAX_ARCHIVE_SIZE {
        return Err(AppError::Validation(format!(
            "Binary exceeds maximum size of {} MB (encoded)",
            super::deploy::MAX_ARCHIVE_SIZE / 1024 / 1024
        )));
    }

    let binary_bytes = base64::engine::general_purpose::STANDARD
        .decode(binary_b64)
        .map_err(|e| AppError::Validation(format!("Invalid base64 binary: {e}")))?;

    let binary_size = binary_bytes.len();
    const MAX_BINARY_SIZE: usize = 75 * 1024 * 1024; // 75 MB decoded limit
    if binary_size > MAX_BINARY_SIZE {
        return Err(AppError::Validation(format!(
            "Decoded binary exceeds maximum size of {} MB",
            MAX_BINARY_SIZE / 1024 / 1024
        )));
    }

    let (_docroot, sys_user, domain) = super::deploy::resolve_domain_context(domain_name, user, state).await?;
    super::deploy::ensure_runtime_allowed(state, domain.account_id, "binary").await?;

    let default_app_name = domain_name.replace('.', "-");
    let app_name = args
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(&default_app_name)
        .to_owned();

    // Validate app name to prevent path traversal / injection.
    crate::services::apps::validate_app_name(&app_name)?;

    let entry_point = args
        .get("entry_point")
        .and_then(|v| v.as_str())
        .unwrap_or(&app_name)
        .to_owned();

    // Validate entry point to prevent path traversal.
    crate::services::apps::validate_entry_point(&entry_point)?;

    let cmd_args = args
        .get("args")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());

    let health_check_path = args
        .get("health_check_path")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());

    // Validate health_check_path format if provided.
    if let Some(ref hcp) = health_check_path {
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

    // Validate args if provided.
    if let Some(ref a) = cmd_args {
        crate::services::apps::validate_args_pub(a)?;
    }

    // Check plan allows binary apps.
    let plan = sqlx::query_as::<_, crate::models::Plan>(
        "SELECT p.* FROM plans p JOIN accounts a ON a.plan_id = p.id WHERE a.id = $1",
    )
    .bind(domain.account_id)
    .fetch_optional(&state.db)
    .await?;
    if let Some(ref p) = plan {
        if !p.allow_binary_apps {
            return Err(AppError::Forbidden);
        }
    }

    // Build env vars — validate both names AND values.
    let mut env_pairs = Vec::new();
    if let Some(env_obj) = args.get("env_vars").and_then(|v| v.as_object()) {
        if env_obj.len() > 200 {
            return Err(AppError::Validation(
                "Maximum of 200 environment variables allowed".to_owned(),
            ));
        }
        for (k, v) in env_obj {
            super::deploy::validate_env_var_name(k)?;
            let val = v.as_str().unwrap_or_default().to_owned();
            if val.len() > 4096 {
                return Err(AppError::Validation(format!(
                    "Env var '{k}' value exceeds 4096 character limit"
                )));
            }
            if val.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
                return Err(AppError::Validation(format!(
                    "Env var '{k}' value contains control characters (newline/carriage-return/null)"
                )));
            }
            env_pairs.push((k.clone(), val));
        }
    }

    let requested_port = match args.get("port") {
        None => None,
        Some(value) => {
            let raw = value.as_str().ok_or_else(|| {
                AppError::Validation("Port must be supplied as a decimal string".to_owned())
            })?;
            Some(raw.parse::<i32>().map_err(|_| {
                AppError::Validation("Port must be a valid decimal number".to_owned())
            })?)
        }
    };
    // The upload is staged first, as the account's user and bounded in time,
    // before the domain's app lock and its database connection are taken:
    // a uniquely named file next to the binary, invisible to the app.
    let app_dir_path = crate::services::apps::prepare_app_directory(
        &state.config.paths.home_base,
        &sys_user,
        &app_name,
    )
    .await?;
    let bin_path = crate::services::apps::prepare_app_file_path(
        &state.config.paths.home_base,
        &sys_user,
        &app_name,
        &entry_point,
    )
    .await?;
    let app_dir = app_dir_path
        .to_str()
        .ok_or_else(|| AppError::Io("Application directory is not valid UTF-8".to_owned()))?
        .to_owned();
    let bin_path_str = bin_path
        .to_str()
        .ok_or_else(|| AppError::Io("Binary path is not valid UTF-8".to_owned()))?
        .to_owned();
    let (staged, prev) = staging_paths(&bin_path_str, &uuid::Uuid::new_v4().simple().to_string())?;
    crate::services::system_user::install_file_as_user(&sys_user, &staged, &binary_bytes, 0o700).await?;

    let proc_name = format!("{sys_user}-{app_name}");
    let unit_name = format!("amira-app-{proc_name}");
    let deployed = async {
        // The domain's app lock until this deploy is done (a domain delete
        // waits, then stops this app; a second deploy of the app comes
        // after this one): the checks, the port, the unit, the row and the
        // proxy, all written by the panel itself.
        let mut domain_lock = crate::services::apps::hold_domain_apps(&state.db, domain.id).await?;
        // And the account's app name, until then too: two domains of one
        // account cannot take the same name at the same time.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("amira-app-name:{}:{app_name}", domain.account_id))
            .execute(&mut *domain_lock)
            .await?;
        // A redeploy replaces the app's env; a placeholder keeps the stored
        // value of that name.
        let stored_env: Option<serde_json::Value> = sqlx::query_scalar::<_, Option<serde_json::Value>>(
            "SELECT env_vars FROM apps WHERE domain_id = $1 AND name = $2 AND status != 'deleted'",
        )
        .bind(domain.id)
        .bind(&app_name)
        .fetch_optional(&state.db)
        .await?
        .flatten();
        crate::mcp::secret_output::restore_pairs(&mut env_pairs, stored_env.as_ref())?;
        // The app's folder and unit are named by the account and the app
        // name: the name cannot be another domain's app of this account.
        let elsewhere: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM apps WHERE account_id = $1 AND name = $2 AND domain_id != $3 AND status != 'deleted')",
        )
        .bind(domain.account_id)
        .bind(&app_name)
        .bind(domain.id)
        .fetch_one(&state.db)
        .await?;
        if elsewhere {
            return Err(AppError::Conflict(format!("App '{app_name}' already exists on another domain of this account; use another name")));
        }
        // What is there now, read before the reservation changes the row:
        // what a failed deploy puts back.
        let previous = previous_binary_app(state, domain.id, &app_name).await?;
        let port = super::deploy::reserve_app_port(
            &state.db,
            domain.account_id,
            domain.id,
            &app_name,
            "binary",
            &entry_point,
            requested_port,
        )
        .await?;

        // The commit point: the staged binary replaces the file in one rename
        // (the previous one kept aside until the new one runs).
        let published = crate::services::system_user::promote_file_as_user(&sys_user, &staged, &bin_path_str, &prev).await;
        // How far this deploy itself got with the unit: written, started.
        let mut unit = UnitProgress::default();
        let activated = match &published {
            Ok(_) => activate(&mut unit, state, &domain, &sys_user, &app_name, &entry_point, &app_dir, port, cmd_args.as_deref(), &env_pairs, health_check_path.as_deref(), &proc_name, &unit_name).await,
            // The refusal keeps its kind.
            Err(AppError::Validation(m)) => Err(AppError::Validation(m.clone())),
            Err(e) => Err(AppError::SystemCommand(e.to_string())),
        };
        match activated {
            Ok(app) => {
                if matches!(published, Ok(true)) {
                    let _ = crate::services::system_user::swap_file_as_user(&sys_user, &["drop", &prev]).await;
                }
                // Start at boot unless the app (redeployed) is set to Manual.
                crate::services::apps::set_unit_boot_logged(
                    &unit_name,
                    crate::services::apps::starts_at_boot(app.startup_mode.as_deref(), app.status.as_deref()),
                )
                .await;
                // Configure Nginx reverse proxy.
                if let Err(e) = super::deploy::setup_nginx_proxy(&state.config.paths, domain_name, port).await {
                    tracing::warn!(error = %e, "failed to configure Nginx proxy (non-fatal)");
                }
                drop(domain_lock);
                Ok(port)
            }
            Err(e) => {
                // What the publish did: its answer; nothing (it refused
                // before any change); or not known.
                let answer = match &published {
                    Ok(true) => Some("prev"),
                    Ok(false) => Some("none"),
                    Err(AppError::Validation(_)) => None,
                    Err(_) => Some("unknown"),
                };
                let settled = roll_back(state, domain.id, &app_name, &sys_user, &staged, &bin_path_str, &prev, answer, unit, previous.as_ref(), &app_dir, &proc_name, &unit_name).await;
                drop(domain_lock);
                match settled {
                    Ok(()) => Err(e),
                    Err(undo) => Err(AppError::SystemCommand(format!(
                        "{e}; and the previous binary could not be put back ({undo}): check {bin_path_str} (the previous file may be at {prev}); the app was not restarted"
                    ))),
                }
            }
        }
    }
    .await;
    // The staged file is gone once promoted; after a refusal it is removed.
    let _ = crate::services::system_user::swap_file_as_user(&sys_user, &["drop", &staged]).await;
    let port = deployed?;

    let ssl = domain.ssl_enabled.unwrap_or(false);
    let protocol = if ssl { "https" } else { "http" };

    Ok(ToolsCallResult::json(&json!({
        "status": "deployed",
        "domain": domain_name,
        "app_name": app_name,
        "port": port,
        "binary_size_bytes": binary_size,
        "url": format!("{protocol}://{domain_name}/"),
    })))
}

/// The staged upload and the kept previous binary, next to `bin_path`
/// (hidden names of its folder, unique per deploy). Pure.
fn staging_paths(bin_path: &str, tag: &str) -> Result<(String, String), AppError> {
    let (dir, file) = bin_path
        .rsplit_once('/')
        .filter(|(d, f)| !d.is_empty() && !f.is_empty())
        .ok_or_else(|| AppError::Validation("Binary path has no folder".to_owned()))?;
    // Short names of their own: a long file name stays within the limit.
    let _ = file;
    Ok((format!("{dir}/.amira-staged-{tag}"), format!("{dir}/.amira-prev-{tag}")))
}

/// The binary app of this name as it is before a deploy touches it: what a
/// failed deploy restores.
struct PreviousApp {
    id: uuid::Uuid,
    entry_point: String,
    port: Option<i32>,
    env: Vec<(String, String)>,
    args: Option<String>,
    status: Option<String>,
}

async fn previous_binary_app(state: &Arc<AppState>, domain_id: uuid::Uuid, app_name: &str) -> Result<Option<PreviousApp>, AppError> {
    let row: Option<(uuid::Uuid, String, Option<i32>, Option<Value>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id, entry_point, port, env_vars, args, status FROM apps \
         WHERE domain_id = $1 AND name = $2 AND app_type = 'binary' AND status != 'deleted'",
    )
    .bind(domain_id)
    .bind(app_name)
    .fetch_optional(&state.db)
    .await?;
    Ok(row.map(|(id, entry_point, port, env, args, status)| PreviousApp {
        id,
        entry_point,
        port,
        env: env
            .as_ref()
            .map(crate::services::apps::env_entries)
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| (k, v.as_str().map_or_else(|| v.to_string(), str::to_owned)))
            .collect(),
        args,
        status,
    }))
}

/// What a deploy did to the app's unit itself.
#[derive(Clone, Copy, Default)]
struct UnitProgress {
    /// The unit's installation succeeded.
    written: bool,
    /// Its (re)start succeeded.
    started: bool,
}

/// The unit, its (re)start and the row, after the new binary was published.
#[allow(clippy::too_many_arguments)]
async fn activate(
    unit: &mut UnitProgress,
    state: &Arc<AppState>,
    domain: &crate::models::Domain,
    sys_user: &str,
    app_name: &str,
    entry_point: &str,
    app_dir: &str,
    port: i32,
    cmd_args: Option<&str>,
    env_pairs: &[(String, String)],
    health_check_path: Option<&str>,
    proc_name: &str,
    unit_name: &str,
) -> Result<crate::models::app::App, AppError> {
    crate::services::apps::create_binary_systemd_unit(proc_name, sys_user, entry_point, app_dir, port, cmd_args, env_pairs).await?;
    unit.written = true;
    // Started, or restarted on a redeploy (a running unit keeps the old
    // binary until it restarts).
    let start_out = crate::sudo::Sudo::new()
        .args(["systemctl", "restart", unit_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("systemctl start: {e}")))?;
    if !start_out.status.success() {
        let stderr = String::from_utf8_lossy(&start_out.stderr);
        return Err(AppError::SystemCommand(format!("Failed to start binary app: {stderr}")));
    }
    unit.started = true;
    // An object, as the panel stores it (redacted in MCP answers, read at a Start).
    let env_json = crate::services::apps::env_object(env_pairs);
    Ok(sqlx::query_as::<_, crate::models::app::App>(
        r#"INSERT INTO apps (account_id, domain_id, name, app_type, entry_point, port, status, env_vars, args, health_check_path, runner, process_name)
           VALUES ($1, $2, $3, 'binary', $4, $5, 'running', $6, $7, $8, 'systemd', $9)
           ON CONFLICT (domain_id, name) WHERE status != 'deleted' DO UPDATE SET
             runner = 'systemd',
             process_name = EXCLUDED.process_name,
             entry_point = EXCLUDED.entry_point,
             port = EXCLUDED.port,
             status = 'running',
             env_vars = EXCLUDED.env_vars,
             args = EXCLUDED.args,
             health_check_path = EXCLUDED.health_check_path,
             updated_at = NOW()
           RETURNING *"#,
    )
    .bind(domain.account_id)
    .bind(domain.id)
    .bind(app_name)
    .bind(entry_point)
    .bind(port)
    .bind(&env_json)
    .bind(cmd_args)
    .bind(health_check_path)
    .bind(unit_name)
    .fetch_one(&state.db)
    .await?)
}

/// A failed deploy after the reservation. The files are settled (the
/// previous binary back in its place, the same file; or the upload removed
/// where the publish said no file was); what is not clear is left as it is
/// and is an error.
/// Then the previous app's row and unit as they were. Only when the files
/// are settled is the unit restarted (it ran) or stopped (it did not):
/// otherwise the running process is left alone and the error says so. A
/// first deploy leaves no file and no row, and removes the unit only when
/// it started it itself. A unit this deploy did not write (the publish
/// failed, or the unit's installation refused) is not rewritten, restarted
/// or stopped.
#[allow(clippy::too_many_arguments)]
async fn roll_back(
    state: &Arc<AppState>,
    domain_id: uuid::Uuid,
    app_name: &str,
    sys_user: &str,
    staged: &str,
    bin_path: &str,
    prev: &str,
    answer: Option<&str>,
    unit: UnitProgress,
    previous: Option<&PreviousApp>,
    app_dir: &str,
    proc_name: &str,
    unit_name: &str,
) -> Result<(), AppError> {
    // `None`: the publish refused before it changed anything.
    let settled = match answer {
        Some(answer) => crate::services::system_user::swap_file_as_user(sys_user, &["settle", staged, bin_path, prev, answer]).await.map(|_| ()),
        None => Ok(()),
    };
    if let Err(e) = &settled {
        tracing::error!(error = %e, binary = bin_path, kept = prev, "a failed binary deploy could not put the previous binary back");
    }
    match previous {
        Some(p) => {
            if let Err(e) = sqlx::query("UPDATE apps SET port = $1, entry_point = $2, status = $3, updated_at = NOW() WHERE id = $4 AND status != 'deleted'")
                .bind(p.port)
                .bind(&p.entry_point)
                .bind(&p.status)
                .bind(p.id)
                .execute(&state.db)
                .await
            {
                tracing::error!(error = %e, app = app_name, "a failed binary deploy could not restore the app's row");
            }
            let running = p.status.as_deref() == Some("running");
            match p.port {
                // This deploy did not write the unit (never reached, or
                // the installation refused): it is as it was.
                _ if !unit.written => {}
                Some(port) => {
                    if let Err(e) = crate::services::apps::create_binary_systemd_unit(proc_name, sys_user, &p.entry_point, app_dir, port, p.args.as_deref(), &p.env).await {
                        tracing::error!(error = %e, unit = unit_name, "a failed binary deploy could not restore the previous unit");
                    }
                }
                // A row that never had a port never ran: no unit to restore.
                None => {}
            }
            // Never a restart onto a file that is not known to be the
            // previous one.
            if settled.is_ok() && unit.written {
                let verb = if running { "restart" } else { "stop" };
                let _ = crate::sudo::Sudo::new().args(["systemctl", verb, unit_name]).output().await;
            }
        }
        None => {
            // Only a unit this deploy itself started (and then could not
            // record): nothing may keep running on a port the panel does
            // not know is taken. A unit it did not start is never removed.
            if unit.started {
                crate::services::apps::discard_started_unit(unit_name).await;
            }
            // The reservation's row (nothing else of this app exists).
            if let Err(e) = sqlx::query("DELETE FROM apps WHERE domain_id = $1 AND name = $2 AND app_type = 'binary' AND status = 'stopped'")
                .bind(domain_id)
                .bind(app_name)
                .execute(&state.db)
                .await
            {
                tracing::error!(error = %e, app = app_name, "a failed first binary deploy could not remove its reservation");
            }
        }
    }
    settled
}

#[cfg(test)]
mod tests {
    /// Nothing visible changes before the deploy is accepted: the upload is
    /// staged (bounded, as the account) before the lock, every refusal
    /// comes before the one rename that publishes it, and a failed
    /// activation rolls back; never a raw `tee`.
    #[test]
    fn the_upload_is_staged_and_published_only_after_every_check() {
        let src = include_str!("deploy_binary.rs");
        let body = &src[src.find("pub async fn deploy_binary(").unwrap()..src.find("fn staging_paths(").unwrap()];
        let stage = body.find("install_file_as_user(&sys_user, &staged").expect("the staged upload");
        let lock = body.find("hold_domain_apps(").expect("the lock");
        let restore = body.find("restore_pairs(").unwrap();
        let port = body.find("reserve_app_port(").unwrap();
        let before = body.find("previous_binary_app(").expect("the state before the deploy");
        let promote = body.find("promote_file_as_user(&sys_user, &staged").expect("the commit point");
        let activate = body.find("=> activate(").unwrap();
        assert!(stage < lock && lock < restore && restore < before && before < port && port < promote && promote < activate);
        assert!(!body.contains(r#"== "prev""#), "the publish's answer is parsed, not compared loosely");
        let rb = &src[src.find("async fn roll_back(").unwrap()..src.find("#[cfg(test)]").unwrap()];
        assert!(rb.contains(r#"&["settle", staged, bin_path, prev, answer]"#) && rb.contains("if settled.is_ok() && unit.written {"), "no restart unless the files are settled");
        assert!(rb.contains("if unit.started {\n                crate::services::apps::discard_started_unit") && rb.contains("if settled.is_ok() && unit.written {"), "a unit the deploy never reached is left alone");
        let elsewhere = body.find("already exists on another domain").expect("the name is free on the account's other domains");
        let name_lock = body.find("amira-app-name:").expect("the account's app name is locked");
        assert!(lock < name_lock && name_lock < elsewhere && elsewhere < before);
        assert!(body.contains("roll_back(") && body.contains(r#"&["drop", &staged]"#));
        assert!(!body.contains(".arg(\"tee\")") && !body.contains("wait_with_output"));
        assert!(!body.contains("install_file_as_user(&sys_user, &bin_path"), "the live binary is never written directly");
    }

    #[test]
    fn staging_names_are_hidden_files_next_to_the_binary() {
        assert_eq!(
            super::staging_paths("/home/usr_a/apps/x/bin/srv", "ab12").unwrap(),
            ("/home/usr_a/apps/x/bin/.amira-staged-ab12".to_owned(), "/home/usr_a/apps/x/bin/.amira-prev-ab12".to_owned())
        );
        assert!(super::staging_paths("srv", "t").is_err());
    }
}
