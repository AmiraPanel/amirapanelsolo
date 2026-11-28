//! MCP infrastructure tools — create_domain, configure_ssl, create_database, nginx_config, etc.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::AuthUser;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, int_type, schema, str_map_type, str_type};

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "nginx_config".to_owned(),
            description: "Read or write Nginx include snippets for a domain. \
                          Snippets are stored in /etc/nginx/amira.d/{domain}/ and \
                          included automatically by the server block. \
                          Use sections like 'cache', 'redirects', 'security', etc."
                .to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name (e.g. 'example.com')", str_type()),
                    ("action", "Action: 'read', 'write', 'remove'", str_type()),
                ],
                &[
                    (
                        "content",
                        "Nginx config snippet content (for 'write')",
                        str_type(),
                    ),
                    (
                        "section",
                        "Section name (e.g. 'cache', 'redirects', 'security')",
                        str_type(),
                    ),
                ],
            ),
        },
        ToolDef {
            name: "create_domain".to_owned(),
            description: "Create a new domain in the user's account: its website folder \
                          and web server (Nginx) setup."
                .to_owned(),
            input_schema: schema(
                &[(
                    "domain",
                    "Domain name to create (e.g. 'example.com')",
                    str_type(),
                )],
                &[
                    (
                        "domain_type",
                        "Type: 'addon' (default), 'subdomain', or 'alias'",
                        str_type(),
                    ),
                    (
                        "php_version",
                        "PHP version: '8.1', '8.2', '8.3' (default), '8.4'",
                        str_type(),
                    ),
                ],
            ),
        },
        ToolDef {
            name: "repair_site".to_owned(),
            description: "Rewrite and test a site's web server (Nginx) configuration and bring the site back \
                          online. Use it when get_domain shows site_offline=true (the site was taken out of Nginx \
                          because its own configuration made the server's config test fail; offline_reason has \
                          the error)."
                .to_owned(),
            input_schema: schema(&[("domain", "Domain name or UUID", str_type())], &[]),
        },
        ToolDef {
            name: "delete_domain".to_owned(),
            description: "Delete a domain: its web server (Nginx) setup, SSL certificate, DNS zone and panel records \
                          (the document root stays on disk). Records in Cloudflare are left alone unless \
                          cloudflare_cleanup=true: then the records the panel created or adopted for the domain \
                          are removed when still unchanged (from a shared SPF record only this server's entries); \
                          the preview lists them under details.cloudflare."
                .to_owned(),
            input_schema: schema(
                &[("domain", "Domain name to delete (e.g. 'example.com')", str_type())],
                &[(
                    "cloudflare_cleanup",
                    "true to also remove the Cloudflare records the panel manages for this domain (default false)",
                    bool_type(),
                )],
            ),
        },
        ToolDef {
            name: "configure_ssl".to_owned(),
            description: "Request a free Let's Encrypt SSL certificate for a domain. \
                          The domain must already exist and have DNS pointing to this server."
                .to_owned(),
            input_schema: schema(
                &[("domain", "Domain name to issue SSL for", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "create_database".to_owned(),
            description: "Create a new MySQL or PostgreSQL database with a user. \
                          Returns the connection credentials. For maps/GIS apps, a PostgreSQL \
                          database can have PostGIS switched on (postgis: true)."
                .to_owned(),
            input_schema: schema(
                &[
                    (
                        "name",
                        "Database name suffix (will be prefixed with system username)",
                        str_type(),
                    ),
                    ("password", "Database user password", str_type()),
                ],
                &[
                    (
                        "db_type",
                        "Database type: 'mysql' (default) or 'postgresql'",
                        str_type(),
                    ),
                    (
                        "postgis",
                        "PostgreSQL only: switch on PostGIS (geometry/geography types for maps). \
                         Default false",
                        bool_type(),
                    ),
                ],
            ),
        },
        ToolDef {
            name: "install_deps".to_owned(),
            description: "Run 'npm install' or 'composer install' in a domain's directory."
                .to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Domain name", str_type()),
                    (
                        "package_manager",
                        "'npm' (default), 'composer', or 'pip'",
                        str_type(),
                    ),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "restart_app".to_owned(),
            description: "Restart a running Node.js, Python, or Binary application. Name it by app_name, or by domain when the domain has exactly one app.".to_owned(),
            input_schema: schema(
                &[],
                &[
                    ("app_name", "The app's name (as list_apps shows it)", str_type()),
                    ("domain", "The domain of the app, instead of app_name, when the domain has exactly one app", str_type()),
                ],
            ),
        },
        ToolDef {
            name: "update_files".to_owned(),
            description: "Update files in a domain's document root. Supports individual files \
                          via 'files' map, or a base64-encoded tar.gz via 'archive' for large \
                          uploads. Use this for partial updates after initial deployment. \
                          For big or binary files (project archives, media, database dumps; over \
                          about 1 MB) use upload_open instead."
                .to_owned(),
            input_schema: schema(
                &[("domain", "Target domain name", str_type())],
                &[
                    (
                        "files",
                        "Map of relative_path → file_content (use this OR archive)",
                        str_map_type(),
                    ),
                    (
                        "archive",
                        "Base64-encoded tar.gz archive to extract (for large uploads)",
                        str_type(),
                    ),
                ],
            ),
        },
        ToolDef {
            name: "container_logs".to_owned(),
            description: "Get logs from a running Docker container.".to_owned(),
            input_schema: schema(
                &[("container_name", "Docker container name", str_type())],
                &[(
                    "lines",
                    "Number of log lines (default 100, max 500)",
                    int_type(),
                )],
            ),
        },
        ToolDef {
            name: "cron_list".to_owned(),
            description: "List all cron jobs for the authenticated user.".to_owned(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "cron_create".to_owned(),
            description: "Create a new cron job. Schedule uses standard 5-field cron format \
                          (minute hour day month weekday) or shorthands like @daily, @hourly."
                .to_owned(),
            input_schema: schema(
                &[
                    (
                        "schedule",
                        "Cron schedule expression (e.g. '*/5 * * * *', '@daily')",
                        str_type(),
                    ),
                    ("command", "Shell command to execute", str_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "cron_update".to_owned(),
            description: "Update an existing cron job by ID. Only provided fields are changed."
                .to_owned(),
            input_schema: schema(
                &[("id", "Cron job UUID", str_type())],
                &[
                    ("schedule", "New cron schedule expression", str_type()),
                    ("command", "New shell command", str_type()),
                    ("is_enabled", "Enable or disable the cron job", bool_type()),
                ],
            ),
        },
        ToolDef {
            name: "cron_delete".to_owned(),
            description: "Delete a cron job by ID.".to_owned(),
            input_schema: schema(&[("id", "Cron job UUID", str_type())], &[]),
        },
    ]
}

// ── Tool implementations ──────────────────────────────────────────

pub async fn create_domain(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let domain_type = args
        .get("domain_type")
        .and_then(|v| v.as_str())
        .unwrap_or("addon");

    let php_version = args
        .get("php_version")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());

    let req = crate::models::domain::CreateDomainRequest {
        domain: domain_name.to_owned(),
        domain_type: Some(domain_type.to_owned()),
        parent_domain_id: None,
        php_version,
        document_root: None,
        account_id: None,
    };

    let enc_key = crate::services::crypto::parse_encryption_key(
        state
            .config
            .backups
            .as_ref()
            .and_then(|b| b.encryption_key.as_ref())
            .unwrap_or(&String::new()),
    )
    .ok();

    // Solo's create_domain does not take templates — Nginx configs use format! strings.
    let domain = crate::services::domains::create_domain(
        &state.db,
        user.id,
        req,
        &state.config.paths,
        state.config.dns.as_ref(),
        Some(&state.http_client),
        enc_key.as_ref(),
        user.role == "admin",
    )
    .await?;

    let mut out = json!({
        "status": "created",
        "domain": domain.domain,
        "document_root": domain.document_root,
        "php_version": domain.php_version,
        "id": domain.id,
    });
    // Cloudflare already had other records at the name (typically the
    // registrar's parking page): say how to fix it through the panel.
    let cf_error: Option<String> = sqlx::query_scalar(
        "SELECT last_sync_error FROM domain_cf_configs WHERE domain_id = $1 AND sync_status = 'error'",
    )
    .bind(domain.id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .flatten();
    if let Some(e) = cf_error.filter(|e| e.contains("left unchanged")) {
        out["cloudflare"] = json!(e);
        out["next_step"] = json!(
            "Cloudflare already has other records at the site's name, so they were left unchanged and the \
             site is not reachable there yet. Call cloudflare_link with this domain to see them: conflicts \
             marked replaceable (e.g. a registrar parking page) can be replaced through the panel once the \
             user agrees — do not ask the user to change DNS by hand."
        );
    }
    Ok(ToolsCallResult::json(&out))
}

pub async fn repair_site(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let domain = super::resolve_domain(domain_name, user, state).await?;
    let repaired = crate::services::domains::repair_site_config(&state.db, &state.config.paths, domain.id).await?;
    Ok(ToolsCallResult::json(&json!({
        "domain": repaired.domain,
        "site_offline": repaired.site_offline,
        "offline_reason": repaired.offline_reason,
    })))
}

pub async fn delete_domain(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;
    let domain = super::resolve_domain(domain_name, user, state).await?;
    let cleanup = args.get("cloudflare_cleanup").and_then(Value::as_bool).unwrap_or(false);
    let enc_key = super::resolve_encryption_key(state);

    // The user already saw the preview and confirmed (confirm::gate).
    let mut cloudflare = Vec::new();
    if cleanup {
        cloudflare = crate::services::domains::delete_domain_with_cf_cleanup(
            &state.db,
            domain.id,
            &state.config.paths,
            state.config.ssl.as_ref(),
            state.config.dns.as_ref(),
            Some(&state.http_client),
            enc_key.as_ref(),
            &crate::services::cloudflare_zones::CleanupSelection::Defaults,
            user.role == "admin",
        )
        .await?;
    } else {
        crate::services::domains::delete_domain(
            &state.db,
            domain.id,
            &state.config.paths,
            state.config.ssl.as_ref(),
            state.config.dns.as_ref(),
            Some(&state.http_client),
            enc_key.as_ref(),
            user.role == "admin",
        )
        .await?;
    }
    Ok(ToolsCallResult::json(&json!({
        "status": "deleted",
        "domain": domain.domain,
        "cloudflare": cloudflare,
    })))
}

pub async fn configure_ssl(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    // Find the domain.
    let domain = sqlx::query_as::<_, crate::models::Domain>(
        "SELECT * FROM domains WHERE domain = $1 AND (account_id = $2 OR $3)",
    )
    .bind(domain_name)
    .bind(user.id)
    .bind(user.role == "admin")
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)?;

    let ssl_config = state
        .config
        .ssl
        .as_ref()
        .ok_or_else(|| AppError::Internal("SSL not configured on server".to_owned()))?;

    // Solo's request_ssl does not take templates.
    let status = crate::services::ssl::request_ssl(
        &state.db,
        domain.id,
        ssl_config,
        &state.config.paths,
        state.config.dns.as_ref(),
        true, // auto_renew
    )
    .await?;

    Ok(ToolsCallResult::json(&json!({
        "status": "ssl_issued",
        "domain": domain_name,
        "ssl_status": status,
    })))
}

pub async fn create_database(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("name is required".to_owned()))?;

    let password = args
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("password is required".to_owned()))?;

    let db_type = args
        .get("db_type")
        .and_then(|v| v.as_str())
        .unwrap_or("mysql")
        .to_owned();

    let req = crate::models::database::CreateDatabaseRequest {
        name: name.to_owned(),
        password: password.to_owned(),
        db_type: db_type.clone(),
        postgis: args.get("postgis").and_then(Value::as_bool).unwrap_or(false),
    };

    let db_record = crate::services::databases::create_database(
        &state.db,
        user.id,
        req,
        state.config.mysql.as_ref(),
        state.config.postgres_user.as_ref(),
    )
    .await?;

    // Build connection info.
    let (host, port) = match db_type.as_str() {
        "postgresql" => {
            let cfg = state.config.postgres_user.as_ref();
            (
                cfg.map(|c| c.host.clone())
                    .unwrap_or_else(|| "localhost".to_owned()),
                cfg.map(|c| c.port).unwrap_or(5433),
            )
        }
        _ => {
            let cfg = state.config.mysql.as_ref();
            (
                cfg.map(|c| c.host.clone())
                    .unwrap_or_else(|| "localhost".to_owned()),
                cfg.map(|c| c.port).unwrap_or(3306),
            )
        }
    };

    Ok(ToolsCallResult::json(&json!({
        "status": "created",
        "database_id": db_record.id,
        "database_name": db_record.name,
        "database_user": db_record.db_user,
        "database_type": db_record.db_type,
        "postgis": db_record.postgis,
        "host": host,
        "port": port,
        "docker_host": (db_record.db_type == "postgresql").then_some("172.17.0.1"),
        "note": "Password was provided in the request. Store it securely — it cannot be retrieved later."
    })))
}

pub async fn install_deps(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let pkg_mgr = args
        .get("package_manager")
        .and_then(|v| v.as_str())
        .unwrap_or("npm");

    // Validate package manager value.
    if !matches!(pkg_mgr, "npm" | "composer" | "pip") {
        return Err(AppError::Validation(
            "package_manager must be 'npm', 'composer', or 'pip'".to_owned(),
        ));
    }

    // Verify ownership and get context.
    let domain = sqlx::query_as::<_, crate::models::Domain>(
        "SELECT * FROM domains WHERE domain = $1 AND (account_id = $2 OR $3)",
    )
    .bind(domain_name)
    .bind(user.id)
    .bind(user.role == "admin")
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)?;

    let account = crate::services::accounts::get_account(&state.db, domain.account_id).await?;
    let sys_user = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Internal("no system username".to_owned()))?;

    let docroot = domain.document_root.clone().unwrap_or_else(|| {
        format!(
            "{}/{}/public_html/{}",
            state.config.paths.home_base, sys_user, domain_name
        )
    });

    let (cmd, cmd_args): (&str, Vec<String>) = match pkg_mgr {
        "composer" => (
            "/usr/local/bin/php",
            vec![
                "/usr/local/bin/composer".to_owned(),
                "install".to_owned(),
                "--working-dir".to_owned(),
                docroot.clone(),
            ],
        ),
        "pip" => (
            "pip3",
            vec![
                "install".to_owned(),
                "-r".to_owned(),
                format!("{docroot}/requirements.txt"),
            ],
        ),
        _ => (
            "npm",
            vec!["install".to_owned(), "--prefix".to_owned(), docroot.clone()],
        ),
    };

    let output = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(sys_user)
        .arg(cmd)
        .args(&cmd_args)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("{pkg_mgr} failed: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "{pkg_mgr} install failed: {stderr}"
        )));
    }

    Ok(ToolsCallResult::json(&json!({
        "status": "installed",
        "package_manager": pkg_mgr,
        "domain": domain_name,
        "output": format!("{stdout}\n{stderr}").trim(),
    })))
}

pub async fn restart_app(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let by_name = args.get("app_name").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
    let by_domain = args.get("domain").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
    // {"domain": …} alone is enough.
    // A domain with exactly one app names that app; an app name that is
    // no app's name but a domain's is taken the same way.
    let app = match (by_name, by_domain) {
        (Some(name), _) => match super::database_apps::lookup_app(name, user, state).await {
            Err(AppError::NotFound) if by_domain.is_none() && name.contains('.') => app_of_domain(name, user, state).await?,
            other => other?,
        },
        (None, Some(domain)) => app_of_domain(domain, user, state).await?,
        (None, None) => return Err(AppError::BadRequest("app_name or domain is required".to_owned())),
    };
    let app_name = app.name.clone();

    // The same code as the Apps page: it knows what really runs the app
    // (the Apps page's `<user>-<app>` PM2 process, a process an MCP deploy
    // named after the app alone, or a systemd unit) and starts it again
    // with the environment of its record — so `update_app_env` followed by
    // `restart_app` applies the new values.
    let was_stopped = app.status.as_deref() == Some("stopped");
    let updated = if was_stopped {
        crate::services::apps::start_app(&state.db, app.id, app.account_id, &state.config.paths).await?
    } else {
        crate::services::apps::restart_app(&state.db, app.id, app.account_id, &state.config.paths).await?
    };

    Ok(ToolsCallResult::json(&json!({
        "status": if was_stopped { "started" } else { "restarted" },
        "app_name": app_name,
        "app_type": updated.app_type,
        "env_applied": true,
        "app": updated,
    })))
}

/// The one app of a domain of the caller's account.
async fn app_of_domain(domain: &str, user: &AuthUser, state: &Arc<AppState>) -> Result<crate::models::app::App, AppError> {
    let apps = sqlx::query_as::<_, crate::models::app::App>(
        "SELECT a.* FROM apps a JOIN domains d ON d.id = a.domain_id \
         WHERE d.domain = $1 AND d.account_id = $2 AND a.status != 'deleted' ORDER BY a.name",
    )
    .bind(domain.to_ascii_lowercase())
    .bind(user.id)
    .fetch_all(&state.db)
    .await?;
    match apps.len() {
        0 => Err(AppError::NotFoundMsg(format!("{domain} has no app (list_apps shows them)"))),
        1 => Ok(apps.into_iter().next().expect("one app")),
        _ => Err(AppError::Validation(format!(
            "{domain} has {} apps ({}): name one with app_name",
            apps.len(),
            apps.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ")
        ))),
    }
}

pub async fn update_files(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let (docroot, sys_user, _) =
        super::deploy::resolve_domain_context(domain_name, user, state).await?;

    let mut count = 0u32;

    // Option 1: individual files map.
    if let Some(files) = args.get("files").and_then(|v| v.as_object()) {
        count = super::deploy::write_files_pub(files, &docroot, &sys_user).await?;
    }

    // Option 2: tar.gz archive (base64-encoded) for large file uploads.
    if let Some(archive_b64) = args.get("archive").and_then(|v| v.as_str()) {
        use base64::Engine;
        const MAX_ARCHIVE_SIZE: usize = 50 * 1024 * 1024;

        if archive_b64.len() > MAX_ARCHIVE_SIZE {
            return Err(AppError::Validation(format!(
                "archive exceeds maximum size of {} MB",
                MAX_ARCHIVE_SIZE / (1024 * 1024)
            )));
        }

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(archive_b64.trim())
            .map_err(|e| AppError::BadRequest(format!("invalid base64 archive: {e}")))?;

        super::deploy::extract_archive_pub(bytes, &docroot, &sys_user).await?;

        count += 1;
    }

    if count == 0 {
        return Err(AppError::BadRequest(
            "provide either 'files' or 'archive'".to_owned(),
        ));
    }

    Ok(ToolsCallResult::json(&json!({
        "status": "updated",
        "domain": domain_name,
        "files_updated": count,
    })))
}

pub async fn container_logs(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let container_name = args
        .get("container_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("container_name is required".to_owned()))?;

    let lines = args
        .get("lines")
        .and_then(|v| v.as_i64())
        .unwrap_or(100)
        .clamp(1, 500);

    // Verify ownership and derive the service-layer Docker name.
    let container = sqlx::query_as::<_, crate::models::docker::DockerContainer>(
        "SELECT * FROM docker_containers WHERE name = $1 AND account_id = $2 AND status != 'deleted'",
    )
    .bind(container_name)
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?;
    let docker_name = match container {
        Some(container) => {
            let account_prefix = &container.account_id.to_string()[..8];
            format!("amira_{}_{}", container.name, account_prefix)
        }
        // A compose stack's container (`<project>-<service>-<n>`) of one of
        // the caller's stacks.
        None => {
            let projects: Vec<String> =
                sqlx::query_scalar("SELECT project_name FROM compose_stacks WHERE account_id = $1")
                    .bind(user.id)
                    .fetch_all(&state.db)
                    .await?;
            let ok_chars = container_name.len() <= 255
                && container_name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.'));
            if !ok_chars || !projects.iter().any(|p| container_name.starts_with(&format!("{p}-"))) {
                return Err(AppError::NotFound);
            }
            container_name.to_owned()
        }
    };

    let output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "logs", "--tail", &lines.to_string(), &docker_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker logs: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let log_content = format!("{stdout}{stderr}");

    Ok(ToolsCallResult::text(log_content))
}

/// The custom-snippet tool may read a snippet the panel writes, never write
/// or remove one (a section name such as `privacy-admin` or `redirects` is
/// the panel's: what is written there is replaced or dropped by the panel,
/// also on a switch to MiraServe). Pure.
fn refuse_panel_section(action: &str, section: &str) -> Result<(), AppError> {
    if action != "read" && crate::services::webserver::foreign::panel_site_snippet(section) {
        return Err(AppError::Validation(format!(
            "'{section}' is a snippet the panel writes itself (from the domain's settings): choose another section name"
        )));
    }
    Ok(())
}

/// Nginx config snippet management — replaces htaccess from Amira Pro.
///
/// Solo uses per-domain Nginx include snippets at `/etc/nginx/amira.d/{domain}/`.
pub async fn nginx_config(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("action is required".to_owned()))?;

    // Verify domain ownership.
    let _domain = sqlx::query_as::<_, crate::models::Domain>(
        "SELECT * FROM domains WHERE domain = $1 AND (account_id = $2 OR $3)",
    )
    .bind(domain_name)
    .bind(user.id)
    .bind(user.role == "admin")
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)?;

    let section = args
        .get("section")
        .and_then(|v| v.as_str())
        .unwrap_or("custom");
    refuse_panel_section(action, section)?;

    match action {
        "read" => {
            let content = crate::services::nginx_includes::read_include(
                &state.config.paths,
                domain_name,
                section,
            )
            .await
            .unwrap_or_default();

            if content.is_empty() {
                Ok(ToolsCallResult::json(&json!({
                    "domain": domain_name,
                    "section": section,
                    "content": "",
                    "note": "Snippet does not exist or is empty"
                })))
            } else {
                Ok(ToolsCallResult::json(&json!({
                    "domain": domain_name,
                    "section": section,
                    "content": content,
                })))
            }
        }
        "write" => {
            let content = args
                .get("content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AppError::BadRequest("content is required for 'write' action".to_owned())
                })?;

            crate::services::nginx_includes::write_include(
                &state.config.paths,
                domain_name,
                section,
                content,
            )
            .await?;

            // Reload Nginx to apply changes.
            let _ = crate::services::nginx::reload_nginx().await;

            Ok(ToolsCallResult::json(&json!({
                "status": "written",
                "domain": domain_name,
                "section": section,
                "bytes": content.len(),
            })))
        }
        "remove" => {
            crate::services::nginx_includes::remove_include(
                &state.config.paths,
                domain_name,
                section,
            )
            .await?;

            // Reload Nginx to apply changes.
            let _ = crate::services::nginx::reload_nginx().await;

            Ok(ToolsCallResult::json(&json!({
                "status": "removed",
                "domain": domain_name,
                "section": section,
            })))
        }
        _ => Err(AppError::BadRequest(format!(
            "unknown nginx_config action: {action}. Use 'read', 'write', or 'remove'"
        ))),
    }
}

// ── Cron tools ──────────────────────────────────────────────────────

/// Serialize a CronJob for MCP responses — omits account_id.
fn cron_job_json(job: &crate::models::cron::CronJob) -> Value {
    json!({
        "id": job.id,
        "schedule": job.schedule,
        "command": job.command,
        "is_enabled": job.is_enabled,
        "source": job.source,
        "last_run": job.last_run,
        "next_run": job.next_run,
        "last_status": job.last_status,
        "created_at": job.created_at,
        "updated_at": job.updated_at,
    })
}

pub async fn cron_list(
    _args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let jobs = crate::services::cron::list_cron_jobs(&state.db, user.id).await?;
    let items: Vec<Value> = jobs.iter().map(cron_job_json).collect();
    Ok(ToolsCallResult::json(&json!(items)))
}

pub async fn cron_create(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let schedule = args
        .get("schedule")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("schedule is required".to_owned()))?;

    let command = args
        .get("command")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("command is required".to_owned()))?;

    let req = crate::models::cron::CreateCronJobRequest {
        schedule: schedule.to_owned(),
        command: command.to_owned(),
        source: None,
    };

    let job = crate::services::cron::create_cron_job(&state.db, user.id, req).await?;

    let mut resp = cron_job_json(&job);
    resp.as_object_mut()
        .unwrap()
        .insert("status".to_owned(), json!("created"));
    Ok(ToolsCallResult::json(&resp))
}

pub async fn cron_update(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let id: uuid::Uuid = args
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("id must be a valid UUID".to_owned()))?;

    let req = crate::models::cron::UpdateCronJobRequest {
        schedule: args
            .get("schedule")
            .and_then(|v| v.as_str())
            .map(|s| s.to_owned()),
        command: args
            .get("command")
            .and_then(|v| v.as_str())
            .map(|s| s.to_owned()),
        is_enabled: args.get("is_enabled").and_then(|v| v.as_bool()),
    };

    // Ownership enforced atomically via account_id in WHERE clause.
    let job = crate::services::cron::update_cron_job(&state.db, id, user.id, req).await?;

    let mut resp = cron_job_json(&job);
    resp.as_object_mut()
        .unwrap()
        .insert("status".to_owned(), json!("updated"));
    Ok(ToolsCallResult::json(&resp))
}

pub async fn cron_delete(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let id: uuid::Uuid = args
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("id is required".to_owned()))?
        .parse()
        .map_err(|_| AppError::BadRequest("id must be a valid UUID".to_owned()))?;

    // Ownership enforced atomically via account_id in WHERE clause.
    crate::services::cron::delete_cron_job(&state.db, id, user.id).await?;

    Ok(ToolsCallResult::json(&json!({
        "status": "deleted",
        "id": id,
    })))
}

#[cfg(test)]
mod panel_section_tests {
    #[test]
    fn the_custom_snippet_tool_never_writes_a_panel_name() {
        for name in ["redirects", "privacy-admin", "wp-xmlrpc", "wp-xmlrpc-blog", "spa", "cf-only", "modsecurity"] {
            assert!(super::refuse_panel_section("write", name).is_err(), "{name}");
            assert!(super::refuse_panel_section("remove", name).is_err(), "{name}");
            assert!(super::refuse_panel_section("read", name).is_ok(), "{name}");
        }
        assert!(super::refuse_panel_section("write", "custom").is_ok());
        assert!(super::refuse_panel_section("write", "downloads").is_ok());
    }
}
