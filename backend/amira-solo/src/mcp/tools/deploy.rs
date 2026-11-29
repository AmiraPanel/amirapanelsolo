//! MCP deploy tools — deploy_static, deploy_nodejs, deploy_python, deploy_php, deploy_docker, deploy_compose.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use base64::Engine;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::AuthUser;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{bool_type, schema, str_map_type, str_type};

/// Maximum total size of all files in a single deploy (50 MB).
const MAX_TOTAL_FILE_SIZE: usize = 50 * 1024 * 1024;
/// Maximum size of a single file (10 MB).
const MAX_SINGLE_FILE_SIZE: usize = 10 * 1024 * 1024;
/// Maximum base64 archive size (100 MB encoded, ~75 MB decoded).
pub(super) const MAX_ARCHIVE_SIZE: usize = 100 * 1024 * 1024;
const MAX_EXTRACTED_ARCHIVE_SIZE: u64 = 200 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 10_000;

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "deploy_static".to_owned(),
            description: "Deploy a static website (HTML/CSS/JS) to a domain. Provide files as a \
                          map of path→content. Binary files can use 'base64:' prefix. \
                          This is the fastest way to get a site live."
                .to_owned(),
            input_schema: schema(
                &[("domain", "Target domain name (must be owned by you)", str_type())],
                &[
                    ("files", "Map of relative_path → file_content (text or 'base64:...' for binary)", str_map_type()),
                    ("archive", "Base64-encoded tar.gz archive (alternative to files)", str_type()),
                    ("clean", "Delete existing files before deploying (default false)", bool_type()),
                ],
            ),
        },
        ToolDef {
            name: "deploy_nodejs".to_owned(),
            description: "Deploy a Node.js application. Writes files (or extracts archive), \
                          runs npm install (and npm run build when package.json has a build script), \
                          and starts the app with PM2. Use 'archive' for large deployments. For very \
                          large apps (>4MB), instruct the user to zip the project folder and run: \
                          curl -X POST https://PANEL/api/v1/domains/DOMAIN_ID/deploy/upload \
                          -H 'Authorization: Bearer KEY' -F 'archive=@project.zip' \
                          (ZIP or tar.gz; the type is auto-detected — static site, front-end source that needs \
                          `npm run build`, Node, Python or PHP; node_modules/.git are skipped)."
                .to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Target domain name", str_type()),
                ],
                &[
                    ("files", "Map of relative_path → file_content (use this OR archive)", str_map_type()),
                    ("archive", "Base64-encoded tar.gz archive to extract into docroot (use for large deployments)", str_type()),
                    ("clean", "Remove existing files before deploy (default: false)", bool_type()),
                    ("entry_point", "Entry point file (default: index.js or from package.json main)", str_type()),
                    ("app_name", "PM2 app name (default: domain name)", str_type()),
                    ("env_vars", "Environment variables as key-value object", str_map_type()),
                    ("node_version", "Node version hint (currently 22.x is installed)", str_type()),
                ],
            ),
        },
        ToolDef {
            name: "deploy_python".to_owned(),
            description: "Deploy a Python application. Writes files (or extracts archive), installs \
                          requirements.txt into a virtualenv for the site, and starts it with gunicorn \
                          (WSGI) or uvicorn (ASGI). Flask, FastAPI and Django are detected."
                .to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Target domain name", str_type()),
                ],
                &[
                    ("files", "Map of relative_path → file_content (use this OR archive)", str_map_type()),
                    ("archive", "Base64-encoded tar.gz archive to extract into docroot (use for large deployments)", str_type()),
                    ("clean", "Remove existing files before deploy (default: false)", bool_type()),
                    ("entry_point", "Entry module (e.g. 'app:app' for Flask, 'main:app' for FastAPI; default: detected)", str_type()),
                    ("app_name", "App name for process manager", str_type()),
                    ("framework", "'wsgi' for gunicorn or 'asgi' for uvicorn (default: detected)", str_type()),
                    ("env_vars", "Environment variables as key-value object", str_map_type()),
                ],
            ),
        },
        ToolDef {
            name: "deploy_php".to_owned(),
            description: "Deploy a PHP site. Without 'framework', your own code (files or archive): \
                          with composer.json it is installed with Composer (public/ or web/ becomes the \
                          web root), otherwise the files are just put online ('plain'). \
                          framework='laravel': full one-click Laravel install with DB, .env, migrations, storage:link. \
                          framework='drupal': scaffolds project with DB + settings.php, then visit URL to finish install wizard. \
                          framework='composer' with 'package': composer create-project."
                .to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Target domain name (must be owned by you)", str_type()),
                ],
                &[
                    ("framework", "'plain', 'composer', 'laravel' (fresh install) or 'drupal' (fresh install); default: your code, plain or composer by composer.json", str_type()),
                    ("archive", "Base64-encoded tar.gz archive of your code (alternative to files)", str_type()),
                    ("clean", "Remove existing files before deploying your code (default: false)", bool_type()),
                    ("package", "Composer package for generic mode (e.g. 'slim/slim-skeleton')", str_type()),
                    ("files", "Map of relative_path → file_content (your code)", str_map_type()),
                    ("php_version", "PHP version: '8.1', '8.2', '8.3' (default), '8.4'", str_type()),
                    ("env_vars", "Key-value env vars to write to .env file", str_map_type()),
                ],
            ),
        },
        ToolDef {
            name: "deploy_docker".to_owned(),
            description: "Deploy a Docker container from an image or Dockerfile and map its port to \
                          the domain via the reverse proxy. Redeploying to the same domain/container \
                          name replaces the old container. After start the panel waits until the \
                          container is running and its port answers; a container that exits or \
                          crash-loops is removed and the error includes its last log lines. \
                          Images run as the image's own user (official nginx, mysql, postgres, redis \
                          images start as root and drop privileges themselves), always with all \
                          capabilities dropped except a minimal startup set, no-new-privileges, a \
                          process limit and no host bind mounts. Set pin_uid=true to run as your \
                          account's uid instead (for images that support any uid)."
                .to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Target domain name", str_type()),
                ],
                &[
                    ("image", "Docker image to pull (e.g. 'nginx:latest')", str_type()),
                    ("dockerfile", "Dockerfile content (alternative to image)", str_type()),
                    ("files", "Additional files for Docker build context", str_map_type()),
                    ("container_name", "Container name (default: domain-based)", str_type()),
                    ("port", "Container port to expose (default: 80)", str_type()),
                    ("env_vars", "Environment variables", str_map_type()),
                    ("pin_uid", "Image path only: run as your account's uid (--user) instead \
                                 of the image's own user. Breaks images that need root at startup \
                                 (nginx, mysql, postgres, redis). Default false.", bool_type()),
                    ("run_as_root", "Accepted for compatibility; the image's own user (root for \
                                     most official images) is already the default.", bool_type()),
                ],
            ),
        },
        ToolDef {
            name: "deploy_compose".to_owned(),
            description: "Deploy a Docker Compose stack. Writes the compose file and runs \
                          'docker compose up -d'."
                .to_owned(),
            input_schema: schema(
                &[
                    ("domain", "Target domain name", str_type()),
                    ("compose_yaml", "docker-compose.yml content", str_type()),
                ],
                &[
                    ("files", "Additional project files", str_map_type()),
                ],
            ),
        },
    ]
}

// ── Helpers ───────────────────────────────────────────────────────

/// Resolve the domain's docroot and system username. Returns (docroot, sys_user, domain).
pub async fn resolve_domain_context(
    domain_name: &str,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<(String, String, crate::models::Domain), AppError> {
    let domain = sqlx::query_as::<_, crate::models::Domain>(
        "SELECT * FROM domains WHERE domain = $1 AND (account_id = $2 OR $3)",
    )
    .bind(domain_name)
    .bind(user.id)
    .bind(user.role == "admin")
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| super::missing_domain(domain_name))?;

    let account = crate::services::accounts::get_account(&state.db, domain.account_id).await?;
    // A suspended account deploys nothing: MCP deploys,
    // agent/archive uploads and Git builds all resolve the site here.
    if account.status != "active" && user.role != "admin" {
        return Err(AppError::Forbidden);
    }
    let sys_user = account
        .system_username
        .clone()
        .ok_or_else(|| AppError::Internal("Account has no system username".to_owned()))?;

    let configured_docroot = domain.document_root.clone().unwrap_or_else(|| {
        format!(
            "{}/{}/public_html/{}",
            state.config.paths.home_base, sys_user, domain_name
        )
    });
    let docroot = crate::services::domains::prepare_document_root(
        &state.config.paths.home_base,
        &sys_user,
        &configured_docroot,
    )
    .await?;

    Ok((docroot, sys_user, domain))
}

/// The plan's runtime switches (Node.js, Python, binary apps, Docker) for
/// MCP deploys: the panel's app/container pages checked them, the MCP deploy
/// tools did not, so a plan without Node.js still ran Node apps.
pub async fn ensure_runtime_allowed(state: &Arc<AppState>, account_id: uuid::Uuid, runtime: &str) -> Result<(), AppError> {
    let plan: Option<crate::models::Plan> = sqlx::query_as(
        "SELECT p.* FROM plans p JOIN accounts a ON a.plan_id = p.id WHERE a.id = $1",
    )
    .bind(account_id)
    .fetch_optional(&state.db)
    .await?;
    let Some(plan) = plan else { return Ok(()) };
    let allowed = match runtime {
        "nodejs" => plan.allow_nodejs,
        "python" => plan.allow_python,
        "binary" => plan.allow_binary_apps,
        "docker" => plan.allow_docker,
        _ => true,
    };
    if allowed {
        Ok(())
    } else {
        Err(AppError::Validation(format!("The account's plan does not include {runtime} apps")))
    }
}

/// Write a map of files to a target directory as the system user.
/// Public alias for use by other MCP tool modules.
/// The MCP Docker build folder `/tmp/amira-mcp-docker-<uuid>` (the shape the
/// root docker guard accepts): created 0700 by the panel, removed on drop.
struct McpBuildDir(String);

impl McpBuildDir {
    fn create() -> Result<Self, AppError> {
        use std::os::unix::fs::DirBuilderExt;
        let path = format!("/tmp/amira-mcp-docker-{}", Uuid::new_v4());
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| AppError::Io(format!("cannot create the build folder {path}: {e}")))?;
        Ok(Self(path))
    }

    fn path(&self) -> &str {
        &self.0
    }
}

impl Drop for McpBuildDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Write the build's extra files into the panel's own build folder (the
/// same path checks as [`write_files`]; no other user can write there).
async fn write_build_files(files: &serde_json::Map<String, Value>, base_dir: &str) -> Result<u32, AppError> {
    let mut n = 0;
    let mut total = 0usize;
    for (rel, content) in files {
        let content = content
            .as_str()
            .ok_or_else(|| AppError::BadRequest(format!("file content for '{rel}' must be a string")))?;
        if content.len() > MAX_SINGLE_FILE_SIZE {
            return Err(AppError::Validation(format!(
                "file '{rel}' exceeds maximum size of {} MB",
                MAX_SINGLE_FILE_SIZE / (1024 * 1024)
            )));
        }
        total += content.len();
        if total > MAX_TOTAL_FILE_SIZE {
            return Err(AppError::Validation(format!(
                "total file size exceeds maximum of {} MB",
                MAX_TOTAL_FILE_SIZE / (1024 * 1024)
            )));
        }
        let full = validate_file_path(rel, base_dir)?;
        let bytes = if let Some(b64) = content.strip_prefix("base64:") {
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| AppError::BadRequest(format!("invalid base64 in '{rel}': {e}")))?
        } else {
            content.as_bytes().to_vec()
        };
        if let Some(parent) = Path::new(&full).parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| AppError::Io(format!("cannot create {}: {e}", parent.display())))?;
        }
        tokio::fs::write(&full, bytes)
            .await
            .map_err(|e| AppError::Io(format!("failed to write build file {rel}: {e}")))?;
        n += 1;
    }
    Ok(n)
}

pub async fn write_files_pub(
    files: &serde_json::Map<String, Value>,
    base_dir: &str,
    sys_user: &str,
) -> Result<u32, AppError> {
    write_files(files, base_dir, sys_user).await
}

/// Validate and sanitize a relative file path. Returns the canonicalized
/// full path, guaranteed to be under `base_dir`.
fn validate_file_path(rel_path: &str, base_dir: &str) -> Result<String, AppError> {
    if rel_path.is_empty() || rel_path.chars().any(char::is_control) {
        return Err(AppError::Validation("file path cannot be empty".to_owned()));
    }
    if rel_path.starts_with('/') {
        return Err(AppError::Validation(format!(
            "file path must be relative: '{rel_path}'"
        )));
    }

    if Path::new(rel_path).components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    }) {
        return Err(AppError::Validation(format!(
            "path traversal detected: '{rel_path}'"
        )));
    }

    let joined = PathBuf::from(base_dir).join(rel_path);
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::CurDir => {}
            other => normalized.push(other),
        }
    }

    let base = PathBuf::from(base_dir);
    if !normalized.starts_with(&base) {
        return Err(AppError::Validation(format!(
            "path traversal detected: '{rel_path}'"
        )));
    }

    // Reject paths with null bytes.
    if rel_path.contains('\0') {
        return Err(AppError::Validation(
            "file path contains null bytes".to_owned(),
        ));
    }

    Ok(normalized.to_string_lossy().to_string())
}

/// Write a map of files to a target directory as the system user.
async fn write_files(
    files: &serde_json::Map<String, Value>,
    base_dir: &str,
    sys_user: &str,
) -> Result<u32, AppError> {
    crate::services::system_user::validate_username(sys_user)?;
    let mkdir_base = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(sys_user)
        .arg("--")
        .arg("mkdir")
        .args(["-p", "--"])
        .arg(base_dir)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("mkdir failed: {e}")))?;
    if !mkdir_base.status.success() {
        return Err(AppError::SystemCommand(format!(
            "failed to create deployment directory: {}",
            String::from_utf8_lossy(&mkdir_base.stderr).trim()
        )));
    }

    let mut count = 0u32;
    let mut total_size = 0usize;

    for (rel_path, content_val) in files {
        let content_str = content_val.as_str().ok_or_else(|| {
            AppError::BadRequest(format!("file content for '{rel_path}' must be a string"))
        })?;

        // Enforce per-file size limit.
        if content_str.len() > MAX_SINGLE_FILE_SIZE {
            return Err(AppError::Validation(format!(
                "file '{rel_path}' exceeds maximum size of {} MB",
                MAX_SINGLE_FILE_SIZE / (1024 * 1024)
            )));
        }
        total_size += content_str.len();
        if total_size > MAX_TOTAL_FILE_SIZE {
            return Err(AppError::Validation(format!(
                "total file size exceeds maximum of {} MB",
                MAX_TOTAL_FILE_SIZE / (1024 * 1024)
            )));
        }

        // Validate path: no directory traversal, stays under base_dir.
        let full_path = validate_file_path(rel_path, base_dir)?;

        // Decode content: if it starts with "base64:", decode the rest.
        let bytes = if let Some(b64) = content_str.strip_prefix("base64:") {
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| AppError::BadRequest(format!("invalid base64 in '{rel_path}': {e}")))?
        } else {
            content_str.as_bytes().to_vec()
        };

        // Create parents and write as the hosting user. Even if the tenant
        // races a symlink, this process has no privilege beyond that tenant.
        if let Some(parent) = Path::new(&full_path).parent() {
            let mkdir = tokio::time::timeout(
                std::time::Duration::from_secs(45),
                crate::sudo::Sudo::new()
                    .arg("-u")
                    .arg(sys_user)
                    .arg("--")
                    .args(["timeout", "-k", "5", "30", "mkdir", "-p", "--"])
                    .arg(parent)
                    .output(),
            )
            .await
            .map_err(|_| AppError::SystemCommand("creating the deployment directory did not finish".to_owned()))?
            .map_err(|e| AppError::SystemCommand(format!("mkdir failed: {e}")))?;
            if !mkdir.status.success() {
                return Err(AppError::SystemCommand(format!(
                    "failed to create deployment directory: {}",
                    String::from_utf8_lossy(&mkdir.stderr).trim()
                )));
            }
        }

        // Replaced atomically, with a deadline (whatever kind of file is
        // at the path, the write returns).
        crate::services::system_user::replace_file_as_user(sys_user, &full_path, &bytes).await?;
        count += 1;
    }

    Ok(count)
}

fn validate_tar_gz_archive(bytes: &[u8]) -> Result<(), AppError> {
    let mut archive = crate::services::deploy_upload::capped_tar_gz(bytes);
    let entries = archive
        .entries()
        .map_err(|e| AppError::Validation(format!("invalid tar.gz archive: {e}")))?;
    let mut count = 0usize;
    let mut total_size = 0u64;

    for entry in entries {
        let entry =
            entry.map_err(|e| AppError::Validation(format!("invalid tar.gz archive: {e}")))?;
        count += 1;
        if count > MAX_ARCHIVE_ENTRIES {
            return Err(AppError::Validation(format!(
                "archive contains more than {MAX_ARCHIVE_ENTRIES} entries"
            )));
        }

        let path = entry
            .path()
            .map_err(|e| AppError::Validation(format!("invalid archive path: {e}")))?;
        if path.as_os_str().is_empty()
            || path.components().any(|component| {
                !matches!(
                    component,
                    std::path::Component::Normal(_) | std::path::Component::CurDir
                )
            })
        {
            return Err(AppError::Validation(format!(
                "archive contains an unsafe path: {}",
                path.display()
            )));
        }

        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() && !entry_type.is_dir() {
            return Err(AppError::Validation(format!(
                "archive entry '{}' is not a regular file or directory",
                path.display()
            )));
        }
        total_size =
            total_size
                .checked_add(entry.header().size().map_err(|e| {
                    AppError::Validation(format!("invalid archive entry size: {e}"))
                })?)
                .ok_or_else(|| AppError::Validation("archive size overflow".to_owned()))?;
        if total_size > MAX_EXTRACTED_ARCHIVE_SIZE {
            return Err(AppError::Validation(format!(
                "archive expands beyond {} MB",
                MAX_EXTRACTED_ARCHIVE_SIZE / (1024 * 1024)
            )));
        }
    }

    Ok(())
}

pub async fn extract_archive_pub(
    bytes: Vec<u8>,
    destination: &str,
    sys_user: &str,
) -> Result<(), AppError> {
    crate::services::system_user::validate_username(sys_user)?;
    let bytes = tokio::task::spawn_blocking(move || {
        validate_tar_gz_archive(&bytes)?;
        Ok::<_, AppError>(bytes)
    })
    .await
    .map_err(|e| AppError::Internal(format!("archive validator failed: {e}")))??;

    let mkdir = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(sys_user)
        .arg("--")
        .arg("mkdir")
        .args(["-p", "--"])
        .arg(destination)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("mkdir failed: {e}")))?;
    if !mkdir.status.success() {
        return Err(AppError::SystemCommand(format!(
            "failed to create archive destination: {}",
            String::from_utf8_lossy(&mkdir.stderr).trim()
        )));
    }

    let mut child = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(sys_user)
        .arg("--")
        .arg("tar")
        .args([
            "--extract",
            "--gzip",
            "--file=-",
            "--directory",
            destination,
            "--no-same-owner",
            "--no-same-permissions",
            "--delay-directory-restore",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("tar extract failed: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| AppError::Io("failed to open archive extractor".to_owned()))?;
    let write_result = stdin.write_all(&bytes).await;
    drop(stdin);
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("tar extract failed: {e}")))?;
    write_result.map_err(|e| AppError::Io(format!("tar input failed: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "tar extract failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

async fn clean_deploy_directory(destination: &str, sys_user: &str) -> Result<(), AppError> {
    crate::services::system_user::validate_username(sys_user)?;
    let output = crate::sudo::Sudo::new()
        .arg("-u")
        .arg(sys_user)
        .arg("--")
        .arg("find")
        .arg(destination)
        .args(["-mindepth", "1", "-delete"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("clean deployment failed: {e}")))?;
    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "clean deployment failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Read a file in the project as the hosting user (never follows a
/// tenant-planted link as root).
async fn user_reads(sys_user: &str, path: &str) -> Option<String> {
    let out = crate::sudo::Sudo::new()
        .args(["-u", sys_user, "--", "/usr/bin/cat", "--", path])
        .output()
        .await
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Files an entry point could be: what package.json names, then common names.
fn node_entry_candidates(pkg: Option<&Value>) -> Vec<String> {
    let as_js = |c: &str| {
        let c = c.trim_start_matches("./");
        if c.ends_with(".js") || c.ends_with(".mjs") || c.ends_with(".cjs") { c.to_owned() } else { format!("{c}.js") }
    };
    let mut out = Vec::new();
    if let Some(f) = node_start_file(pkg) {
        out.push(as_js(&f));
    }
    if let Some(m) = pkg.and_then(|p| p.get("main")).and_then(|v| v.as_str()) {
        out.push(as_js(m));
    }
    for c in ["server.js", "app.js", "index.js", "main.js", "src/server.js", "src/index.js"] {
        out.push(c.to_owned());
    }
    out
}

/// The file in a `"start": "node [flags] <file>"` script.
fn node_start_file(pkg: Option<&Value>) -> Option<String> {
    let start = pkg?.pointer("/scripts/start")?.as_str()?;
    let mut words = start.split_whitespace();
    (words.next() == Some("node")).then_some(())?;
    words.find(|w| !w.starts_with('-')).map(str::to_owned)
}

/// Pick how to run a Node project, given which candidate files exist.
fn choose_node_entry(pkg: Option<&Value>, exists: &dyn Fn(&str) -> bool) -> String {
    let candidates = node_entry_candidates(pkg);
    let has_start = pkg.and_then(|p| p.pointer("/scripts/start")).and_then(|v| v.as_str()).is_some();
    // `node <file>` start script / "main" first; any other start script
    // (`next start`, `nuxt start`, `tsx server.ts`…) runs through npm.
    let declared = usize::from(node_start_file(pkg).is_some())
        + usize::from(pkg.and_then(|p| p.get("main")).and_then(|v| v.as_str()).is_some());
    if let Some(c) = candidates.iter().take(declared).find(|c| exists(c)) {
        return c.clone();
    }
    if has_start {
        return crate::services::pm2::NPM_START.to_owned();
    }
    candidates
        .iter()
        .skip(declared)
        .find(|c| exists(c))
        .cloned()
        .unwrap_or_else(|| "index.js".to_owned())
}

async fn detect_node_entry_point(docroot: &str, sys_user: &str, pkg: Option<&Value>) -> String {
    let mut existing = std::collections::HashSet::new();
    for c in node_entry_candidates(pkg) {
        if crate::services::apps::validate_entry_point(&c).is_err() {
            continue;
        }
        let found = crate::sudo::Sudo::new()
            .args(["-u", sys_user, "--", "/usr/bin/test", "-f", &format!("{docroot}/{c}")])
            .status()
            .await
            .is_ok_and(|s| s.success());
        if found {
            existing.insert(c);
        }
    }
    choose_node_entry(pkg, &|c| existing.contains(c))
}

/// Max time for `npm install` / `npm run build` on a deploy.
const NPM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

/// Run npm in the project as the hosting user, with a time limit. Returns
/// the end of its output (the build log); on failure the error carries it.
async fn run_npm(sys_user: &str, dir: &str, npm_args: &[&str], what: &str) -> Result<String, AppError> {
    let mut cmd = crate::sudo::Sudo::new();
    cmd.args(["-u", sys_user, "/usr/local/bin/npm", "--prefix", dir])
        .args(npm_args)
        .kill_on_drop(true);
    let out = match tokio::time::timeout(NPM_TIMEOUT, cmd.output()).await {
        Err(_) => {
            return Err(AppError::Validation(format!(
                "`{what}` took longer than {} minutes and was stopped",
                NPM_TIMEOUT.as_secs() / 60
            )))
        }
        Ok(r) => r.map_err(|e| AppError::SystemCommand(format!("{what} failed: {e}")))?,
    };
    let log = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = log.lines().collect();
    let tail = lines[lines.len().saturating_sub(40)..].join("\n");
    if out.status.success() {
        Ok(tail)
    } else {
        Err(AppError::Validation(format!("`{what}` failed:\n{tail}")))
    }
}

/// Put a deploy tool's code (`files` map and/or base64 tar.gz `archive`)
/// into `dir` as the hosting user; how many pieces were written.
async fn write_code_args(args: &Value, dir: &str, sys_user: &str) -> Result<u32, AppError> {
    let mut count = 0u32;
    if let Some(files) = args.get("files").and_then(|v| v.as_object()) {
        count = write_files(files, dir, sys_user).await?;
    }
    if let Some(archive_b64) = args.get("archive").and_then(|v| v.as_str()) {
        extract_archive_pub(decode_archive_arg(archive_b64)?, dir, sys_user).await?;
        count += 1;
    }
    if count == 0 {
        return Err(AppError::BadRequest(
            "provide either 'files' or 'archive' to deploy".to_owned(),
        ));
    }
    Ok(count)
}

fn decode_archive_arg(archive_b64: &str) -> Result<Vec<u8>, AppError> {
    if archive_b64.len() > MAX_ARCHIVE_SIZE {
        return Err(AppError::Validation(format!(
            "archive exceeds maximum size of {} MB",
            MAX_ARCHIVE_SIZE / (1024 * 1024)
        )));
    }
    base64::engine::general_purpose::STANDARD
        .decode(archive_b64.trim())
        .map_err(|e| AppError::BadRequest(format!("invalid base64 archive: {e}")))
}

/// Whether a base64 tar.gz archive holds `name` at its top level (or under a
/// single `./`).
fn archive_has_file(archive_b64: &str, name: &str) -> Result<bool, AppError> {
    let bytes = decode_archive_arg(archive_b64)?;
    let mut ar = crate::services::deploy_upload::capped_tar_gz(bytes.as_slice());
    let entries = ar
        .entries()
        .map_err(|e| AppError::Validation(format!("not a valid tar.gz: {e}")))?;
    for (i, entry) in entries.enumerate() {
        if i >= MAX_ARCHIVE_ENTRIES {
            return Err(AppError::Validation(format!(
                "archive contains more than {MAX_ARCHIVE_ENTRIES} entries"
            )));
        }
        let entry = entry.map_err(|e| AppError::Validation(format!("corrupt tar entry: {e}")))?;
        let path = entry.path().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        if path.trim_start_matches("./") == name {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Create (or reuse) the virtualenv at `venv` as `sys_user` and install the
/// app's requirements plus its app server into it.
async fn python_venv_install(sys_user: &str, venv: &str, requirements: Option<&str>, server_pkg: &str) -> Result<(), AppError> {
    let run = |args: Vec<String>, what: &'static str| async move {
        let out = crate::sudo::Sudo::new()
            .arg("-u")
            .arg(sys_user)
            .arg("--")
            .args(&args)
            .env("PIP_DISABLE_PIP_VERSION_CHECK", "1")
            .output()
            .await
            .map_err(|e| AppError::SystemCommand(format!("{what}: {e}")))?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            let tail: Vec<&str> = err.lines().rev().take(15).collect();
            Err(AppError::SystemCommand(format!("{what}: {}", tail.into_iter().rev().collect::<Vec<_>>().join("\n"))))
        }
    };
    let parent = venv.rsplit_once('/').map(|(p, _)| p).unwrap_or(venv);
    run(vec!["mkdir".into(), "-p".into(), "--".into(), parent.into()], "could not create the Python environment folder").await?;
    run(vec!["/usr/bin/python3".into(), "-m".into(), "venv".into(), venv.into()], "could not create the Python environment").await?;
    // The system pip installs into the venv (`--python`): sudo then runs
    // /usr/bin/python3, never a binary inside the customer's own tree.
    let pip = |rest: &[&str]| {
        let mut v: Vec<String> = ["/usr/bin/python3", "-m", "pip", "--python"].map(String::from).to_vec();
        v.push(format!("{venv}/bin/python"));
        v.push("install".into());
        v.extend(rest.iter().map(|s| s.to_string()));
        v
    };
    if let Some(req) = requirements {
        run(pip(&["-r", req]), "pip install failed").await?;
    }
    run(pip(&[server_pkg]), "could not install the app server").await
}

/// Top-level layout of an uploaded Python project, read as the hosting user.
struct PythonProject {
    /// Relative paths, two levels deep.
    paths: Vec<String>,
    /// Contents of the files detection looks into.
    contents: std::collections::HashMap<String, String>,
}

/// Files whose content tells what a Python project is.
const PY_PROBE_FILES: &[&str] = &[
    "requirements.txt", "pyproject.toml", "Pipfile", "manage.py", "main.py", "app.py", "asgi.py", "wsgi.py",
    "server.py", "api.py", "application.py", "app/main.py", "app/__init__.py", "src/main.py", "src/app.py",
];

async fn read_python_project(docroot: &str, sys_user: &str) -> PythonProject {
    let listing = crate::sudo::Sudo::new()
        .args(["-u", sys_user, "--", "/usr/bin/find", docroot, "-mindepth", "1", "-maxdepth", "2", "-type", "f", "-printf", "%P\\n"])
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let paths: Vec<String> = listing.lines().map(str::to_owned).collect();
    let mut contents = std::collections::HashMap::new();
    for f in PY_PROBE_FILES {
        if paths.iter().any(|p| p == f) {
            if let Some(mut text) = user_reads(sys_user, &format!("{docroot}/{f}")).await {
                let mut cut = text.len().min(256 * 1024);
                while !text.is_char_boundary(cut) {
                    cut -= 1;
                }
                text.truncate(cut);
                contents.insert((*f).to_owned(), text);
            }
        }
    }
    PythonProject { paths, contents }
}

/// How a Python project is served.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PythonServe {
    /// ASGI (uvicorn) rather than WSGI (gunicorn).
    asgi: bool,
    /// `module:object`
    module: String,
    label: &'static str,
}

/// `needle` as a whole package name in `hay` (requirements, pyproject, …).
fn mentions_package(hay: &str, needle: &str) -> bool {
    let hay = hay.to_ascii_lowercase();
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.';
    hay.match_indices(needle).any(|(i, _)| {
        let before = hay[..i].chars().next_back();
        let after = hay[i + needle.len()..].chars().next();
        !before.is_some_and(is_name) && !after.is_some_and(is_name)
    })
}

/// The module-level variable assigned `<ctor>(…)` in a Python file
/// (`app = FastAPI(`, `api: FastAPI = FastAPI(`, `app = flask.Flask(`).
fn assigned_object(source: &str, ctors: &[&str]) -> Option<String> {
    source.lines().find_map(|line| {
        if line.starts_with([' ', '\t']) {
            return None;
        }
        let (lhs, rhs) = line.split_once('=')?;
        let rhs = rhs.trim_start();
        if rhs.starts_with('=') {
            return None;
        }
        let call = rhs.split('(').next()?.trim();
        let ctor = call.rsplit('.').next()?;
        if !rhs.contains('(') || !ctors.contains(&ctor) {
            return None;
        }
        let name = lhs.split(':').next()?.trim();
        let ok = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        ok.then(|| name.to_owned())
    })
}

fn module_of(path: &str) -> String {
    let m = path.trim_end_matches(".py").replace('/', ".");
    m.strip_suffix(".__init__").map(str::to_owned).unwrap_or(m)
}

/// Work out how to serve a Python project from its layout and key files.
fn detect_python_app(paths: &[String], contents: &std::collections::HashMap<String, String>) -> PythonServe {
    let has = |p: &str| paths.iter().any(|x| x == p);
    let text = |p: &str| contents.get(p).map(String::as_str).unwrap_or("");
    let deps = format!("{}\n{}\n{}", text("requirements.txt"), text("pyproject.toml"), text("Pipfile"));

    // Django: manage.py plus <project>/wsgi.py; prefer the project named in
    // DJANGO_SETTINGS_MODULE.
    if has("manage.py") {
        let projects: Vec<&str> = paths
            .iter()
            .filter_map(|p| p.strip_suffix("/wsgi.py"))
            .filter(|d| !d.contains('/'))
            .collect();
        let from_settings = text("manage.py")
            .split("DJANGO_SETTINGS_MODULE")
            .nth(1)
            .and_then(|rest| rest.split(['"', '\'']).nth(2))
            .and_then(|m| m.split('.').next())
            .filter(|p| projects.contains(p));
        if let Some(project) = from_settings.or_else(|| projects.first().copied()) {
            return PythonServe { asgi: false, module: format!("{project}.wsgi:application"), label: "Django" };
        }
    }

    const ASGI_CTORS: &[&str] = &["FastAPI", "Starlette", "Quart", "Litestar"];
    const ASGI_PKGS: &[&str] = &["fastapi", "starlette", "quart", "litestar"];
    const PY_ORDER: &[&str] = &[
        "main.py", "app.py", "asgi.py", "wsgi.py", "server.py", "api.py", "application.py", "app/main.py",
        "app/__init__.py", "src/main.py", "src/app.py",
    ];
    for f in PY_ORDER {
        if let Some(obj) = assigned_object(text(f), ASGI_CTORS) {
            let label = if text(f).contains("FastAPI") { "FastAPI" } else { "an ASGI app" };
            return PythonServe { asgi: true, module: format!("{}:{obj}", module_of(f)), label };
        }
    }
    if ASGI_PKGS.iter().any(|p| mentions_package(&deps, p)) {
        let module = if has("main.py") { "main:app" } else if has("app/main.py") { "app.main:app" } else { "app:app" };
        return PythonServe { asgi: true, module: module.to_owned(), label: "FastAPI" };
    }
    for f in PY_ORDER {
        if let Some(obj) = assigned_object(text(f), &["Flask", "Bottle", "App"]) {
            let label = if text(f).contains("Flask") { "Flask" } else { "a WSGI app" };
            return PythonServe { asgi: false, module: format!("{}:{obj}", module_of(f)), label };
        }
    }
    let module = if has("wsgi.py") {
        if text("wsgi.py").contains("application") { "wsgi:application" } else { "wsgi:app" }
    } else if has("app.py") || !has("main.py") {
        "app:app"
    } else {
        "main:app"
    };
    let label = if mentions_package(&deps, "flask") { "Flask" } else { "a WSGI app" };
    PythonServe { asgi: false, module: module.to_owned(), label }
}

/// Whether something answers HTTP on 127.0.0.1:`port` within ~20 s (any
/// status counts: a 404 from the app is the app).
async fn app_answers(port: i32) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return false;
    };
    for _ in 0..10 {
        if client.get(format!("http://127.0.0.1:{port}/")).send().await.is_ok() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    false
}

/// A user-given Python entry point: `module:object`, `module` (`:app`, or
/// `:application` for a `*.wsgi` module), optionally prefixed with the
/// server to use (`uvicorn main:app`, `gunicorn mysite.wsgi`).
fn parse_python_entry(raw: &str) -> Result<(Option<bool>, String), AppError> {
    let mut words = raw.split_whitespace();
    let first = words.next().unwrap_or_default();
    let (asgi, rest) = match first {
        "uvicorn" | "hypercorn" => (Some(true), words.next()),
        "gunicorn" => (Some(false), words.next()),
        _ => (None, Some(first)),
    };
    let module = rest.unwrap_or_default();
    // A file name ("app.py", "app/main.py:app") means its module
    // ("app", "app.main"): gunicorn takes a module, not a file.
    let (m, obj) = match module.split_once(':') {
        Some((m, o)) => (m, Some(o)),
        None => (module, None),
    };
    let m = m.strip_suffix(".py").unwrap_or(m).replace('/', ".");
    let normalized = match obj {
        Some(o) => format!("{m}:{o}"),
        None => m,
    };
    let module = normalized.as_str();
    if words.next().is_some() || module.is_empty() {
        return Err(AppError::Validation(
            "Python entry point must be 'module:object' (e.g. main:app or mysite.wsgi:application), \
             optionally after 'uvicorn' or 'gunicorn'"
                .to_owned(),
        ));
    }
    let module = if module.contains(':') {
        module.to_owned()
    } else if module == "wsgi" || module.ends_with(".wsgi") {
        format!("{module}:application")
    } else {
        format!("{module}:app")
    };
    if module.len() > 200
        || module.starts_with(['-', '.', ':'])
        || !module.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_'))
    {
        return Err(AppError::Validation(
            "entry_point must contain only letters, digits, '.', '_' and one ':'".to_owned(),
        ));
    }
    Ok((asgi, module))
}

/// Allocate a port for a new app (12000-12999 range, same as apps service).
const APP_PORT_START: i32 = 12000;
const APP_PORT_END: i32 = 12999;

pub(super) async fn reserve_app_port(
    db: &sqlx::PgPool,
    account_id: Uuid,
    domain_id: Uuid,
    name: &str,
    app_type: &str,
    entry_point: &str,
    requested_port: Option<i32>,
) -> Result<i32, AppError> {
    crate::services::apps::validate_app_name(name)?;
    // Every MCP app deploy (Node.js, Python, binary) reserves its port here,
    // under the domain's app lock: not on a domain sent to a local app.
    crate::services::local_proxy::refuse_if_set(db, domain_id).await?;
    match app_type {
        "nodejs" => crate::services::apps::validate_node_entry(entry_point)?,
        "binary" => crate::services::apps::validate_entry_point(entry_point)?,
        "python"
            if !entry_point.is_empty()
                && entry_point.len() <= 200
                && entry_point
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-')) => {}
        "python" => {
            return Err(AppError::Validation(
                "Python entry point contains unsafe characters".to_owned(),
            ));
        }
        _ => {
            return Err(AppError::Validation(
                "Unsupported application type".to_owned(),
            ));
        }
    }

    if let Some(port) = requested_port {
        if !(APP_PORT_START..=APP_PORT_END).contains(&port) {
            return Err(AppError::Validation(format!(
                "Application port must be between {APP_PORT_START} and {APP_PORT_END}"
            )));
        }
    }

    // Ports taken outside the app rows (a process the panel has no row
    // for): listening sockets and app units.
    let held = crate::services::apps::ports_held_outside_panel().await;
    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(4829371056)")
        .execute(&mut *tx)
        .await?;

    let account: Option<(String, Option<Uuid>)> =
        sqlx::query_as("SELECT status, plan_id FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(&mut *tx)
            .await?;
    let (status, plan_id) = account.ok_or(AppError::NotFound)?;
    if status != "active" {
        return Err(AppError::Forbidden);
    }

    let owns_domain: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM domains WHERE id = $1 AND account_id = $2)",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_one(&mut *tx)
    .await?;
    if !owns_domain {
        return Err(AppError::NotFound);
    }

    if let Some(plan_id) = plan_id {
        if let Some(plan) =
            sqlx::query_as::<_, crate::models::Plan>("SELECT * FROM plans WHERE id = $1")
                .bind(plan_id)
                .fetch_optional(&mut *tx)
                .await?
        {
            let allowed = match app_type {
                "nodejs" => plan.allow_nodejs,
                "python" => plan.allow_python,
                "binary" => plan.allow_binary_apps,
                _ => false,
            };
            if !allowed {
                return Err(AppError::Forbidden);
            }
        }
    }

    let existing: Option<(Uuid, Option<i32>, String)> = sqlx::query_as(
        "SELECT id, port, app_type FROM apps WHERE domain_id = $1 AND name = $2 AND status != 'deleted'",
    )
    .bind(domain_id)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some((_, _, existing_type)) = existing.as_ref() {
        if existing_type != app_type {
            return Err(AppError::Conflict(format!(
                "App '{name}' already exists with type '{existing_type}'"
            )));
        }
    } else {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM apps WHERE account_id = $1 AND status != 'deleted'",
        )
        .bind(account_id)
        .fetch_one(&mut *tx)
        .await?;
        if count >= 10 {
            return Err(AppError::Conflict(
                "Maximum of 10 apps per account reached".to_owned(),
            ));
        }
    }

    let used: Vec<(Option<i32>,)> = sqlx::query_as(
        // Never a port a site still proxies to.
        "SELECT port FROM apps WHERE port IS NOT NULL AND status != 'deleted' UNION SELECT w.port FROM web_proxy_sites w WHERE w.port IS NOT NULL",
    )
    .fetch_all(&mut *tx)
    .await?;

    let mut used_set: std::collections::HashSet<i32> =
        used.into_iter().filter_map(|(port,)| port).collect();
    if let Some((_, Some(existing_port), _)) = existing.as_ref() {
        used_set.remove(existing_port);
    }

    let own_port = existing.as_ref().and_then(|(_, p, _)| *p);
    let port = if let Some(port) = requested_port {
        if used_set.contains(&port) {
            return Err(AppError::Conflict(format!(
                "Application port {port} is already allocated"
            )));
        }
        // The app's own running process holds its own port: that is fine.
        if held.contains(&port) && own_port != Some(port) {
            return Err(AppError::Conflict(format!(
                "Application port {port} is in use by another process (see /var/lib/amira-solo/orphan-apps.txt)"
            )));
        }
        port
    } else if let Some((_, Some(existing_port), _)) = existing.as_ref() {
        *existing_port
    } else {
        (APP_PORT_START..=APP_PORT_END)
            .find(|port| !used_set.contains(port) && !held.contains(port))
            .ok_or_else(|| AppError::Conflict("no available app ports".to_owned()))?
    };

    if let Some((id, _, _)) = existing.as_ref() {
        sqlx::query(
            "UPDATE apps SET port = $1, entry_point = $2, status = 'stopped', updated_at = NOW() WHERE id = $3",
        )
        .bind(port)
        .bind(entry_point)
        .bind(*id)
        .execute(&mut *tx)
        .await?;
    } else {
        sqlx::query(
            r#"INSERT INTO apps
               (account_id, domain_id, name, app_type, entry_point, port, status, env_vars)
               VALUES ($1, $2, $3, $4, $5, $6, 'stopped', '{}')"#,
        )
        .bind(account_id)
        .bind(domain_id)
        .bind(name)
        .bind(app_type)
        .bind(entry_point)
        .bind(port)
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            if let sqlx::Error::Database(ref database_error) = error {
                if database_error.constraint() == Some("idx_apps_port_unique") {
                    return AppError::Conflict(
                        "Application port was allocated concurrently".to_owned(),
                    );
                }
                if database_error.constraint() == Some("idx_apps_domain_name_unique") {
                    return AppError::Conflict(format!("App '{name}' already exists"));
                }
            }
            AppError::Database(error)
        })?;
    }

    tx.commit().await?;
    Ok(port)
}

/// Set up Nginx reverse proxy for an app by creating/updating its proxy server block.
pub(super) async fn setup_nginx_proxy(paths: &PathsConfig, domain: &str, port: i32) -> Result<(), AppError> {
    crate::services::nginx::create_proxy_server_block(
        paths,
        domain,
        port as u16,
        None, // SSL cert — will be added later via configure_ssl if needed
        None, // SSL key
    )
    .await?;

    // Reload Nginx.
    let _ = crate::services::nginx::reload_nginx().await;

    Ok(())
}

// ── Tool implementations ──────────────────────────────────────────

pub async fn deploy_static(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let (docroot, sys_user, domain) = resolve_domain_context(domain_name, user, state).await?;

    // Optionally clean existing files.
    if args.get("clean").and_then(|v| v.as_bool()).unwrap_or(false) {
        clean_deploy_directory(&docroot, &sys_user).await?;
    }

    let mut file_count = 0u32;

    // Option 1: individual files.
    if let Some(files) = args.get("files").and_then(|v| v.as_object()) {
        file_count = write_files(files, &docroot, &sys_user).await?;
    }

    // Option 2: tar.gz archive.
    if let Some(archive_b64) = args.get("archive").and_then(|v| v.as_str()) {
        // Enforce archive size limit.
        if archive_b64.len() > MAX_ARCHIVE_SIZE {
            return Err(AppError::Validation(format!(
                "archive exceeds maximum size of {} MB",
                MAX_ARCHIVE_SIZE / (1024 * 1024)
            )));
        }

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(archive_b64.trim())
            .map_err(|e| AppError::BadRequest(format!("invalid base64 archive: {e}")))?;

        extract_archive_pub(bytes, &docroot, &sys_user).await?;

        file_count += 1;
    }

    if file_count == 0 {
        return Err(AppError::BadRequest(
            "provide either 'files' or 'archive' to deploy".to_owned(),
        ));
    }

    let ssl = domain.ssl_enabled.unwrap_or(false);
    let protocol = if ssl { "https" } else { "http" };
    let url = format!("{protocol}://{domain_name}/");

    Ok(ToolsCallResult::json(&json!({
        "status": "deployed",
        "domain": domain_name,
        "files_written": file_count,
        "document_root": docroot,
        "url": url,
    })))
}

pub async fn deploy_nodejs(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let (docroot, sys_user, domain) = resolve_domain_context(domain_name, user, state).await?;
    ensure_runtime_allowed(state, domain.account_id, "nodejs").await?;

    // Optionally clean existing files before deploy.
    if args.get("clean").and_then(|v| v.as_bool()).unwrap_or(false) {
        clean_deploy_directory(&docroot, &sys_user).await?;
    }

    let mut file_count = 0u32;

    // Option 1: individual files map.
    if let Some(files) = args.get("files").and_then(|v| v.as_object()) {
        file_count = write_files(files, &docroot, &sys_user).await?;
    }

    // Option 2: tar.gz archive (base64-encoded).
    // Supports large deployments that exceed the per-file inline size limit.
    if let Some(archive_b64) = args.get("archive").and_then(|v| v.as_str()) {
        if archive_b64.len() > MAX_ARCHIVE_SIZE {
            return Err(AppError::Validation(format!(
                "archive exceeds maximum size of {} MB",
                MAX_ARCHIVE_SIZE / (1024 * 1024)
            )));
        }

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(archive_b64.trim())
            .map_err(|e| AppError::BadRequest(format!("invalid base64 archive: {e}")))?;

        extract_archive_pub(bytes, &docroot, &sys_user).await?;

        file_count += 1;
    }

    if file_count == 0 {
        return Err(AppError::BadRequest(
            "provide either 'files' or 'archive' to deploy".to_owned(),
        ));
    }

    // Dependencies as the hosting user (devDependencies too: the build
    // step below usually needs them).
    let pkg: Option<Value> = user_reads(&sys_user, &format!("{docroot}/package.json"))
        .await
        .and_then(|t| serde_json::from_str(&t).ok());
    run_npm(&sys_user, &docroot, &["install", "--no-audit", "--no-fund"], "npm install").await?;

    // Frameworks like Next.js, Nuxt or NestJS must be built before `start`
    // works; skipping it left `next start` with nothing to serve.
    let mut build_log = None;
    if pkg.as_ref().and_then(|p| p.pointer("/scripts/build")).is_some() {
        build_log = Some(run_npm(&sys_user, &docroot, &["run", "build"], "npm run build").await?);
    }

    // Entry point: explicit, else what package.json declares (`node <file>`
    // start script or "main"), else `npm start` when there is a start script
    // (`next start`, `nuxt start`, `ts-node …`), else a common file name.
    let entry_point = match args.get("entry_point").and_then(|v| v.as_str()).map(str::trim) {
        Some(ep) if !ep.is_empty() => ep.to_owned(),
        _ => detect_node_entry_point(&docroot, &sys_user, pkg.as_ref()).await,
    };
    crate::services::apps::validate_node_entry(&entry_point).map_err(|_| {
        AppError::Validation(format!(
            "entry point '{entry_point}' is not valid: give a file in the project (e.g. server.js) or 'npm start'"
        ))
    })?;

    let default_app_name = domain_name.replace('.', "-");
    let app_name = args
        .get("app_name")
        .and_then(|v| v.as_str())
        .unwrap_or(&default_app_name)
        .to_owned();
    crate::services::apps::validate_app_name(&app_name)?;

    // Parse and validate env vars.
    let mut env_vars = Vec::new();
    if let Some(env_obj) = args.get("env_vars").and_then(|v| v.as_object()) {
        for (k, v) in env_obj {
            validate_env_var_name(k)?;
            env_vars.push((k.clone(), v.as_str().unwrap_or_default().to_owned()));
        }
    }

    // The domain's app lock until this deploy is done (a domain delete
    // waits, then stops this app).
    let _domain_lock = crate::services::apps::hold_domain_apps(&state.db, domain.id).await?;
    // Check if this app already exists (re-deploy scenario).
    // Reuse existing port and merge env vars instead of allocating fresh.
    let existing_app: Option<crate::models::app::App> = sqlx::query_as(
        "SELECT * FROM apps WHERE domain_id = $1 AND name = $2 AND status != 'deleted'",
    )
    .bind(domain.id)
    .bind(&app_name)
    .fetch_optional(&state.db)
    .await?;
    // A placeholder keeps the stored value.
    crate::mcp::secret_output::restore_pairs(&mut env_vars, existing_app.as_ref().and_then(|a| a.env_vars.as_ref()))?;

    let port = reserve_app_port(
        &state.db,
        domain.account_id,
        domain.id,
        &app_name,
        "nodejs",
        &entry_point,
        None,
    )
    .await?;

    // Merge env vars: keep existing from DB, override with new ones.
    let merged_env_vars = if let Some(ref app) = existing_app {
        let mut existing: Vec<(String, String)> = app
            .env_vars
            .as_ref()
            .map(crate::services::apps::env_pairs_of)
            .unwrap_or_default();

        for (key, value) in &env_vars {
            if let Some(pos) = existing.iter().position(|(k, _)| k == key) {
                existing[pos].1 = value.clone();
            } else {
                existing.push((key.clone(), value.clone()));
            }
        }
        existing
    } else {
        env_vars
    };

    // Stop existing PM2 process before restarting (prevents port conflict).
    if existing_app.is_some() {
        let _ = crate::services::pm2::delete(&sys_user, &app_name).await;
    }

    // Start with PM2.
    let pm2_result = crate::services::pm2::start(
        &sys_user,
        &app_name,
        &entry_point,
        &docroot,
        port,
        &merged_env_vars,
    )
    .await?;

    // Register/update the app in the database.
    let _app = sqlx::query_as::<_, crate::models::app::App>(
        r#"INSERT INTO apps (account_id, domain_id, name, app_type, entry_point, port, status, env_vars, runner, process_name)
           VALUES ($1, $2, $3, 'nodejs', $4, $5, 'running', $6, 'pm2', $3)
           ON CONFLICT (domain_id, name) WHERE status != 'deleted' DO UPDATE SET
             runner = 'pm2',
             process_name = EXCLUDED.process_name,
             entry_point = EXCLUDED.entry_point,
             port = EXCLUDED.port,
             status = 'running',
             env_vars = EXCLUDED.env_vars,
             updated_at = NOW()
           RETURNING *"#,
    )
    .bind(domain.account_id)
    .bind(domain.id)
    .bind(&app_name)
    .bind(&entry_point)
    .bind(port)
    // An object, as the panel stores it (redacted in MCP answers, read at a Start).
    .bind(crate::services::apps::env_object(&merged_env_vars))
    .fetch_one(&state.db)
    .await;
    if let Err(e) = _app {
        // Started but not recorded: the PM2
        // process goes, so no port stays taken by an app the panel does not know.
        let gone = crate::services::pm2::delete_app_processes(&sys_user, &[app_name.clone()], Some(port)).await;
        tracing::warn!(app = %app_name, ?gone, error = %e, "app started but not recorded: stopped again");
        return Err(e.into());
    }

    // Saved: the account's PM2 service brings the app back after a reboot.
    if let Err(e) = crate::services::apps::save_pm2_list(&state.db, &sys_user).await {
        tracing::warn!(user = %sys_user, error = %e, "could not save the PM2 process list; the app will not start at boot");
    }

    // Configure Nginx reverse proxy for this app.
    if let Err(e) = setup_nginx_proxy(&state.config.paths, domain_name, port).await {
        tracing::warn!(error = %e, "failed to configure Nginx proxy (non-fatal)");
    }

    let ssl = domain.ssl_enabled.unwrap_or(false);
    let protocol = if ssl { "https" } else { "http" };

    Ok(ToolsCallResult::json(&json!({
        "status": "deployed",
        "domain": domain_name,
        "app_name": app_name,
        "port": port,
        "entry_point": entry_point,
        "files_written": file_count,
        "url": format!("{protocol}://{domain_name}/"),
        "build_log": build_log,
        "pm2_output": crate::services::pm2::clean_output(&pm2_result),
    })))
}

pub async fn deploy_python(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let (docroot, sys_user, domain) = resolve_domain_context(domain_name, user, state).await?;
    ensure_runtime_allowed(state, domain.account_id, "python").await?;

    if args.get("clean").and_then(|v| v.as_bool()).unwrap_or(false) {
        clean_deploy_directory(&docroot, &sys_user).await?;
    }

    // Code: a files map and/or a base64 tar.gz archive — like deploy_nodejs.
    // The Deploy page (ZIP/folder upload) sends an archive.
    let file_count = write_code_args(&args, &docroot, &sys_user).await?;

    // How to serve it: FastAPI/Starlette need an ASGI server (uvicorn),
    // Django its project's wsgi module; always starting gunicorn on app:app
    // crash-looped both. An explicit entry point / framework still wins.
    let project = read_python_project(&docroot, &sys_user).await;
    let detected = detect_python_app(&project.paths, &project.contents);
    let explicit = match args.get("entry_point").and_then(|v| v.as_str()).map(str::trim) {
        Some(ep) if !ep.is_empty() => Some(parse_python_entry(ep)?),
        _ => None,
    };
    let framework = match args.get("framework").and_then(|v| v.as_str()) {
        Some(f @ ("wsgi" | "asgi")) => f,
        Some(_) => return Err(AppError::Validation("framework must be 'wsgi' or 'asgi'".to_owned())),
        None => match explicit.as_ref().and_then(|e| e.0) {
            Some(true) => "asgi",
            Some(false) => "wsgi",
            None if detected.asgi => "asgi",
            None => "wsgi",
        },
    };
    let entry_point = explicit.map(|e| e.1).unwrap_or_else(|| detected.module.clone());

    // Dependencies go into a virtualenv per site, outside the web root:
    // Ubuntu 24.04's Python refuses `pip install --user`
    // (externally-managed-environment), so every app with a
    // requirements.txt failed to deploy. The app server runs from the venv
    // too, so it sees the app's packages.
    let venv = format!("{}/{sys_user}/.venvs/{domain_name}", state.config.paths.home_base);
    let req_path = format!("{docroot}/requirements.txt");
    let has_requirements = project.paths.iter().any(|p| p == "requirements.txt");
    let server_pkg = if framework == "asgi" { "uvicorn" } else { "gunicorn" };
    python_venv_install(&sys_user, &venv, has_requirements.then_some(req_path.as_str()), server_pkg).await?;

    let default_app_name = domain_name.replace('.', "-");
    let app_name = args
        .get("app_name")
        .and_then(|v| v.as_str())
        .unwrap_or(&default_app_name)
        .to_owned();
    crate::services::apps::validate_app_name(&app_name)?;

    // The domain's app lock until this deploy is done (a domain delete
    // waits, then stops this app).
    let _domain_lock = crate::services::apps::hold_domain_apps(&state.db, domain.id).await?;
    // Check if this app already exists (re-deploy scenario).
    let existing_app: Option<crate::models::app::App> = sqlx::query_as(
        "SELECT * FROM apps WHERE domain_id = $1 AND name = $2 AND status != 'deleted'",
    )
    .bind(domain.id)
    .bind(&app_name)
    .fetch_optional(&state.db)
    .await?;

    let port = reserve_app_port(
        &state.db,
        domain.account_id,
        domain.id,
        &app_name,
        "python",
        &entry_point,
        None,
    )
    .await?;

    // Build and validate env vars, merging with existing on re-deploy.
    let mut env_pairs = Vec::new();
    if let Some(env_obj) = args.get("env_vars").and_then(|v| v.as_object()) {
        for (k, v) in env_obj {
            validate_env_var_name(k)?;
            env_pairs.push((k.clone(), v.as_str().unwrap_or_default().to_owned()));
        }
    }
    // A placeholder keeps the stored value.
    crate::mcp::secret_output::restore_pairs(&mut env_pairs, existing_app.as_ref().and_then(|a| a.env_vars.as_ref()))?;

    let env_pairs = if let Some(ref app) = existing_app {
        let mut existing: Vec<(String, String)> = app
            .env_vars
            .as_ref()
            .map(crate::services::apps::env_pairs_of)
            .unwrap_or_default();
        for (key, value) in &env_pairs {
            if let Some(pos) = existing.iter().position(|(k, _)| k == key) {
                existing[pos].1 = value.clone();
            } else {
                existing.push((key.clone(), value.clone()));
            }
        }
        existing
    } else {
        env_pairs
    };

    // Stop existing PM2 process before restarting (prevents port conflict).
    if existing_app.is_some() {
        let _ = crate::services::pm2::delete(&sys_user, &app_name).await;
    }

    // Build the startup command (the app server from the site's venv).
    let (server_bin, server_args) = match framework {
        "asgi" => (
            format!("{venv}/bin/uvicorn"),
            format!("{entry_point} --host 127.0.0.1 --port {port}"),
        ),
        _ => (
            format!("{venv}/bin/gunicorn"),
            format!("{entry_point} -b 127.0.0.1:{port}"),
        ),
    };

    // Create ecosystem.config.cjs for PM2 to manage the Python process.
    // Use serde_json for safe value escaping to prevent JS injection.
    let mut env_map = serde_json::Map::new();
    env_map.insert("PORT".to_string(), serde_json::json!(port.to_string()));
    for (k, v) in &env_pairs {
        // Skip user-supplied PORT — the panel-allocated port must always win
        if !k.eq_ignore_ascii_case("PORT") {
            env_map.insert(k.clone(), serde_json::json!(v));
        }
    }

    let app_obj = serde_json::json!({
        "name": app_name,
        "script": server_bin,
        "args": server_args,
        "cwd": docroot,
        "interpreter": "none",
        "env": env_map,
    });

    let ecosystem = format!(
        "module.exports = {{ apps: [{}] }};",
        serde_json::to_string_pretty(&app_obj).unwrap_or_default()
    );

    // The file holds the app's environment (secrets): written as the tenant,
    // 0600, in ~/.amira-pm2 (not the web root), never staged in /tmp (it
    // was, world-readable, and the docroot copy was left 0644).
    let eco_path = crate::services::pm2::write_ecosystem(&sys_user, &app_name, &docroot, &ecosystem).await?;

    // Start via PM2, its daemon in the account's own service (not the panel's).
    if let Err(e) = crate::services::pm2::ensure_daemon_in_unit(&sys_user).await {
        tracing::warn!(user = %sys_user, error = %e, "PM2 could not be moved into its own service; apps of this account stop when the panel restarts");
    }
    let pm2_out = crate::sudo::Sudo::new()
        .args(["-u", &sys_user, "/usr/local/bin/pm2", "start", &eco_path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("pm2 start failed: {e}")))?;
    if !pm2_out.status.success() {
        return Err(AppError::BadRequest(format!(
            "pm2 start failed: {}",
            crate::services::pm2::clean_output(&format!(
                "{}\n{}",
                String::from_utf8_lossy(&pm2_out.stdout),
                String::from_utf8_lossy(&pm2_out.stderr)
            ))
        )));
    }

    // Register in DB.
    let _app = sqlx::query_as::<_, crate::models::app::App>(
        r#"INSERT INTO apps (account_id, domain_id, name, app_type, entry_point, port, status, env_vars, runner, process_name)
           VALUES ($1, $2, $3, 'python', $4, $5, 'running', $6, 'pm2', $3)
           ON CONFLICT (domain_id, name) WHERE status != 'deleted' DO UPDATE SET
             runner = 'pm2',
             process_name = EXCLUDED.process_name,
             entry_point = EXCLUDED.entry_point,
             port = EXCLUDED.port,
             status = 'running',
             env_vars = EXCLUDED.env_vars,
             updated_at = NOW()
           RETURNING *"#,
    )
    .bind(domain.account_id)
    .bind(domain.id)
    .bind(&app_name)
    .bind(&entry_point)
    .bind(port)
    // An object, as the panel stores it (redacted in MCP answers, read at a Start).
    .bind(crate::services::apps::env_object(&env_pairs))
    .fetch_one(&state.db)
    .await;
    if let Err(e) = _app {
        // Started but not recorded: the PM2
        // process goes, so no port stays taken by an app the panel does not know.
        let gone = crate::services::pm2::delete_app_processes(&sys_user, &[app_name.clone()], Some(port)).await;
        tracing::warn!(app = %app_name, ?gone, error = %e, "app started but not recorded: stopped again");
        return Err(e.into());
    }

    // Saved: the account's PM2 service brings the app back after a reboot.
    if let Err(e) = crate::services::apps::save_pm2_list(&state.db, &sys_user).await {
        tracing::warn!(user = %sys_user, error = %e, "could not save the PM2 process list; the app will not start at boot");
    }

    // Configure Nginx reverse proxy.
    if let Err(e) = setup_nginx_proxy(&state.config.paths, domain_name, port).await {
        tracing::warn!(error = %e, "failed to configure Nginx proxy (non-fatal)");
    }

    let ssl = domain.ssl_enabled.unwrap_or(false);
    let protocol = if ssl { "https" } else { "http" };

    let mut notes: Vec<String> = vec![format!(
        "Running {} with {} ({entry_point}).",
        detected.label,
        if framework == "asgi" { "uvicorn" } else { "gunicorn" }
    )];
    if detected.label == "Django" {
        notes.push(format!(
            "Django: add {domain_name} to ALLOWED_HOSTS, and serve static files with WhiteNoise (collectstatic is not run on deploy)."
        ));
    }
    if !has_requirements && project.paths.iter().any(|p| p == "pyproject.toml") {
        notes.push("Only requirements.txt is installed automatically; export your pyproject dependencies to requirements.txt.".to_owned());
    }

    // "deployed" only when the app answers on its port; otherwise say so
    // with the app's last log lines.
    if !app_answers(port).await {
        let logs = crate::services::pm2::logs(&sys_user, &app_name, 30).await.unwrap_or_default();
        return Ok(ToolsCallResult::json(&json!({
            "status": "not_responding",
            "domain": domain_name,
            "app_name": app_name,
            "entry_point": entry_point,
            "port": port,
            "message": format!("The app was started but does not answer on port {port}; see the log below."),
            // The app's own log lines (clean_output keeps only [PM2] lines).
            "log": logs.lines().rev().take(40).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n"),
            "notes": notes,
        })));
    }

    Ok(ToolsCallResult::json(&json!({
        "status": "deployed",
        "domain": domain_name,
        "app_name": app_name,
        "framework": framework,
        "entry_point": entry_point,
        "port": port,
        "files_written": file_count,
        "url": format!("{protocol}://{domain_name}/"),
        "notes": notes,
    })))
}
pub async fn deploy_php(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    // The domain is checked first: nothing of the caller's archive is
    // unpacked for a domain the caller does not own.
    let (docroot, sys_user, domain) = resolve_domain_context(domain_name, user, state).await?;

    // Without a framework: the user's own code. With composer.json (or a
    // package) it is a Composer project, otherwise a plain PHP site, which
    // only needs its files in the web root (nginx hands .php to PHP-FPM).
    let framework = match args.get("framework").and_then(|v| v.as_str()) {
        Some(f) => f,
        None if args.get("package").is_some() => "composer",
        None => {
            let in_files = args
                .get("files")
                .and_then(|v| v.as_object())
                .is_some_and(|f| f.contains_key("composer.json"));
            // Off the async workers: a large archive takes a while.
            let in_archive = match args.get("archive").and_then(|v| v.as_str()) {
                Some(a) => {
                    let a = a.to_owned();
                    tokio::task::spawn_blocking(move || archive_has_file(&a, "composer.json"))
                        .await
                        .map_err(|e| AppError::Internal(format!("archive check: {e}")))??
                }
                None => false,
            };
            if in_files || in_archive { "composer" } else { "plain" }
        }
    };

    // Validate framework value
    if !matches!(framework, "laravel" | "drupal" | "composer" | "plain") {
        return Err(AppError::Validation(
            "framework must be 'plain', 'composer', 'laravel' or 'drupal'".to_owned(),
        ));
    }

    let ssl = domain.ssl_enabled.unwrap_or(false);
    let protocol = if ssl { "https" } else { "http" };

    match framework {
        "plain" => {
            if args.get("clean").and_then(|v| v.as_bool()).unwrap_or(false) {
                clean_deploy_directory(&docroot, &sys_user).await?;
            }
            let file_count = write_code_args(&args, &docroot, &sys_user).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "deployed",
                "framework": "plain",
                "files_written": file_count,
                "document_root": docroot,
                "url": format!("{protocol}://{domain_name}/"),
            })))
        }
        "laravel" => {
            let mysql_config = state
                .config
                .mysql
                .as_ref()
                .ok_or_else(|| AppError::Internal("MySQL config not available".to_owned()))?;

            // Solo's install_laravel does not take templates.
            let install = crate::services::laravel::install_laravel(
                &state.db,
                domain.account_id,
                domain.id,
                mysql_config,
                &state.config.paths,
            )
            .await?;

            Ok(ToolsCallResult::json(&json!({
                "status": "deployed",
                "framework": "laravel",
                "version": install.version,
                "database": install.db_name,
                "url": format!("{protocol}://{domain_name}"),
            })))
        }
        "drupal" => {
            let mysql_config = state
                .config
                .mysql
                .as_ref()
                .ok_or_else(|| AppError::Internal("MySQL config not available".to_owned()))?;

            // Solo's install_drupal does not take templates.
            let install = crate::services::drupal::install_drupal(
                &state.db,
                domain.account_id,
                domain.id,
                mysql_config,
                &state.config.paths,
            )
            .await?;

            Ok(ToolsCallResult::json(&json!({
                "status": "deployed",
                "framework": "drupal",
                "version": install.version,
                "database": install.db_name,
                "url": format!("{protocol}://{domain_name}"),
                "next_step": "Visit the URL to complete the Drupal setup wizard",
            })))
        }
        "composer" => {
            // Check for existing framework installs on this domain
            let wp_existing: (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM wordpress_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
            )
            .bind(domain.id)
            .fetch_one(&state.db)
            .await?;
            if wp_existing.0 > 0 {
                return Err(AppError::Conflict(
                    "A WordPress installation is active on this domain. Remove it first."
                        .to_owned(),
                ));
            }
            let lv_existing: (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM laravel_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
            )
            .bind(domain.id)
            .fetch_one(&state.db)
            .await?;
            if lv_existing.0 > 0 {
                return Err(AppError::Conflict(
                    "A Laravel installation is active on this domain. Remove it first.".to_owned(),
                ));
            }
            let dr_existing: (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM drupal_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
            )
            .bind(domain.id)
            .fetch_one(&state.db)
            .await?;
            if dr_existing.0 > 0 {
                return Err(AppError::Conflict(
                    "A Drupal installation is active on this domain. Remove it first.".to_owned(),
                ));
            }
            let ps_existing: (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM prestashop_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
            )
            .bind(domain.id)
            .fetch_one(&state.db)
            .await?;
            if ps_existing.0 > 0 {
                return Err(AppError::Conflict(
                    "A PrestaShop installation is active on this domain. Remove it first."
                        .to_owned(),
                ));
            }
            let bg_existing: (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM bagisto_installs WHERE domain_id = $1 AND path = '/' AND status = 'active'",
            )
            .bind(domain.id)
            .fetch_one(&state.db)
            .await?;
            if bg_existing.0 > 0 {
                return Err(AppError::Conflict(
                    "A Bagisto installation is active on this domain. Remove it first.".to_owned(),
                ));
            }

            let account =
                crate::services::accounts::get_account(&state.db, domain.account_id).await?;
            let home_dir = account
                .home_directory
                .as_deref()
                .ok_or_else(|| AppError::Internal("Account has no home directory".to_owned()))?;

            let mut file_count = 0u32;
            let package = args.get("package").and_then(|v| v.as_str());

            if let Some(pkg) = package {
                validate_composer_package(pkg)?;

                crate::services::composer::create_project(&sys_user, &docroot, pkg, &home_dir)
                    .await?;
            } else if args.get("files").is_some() || args.get("archive").is_some() {
                // Files map or archive (the Deploy page uploads an archive).
                if args.get("clean").and_then(|v| v.as_bool()).unwrap_or(false) {
                    clean_deploy_directory(&docroot, &sys_user).await?;
                }
                file_count = write_code_args(&args, &docroot, &sys_user).await?;

                let has_composer = crate::sudo::Sudo::new()
                    .args(["-u", &sys_user, "--", "/usr/bin/test", "-f", &format!("{docroot}/composer.json")])
                    .status()
                    .await
                    .is_ok_and(|s| s.success());
                if has_composer {
                    crate::services::composer::install_deps(&sys_user, &docroot, &home_dir).await?;
                }
            } else {
                return Err(AppError::BadRequest(
                    "composer mode requires 'package', 'files' or 'archive'".to_owned(),
                ));
            }

            // Validate and quote values before writing the dotenv file as the tenant.
            if let Some(env_obj) = args.get("env_vars").and_then(|v| v.as_object()) {
                // The .env file is written new: nothing stored to keep, so a
                // placeholder is refused.
                crate::mcp::secret_output::restore_placeholders(&mut env_obj.clone(), None)?;
                let mut env_lines = Vec::new();
                for (k, v) in env_obj {
                    validate_env_var_name(k)?;
                    let val = v.as_str().ok_or_else(|| {
                        AppError::Validation(format!(
                            "environment value for '{k}' must be a string"
                        ))
                    })?;
                    env_lines.push(format_dotenv_line(k, val)?);
                }
                let env_content = env_lines.join("\n");
                let mut env_file = serde_json::Map::new();
                env_file.insert(".env".to_owned(), Value::String(env_content));
                write_files(&env_file, &docroot, &sys_user).await?;

                let env_dest = format!("{docroot}/.env");
                let chmod = crate::sudo::Sudo::new()
                    .args(["-u", &sys_user, "--", "chmod", "0600", "--", &env_dest])
                    .output()
                    .await
                    .map_err(|e| AppError::SystemCommand(format!("chmod .env failed: {e}")))?;
                if !chmod.status.success() {
                    return Err(AppError::SystemCommand(
                        "Failed to secure .env permissions".to_owned(),
                    ));
                }
            }

            // Auto-detect docroot subdirectory (public/ or web/)
            let php_version = args
                .get("php_version")
                .and_then(|v| v.as_str())
                .unwrap_or(domain.php_version.as_deref().unwrap_or("8.3"));
            validate_deploy_php_version(php_version)?;

            let mut actual_docroot = docroot.clone();
            for subdir in &["public", "web"] {
                let check_path = format!("{docroot}/{subdir}");
                let exists = crate::sudo::Sudo::new()
                    .args(["test", "-d", &check_path])
                    .status()
                    .await
                    .map(|s| s.success())
                    .unwrap_or(false);
                if exists {
                    actual_docroot = check_path;
                    sqlx::query(
                        "UPDATE domains SET document_root = $1, updated_at = NOW() WHERE id = $2",
                    )
                    .bind(&actual_docroot)
                    .bind(domain.id)
                    .execute(&state.db)
                    .await?;

                    // Regenerate Nginx server block with updated docroot.
                    if let Err(e) = crate::services::nginx::regenerate_server_block(
                        &state.config.paths,
                        &domain.domain,
                        &sys_user,
                        php_version,
                        Some(&actual_docroot),
                        None, // SSL cert — preserve existing
                        None, // SSL key — preserve existing
                        None,
                    )
                    .await
                    {
                        tracing::warn!(error = %e, "Failed to regenerate Nginx server block for composer deploy");
                    }
                    let _ = crate::services::nginx::reload_nginx().await;
                    break;
                }
            }

            Ok(ToolsCallResult::json(&json!({
                "status": "deployed",
                "framework": "composer",
                "package": package,
                "files_written": file_count,
                "document_root": actual_docroot,
                "url": format!("{protocol}://{domain_name}/"),
            })))
        }
        _ => Err(AppError::Validation(
            "framework must be 'plain', 'composer', 'laravel' or 'drupal'".to_owned(),
        )),
    }
}

pub async fn deploy_docker(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    // In a task of its own, as deploy_compose: the
    // build slot, the permit and the clean-up live until the build ended.
    let (user, state) = (user.clone(), state.clone());
    tokio::spawn(async move { deploy_docker_run(args, &user, &state).await })
        .await
        .map_err(|e| AppError::Internal(format!("the Docker deploy task failed: {e}")))?
}

async fn deploy_docker_run(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let (_docroot, sys_user, _domain) = resolve_domain_context(domain_name, user, state).await?;
    ensure_runtime_allowed(state, _domain.account_id, "docker").await?;
    // The plan's Docker check and limits, as the REST create.
    let mut limits = crate::services::docker::docker_plan_limits(&state.db, _domain.account_id).await?;
    // A website goes to one app: not to a container while it is sent to a
    // local app. The domain's app lock is taken after the build or pull
    // (no database connection is held across
    // them) and kept until the proxy is written.

    let raw_container_name = args
        .get("container_name")
        .and_then(|v| v.as_str())
        .unwrap_or(domain_name);
    let container_name = sanitize_container_name(raw_container_name)?;

    // The Docker-side name MUST be built with the same helper the panel's own
    // create path uses (`services::docker::docker_container_name`), because
    // every lifecycle tool — mcp::tools::docker stop/start/restart/rm, the
    // dashboard, tasks::docker_mount_guard — looks the container up in
    // `docker_containers` by its logical name and then derives the Docker name
    // as `amira_{name}_{8 hex of account id}`. Naming the container after the
    // logical name here produced containers that were registered in the DB but
    // could never be stopped, restarted or removed again. It also keeps the
    // name inside the `amira_*` prefix every docker sudoers rule is anchored on.
    let docker_name = crate::services::docker::docker_container_name(&container_name, _domain.account_id);

    let container_port_num: i32 = args
        .get("port")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(80) as i32;

    // Validate port range.
    if container_port_num < 1 || container_port_num > 65535 {
        return Err(AppError::Validation("port must be 1-65535".to_owned()));
    }

    // Environment variables — validate keys and build -e flags.
    let mut env_flags = Vec::new();
    if let Some(env_obj) = args.get("env_vars").and_then(|v| v.as_object()) {
        // The panel stores no env for these containers: a placeholder has
        // nothing to keep and is refused.
        crate::mcp::secret_output::restore_placeholders(&mut env_obj.clone(), None)?;
        for (k, v) in env_obj {
            validate_env_var_name(k)?;
            env_flags.push("-e".to_owned());
            env_flags.push(format!("{}={}", k, v.as_str().unwrap_or_default()));
        }
    }

    // Check if user provides Dockerfile or image.
    if let Some(dockerfile_content) = args.get("dockerfile").and_then(|v| v.as_str()) {
        // One build per account, then a server-wide permit.
        let _slot = crate::services::docker::begin_account_build(_domain.account_id)?;
        // Acquire Docker build semaphore to limit concurrent builds.
        let _permit = state
            .docker_build_semaphore
            .acquire()
            .await
            .map_err(|_| AppError::Internal("Docker build semaphore closed".to_owned()))?;

        // Build from Dockerfile. The build folder is the panel's own (0700,
        // created fresh: it fails when anything is already there) and goes
        // away on every exit path. The extra files used to be written as the
        // site user into it ("tee: Permission denied") and the folder stayed.
        let build = McpBuildDir::create()?;
        let build_dir = build.path().to_owned();

        tokio::fs::write(format!("{build_dir}/Dockerfile"), dockerfile_content)
            .await
            .map_err(|e| AppError::Io(format!("write Dockerfile: {e}")))?;

        // Write additional files if provided (as the panel, into its folder).
        if let Some(files) = args.get("files").and_then(|v| v.as_object()) {
            write_build_files(files, &build_dir).await?;
        }

        // Build image.
        let image_tag = format!(
            "amira-mcp-{}-{container_name}:latest",
            &_domain.account_id.to_string()[..8]
        );
        // A deadline as root (timeout(1); the panel cannot signal root) and
        // one of the panel's own a little above it.
        let build_out = tokio::time::timeout(
            std::time::Duration::from_secs(630),
            crate::sudo::Sudo::new()
                .args(["timeout", "-k", "10", "600", crate::services::docker::DOCKER_GUARD])
                .args(["build", &format!("--account={}", _domain.account_id), "--network=default", "-t", &image_tag, &build_dir])
                .output(),
        )
        .await
        .map_err(|_| AppError::SystemCommand("docker build timed out (10 minutes)".to_owned()))?
        .map_err(|e| AppError::SystemCommand(format!("docker build: {e}")))?;
        if matches!(build_out.status.code(), Some(124 | 137)) {
            drop(build);
            return Err(AppError::SystemCommand("docker build timed out (10 minutes)".to_owned()));
        }

        drop(build);

        if !build_out.status.success() {
            return Err(AppError::SystemCommand(format!(
                "docker build failed: {}",
                crate::services::docker::build_failure_text(&String::from_utf8_lossy(&build_out.stdout), &String::from_utf8_lossy(&build_out.stderr))
            )));
        }

        let _claim = crate::services::local_proxy::claim_for_proxy(&state.db, _domain.id).await?;
        // Allocate host port.
        let host_port =
            allocate_docker_port(&state.db, _domain.account_id, _domain.id, &container_name, container_port_num, &mut limits).await?;

        // A redeploy replaces the previous container of the same name instead
        // of failing with Docker's "name already in use".
        remove_existing_container(&docker_name).await;

        // Run container.
        let mut run_args = vec![
            "run".to_owned(),
            "-d".to_owned(),
            "--name".to_owned(),
            docker_name.clone(),
            "-p".to_owned(),
            format!("127.0.0.1:{host_port}:{container_port_num}"),
            "--restart".to_owned(),
            "unless-stopped".to_owned(),
            // No `--user` here: the tenant's own Dockerfile `USER` directive
            // governs this image, and the container gets no bind mounts.
            "--security-opt=no-new-privileges".to_owned(),
            "--cap-drop=ALL".to_owned(),
            "--pids-limit=512".to_owned(),
        ];
        run_args.extend(crate::services::docker::limit_args(limits.memory_mb, limits.cpu_pct));
        run_args.extend(env_flags);
        run_args.push(image_tag);

        crate::services::accounts::ensure_active(&state.db, _domain.account_id).await?;
        let run_out = crate::services::docker::run_container_spec(
            crate::services::docker::SpecMode::Dockerfile,
            &sys_user,
            &run_args,
        )
        .await?;

        if !run_out.status.success() {
            return Err(AppError::SystemCommand(format!(
                "docker run failed: {}",
                String::from_utf8_lossy(&run_out.stderr)
            )));
        }

        let container_id = String::from_utf8_lossy(&run_out.stdout).trim().to_owned();
        let started = verify_container_started(&docker_name, host_port).await;
        if let StartCheck::Crashed { logs } = &started {
            release_failed_container(&state.db, _domain.account_id, &container_name, &docker_name).await;
            return Err(AppError::SystemCommand(crash_message(&docker_name, logs)));
        }

        // Complete the database reservation now that Docker is running.
        register_container(
            &state.db,
            _domain.id,
            _domain.account_id,
            &container_name,
            "custom-dockerfile",
            "latest",
            host_port,
            container_port_num,
        )
        .await?;
        store_container_id(&state.db, _domain.account_id, &container_name, &container_id).await?;

        // Configure Nginx reverse proxy.
        if let Err(e) = setup_nginx_proxy(&state.config.paths, domain_name, host_port).await {
            tracing::warn!(error = %e, "Nginx proxy config failed (non-fatal)");
        }

        let mut out = json!({
            "status": "deployed",
            "domain": domain_name,
            "container_name": container_name,
            "docker_name": docker_name,
            "container_id": container_id,
            "host_port": host_port,
            "container_port": container_port_num,
        });
        started.annotate(&mut out, container_port_num);
        return Ok(ToolsCallResult::json(&out));
    }

    // Deploy from image.
    let image = args
        .get("image")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("provide either 'image' or 'dockerfile'".to_owned()))?;

    validate_image_ref(image)?;

    // Pull image.
    // The helper's pull has a 30-minute deadline; the panel's own is a
    // little above it.
    let pull_out = tokio::time::timeout(
        std::time::Duration::from_secs(1830),
        crate::sudo::Sudo::new().arg(crate::services::docker::DOCKER_GUARD).args(["pull", image]).output(),
    )
    .await
    .map_err(|_| AppError::SystemCommand("docker pull timed out (30 minutes)".to_owned()))?
    .map_err(|e| AppError::SystemCommand(format!("docker pull: {e}")))?;

    if !pull_out.status.success() {
        return Err(AppError::SystemCommand(format!(
            "docker pull failed: {}",
            String::from_utf8_lossy(&pull_out.stderr)
        )));
    }

    let _claim = crate::services::local_proxy::claim_for_proxy(&state.db, _domain.id).await?;
    let host_port =
        allocate_docker_port(&state.db, _domain.account_id, _domain.id, &container_name, container_port_num, &mut limits).await?;

    // Pin the container to the tenant's uid. `--cap-drop=ALL` does not stop
    // owner-based DAC, so an image-based container left at uid 0 writes
    // root-owned files anywhere it is later given access to.
    //
    // `run_as_root` is the opt-in escape hatch for images that need root at
    // startup. It is only safe here because this path never attaches a bind
    // mount: the container gets no host path to write through.
    // Default: the image's own user — official images (nginx, mysql,
    // postgres, redis) start as root and drop to their service account, which
    // a `--user` pin breaks (the container crash-loops). This path never
    // attaches a bind mount, so root inside the container gets no host path to
    // write through, and it keeps --cap-drop=ALL (+ the minimal startup set),
    // no-new-privileges and the pids limit. `pin_uid` opts into the tenant uid.
    let pin_uid = args
        .get("pin_uid")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let run_as_root = !pin_uid;

    let mut run_args = vec![
        "run".to_owned(),
        "-d".to_owned(),
        "--name".to_owned(),
        docker_name.clone(),
        "-p".to_owned(),
        format!("127.0.0.1:{host_port}:{container_port_num}"),
        "--restart".to_owned(),
        "unless-stopped".to_owned(),
    ];
    if run_as_root {
        run_args.extend(
            DOCKER_ROOT_CAPS
                .iter()
                .map(|cap| format!("--cap-add={cap}")),
        );
    } else {
        let (uid, gid) = crate::services::docker::tenant_uid_gid(&sys_user).await?;
        run_args.push(format!("--user={uid}:{gid}"));
    }
    run_args.extend([
        "--security-opt=no-new-privileges".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--pids-limit=512".to_owned(),
    ]);
    run_args.extend(crate::services::docker::limit_args(limits.memory_mb, limits.cpu_pct));
    run_args.extend(env_flags);
    run_args.push(image.to_owned());

    let spec_mode = if run_as_root {
        crate::services::docker::SpecMode::Root
    } else {
        crate::services::docker::SpecMode::Pinned
    };
    // The account is still active, right before anything runs.
    crate::services::accounts::ensure_active(&state.db, _domain.account_id).await?;
    // A redeploy replaces the previous container of the same name.
    remove_existing_container(&docker_name).await;
    let run_out =
        crate::services::docker::run_container_spec(spec_mode, &sys_user, &run_args).await?;

    if !run_out.status.success() {
        return Err(AppError::SystemCommand(format!(
            "docker run failed: {}",
            String::from_utf8_lossy(&run_out.stderr)
        )));
    }

    let container_id = String::from_utf8_lossy(&run_out.stdout).trim().to_owned();
    let started = verify_container_started(&docker_name, host_port).await;
    if let StartCheck::Crashed { logs } = &started {
        release_failed_container(&state.db, _domain.account_id, &container_name, &docker_name).await;
        let mut msg = crash_message(&docker_name, logs);
        if pin_uid {
            msg.push_str("\n(pin_uid=true runs the image as your uid; images that need root at startup fail that way — deploy again without pin_uid)");
        }
        return Err(AppError::SystemCommand(msg));
    }

    // Parse image:tag.
    let (img_name, img_tag) = if let Some((n, t)) = image.rsplit_once(':') {
        (n.to_owned(), t.to_owned())
    } else {
        (image.to_owned(), "latest".to_owned())
    };

    register_container(
        &state.db,
        _domain.id,
        _domain.account_id,
        &container_name,
        &img_name,
        &img_tag,
        host_port,
        container_port_num,
    )
    .await?;
    store_container_id(&state.db, _domain.account_id, &container_name, &container_id).await?;

    if let Err(e) = setup_nginx_proxy(&state.config.paths, domain_name, host_port).await {
        tracing::warn!(error = %e, "Nginx proxy config failed (non-fatal)");
    }

    let mut out = json!({
        "status": "deployed",
        "domain": domain_name,
        "container_name": container_name,
        "docker_name": docker_name,
        "container_id": container_id,
        "image": image,
        "host_port": host_port,
        "container_port": container_port_num,
        "user": if pin_uid { "account uid" } else { "image default" },
    });
    started.annotate(&mut out, container_port_num);
    Ok(ToolsCallResult::json(&out))
}

/// `docker rm -f` a previous container with this Docker name (redeploy).
/// Missing containers are fine.
async fn remove_existing_container(docker_name: &str) {
    if !docker_name.starts_with("amira_") {
        return;
    }
    let _ = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "rm", "-f", docker_name])
        .output()
        .await;
}

/// Outcome of the post-start check.
#[derive(Debug)]
enum StartCheck {
    /// Running and the port answered.
    Answering,
    /// Running, but the port did not answer within the wait.
    Running { logs: String },
    /// Exited or restarting.
    Crashed { logs: String },
}

impl StartCheck {
    fn annotate(&self, out: &mut Value, container_port: i32) {
        match self {
            Self::Answering => out["health"] = json!("running; port answers"),
            Self::Running { logs } => {
                out["health"] = json!("running");
                out["warning"] = json!(format!(
                    "the container is running but port {container_port} did not answer within {}s; \
                     it may still be starting, or the app listens on another port (set port)",
                    START_WAIT.as_secs()
                ));
                out["last_logs"] = json!(logs);
            }
            Self::Crashed { .. } => {}
        }
    }
}

const START_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Running and not between restarts. `State.Running` stays true while a
/// crash-looping container is `restarting`, so the Status is asked first
/// (sudoers: `docker inspect -f {{.State.Status}} amira_*`); boxes whose
/// sudoers predates that rule fall back to `State.Running`.
async fn container_running(docker_name: &str) -> bool {
    let status = crate::sudo::Sudo::new()
        .args(["-n", crate::services::docker::DOCKER_GUARD, "inspect", "-f", "{{.State.Status}}", docker_name])
        .output()
        .await;
    if let Ok(o) = status {
        if o.status.success() {
            return String::from_utf8_lossy(&o.stdout).trim() == "running";
        }
    }
    crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "inspect", "-f", "{{.State.Running}}", docker_name])
        .output()
        .await
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
        .unwrap_or(false)
}

async fn container_logs(docker_name: &str, lines: u32) -> String {
    match crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "logs", "--tail", &lines.to_string(), docker_name])
        .output()
        .await
    {
        Ok(o) => {
            // Docker writes the container's stderr to ours.
            let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&o.stderr));
            text.trim().to_owned()
        }
        Err(e) => format!("(could not read logs: {e})"),
    }
}

/// Whether something answers on 127.0.0.1:`port`. Docker's userland proxy
/// accepts the TCP connection even when nothing listens in the container (and
/// then closes it), so a bare connect proves nothing: a probe is written and
/// any reply bytes count (HTTP, a MySQL/Redis greeting or error line).
async fn port_answers(port: i32) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(port) = u16::try_from(port) else { return false };
    let connect = tokio::net::TcpStream::connect(("127.0.0.1", port));
    let Ok(Ok(mut stream)) = tokio::time::timeout(std::time::Duration::from_secs(2), connect).await else {
        return false;
    };
    let mut buf = [0u8; 64];
    // Servers that speak first (MySQL, SMTP, FTP) answer without a probe.
    match tokio::time::timeout(std::time::Duration::from_millis(500), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => return true,
        Ok(_) => return false, // closed: nothing behind the proxy
        Err(_) => {}
    }
    // HTTP/1.0 needs no Host header — and Redis drops any connection that
    // sends one ("cross protocol scripting"), while it answers HEAD with -ERR.
    let _ = stream.write_all(b"HEAD / HTTP/1.0\r\n\r\n").await;
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf)).await,
        Ok(Ok(n)) if n > 0
    )
}

/// Wait until the container answers on its port. Two "not running" samples
/// (a crash-looping container under `--restart unless-stopped` is down
/// between its restarts) mean it crashed.
async fn verify_container_started(docker_name: &str, host_port: i32) -> StartCheck {
    let deadline = tokio::time::Instant::now() + START_WAIT;
    let mut down = 0;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    loop {
        if container_running(docker_name).await {
            if port_answers(host_port).await {
                // Answered once; make sure it is not about to die.
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                if container_running(docker_name).await {
                    return StartCheck::Answering;
                }
                down += 1;
            }
        } else {
            down += 1;
        }
        if down >= 2 {
            return StartCheck::Crashed { logs: container_logs(docker_name, 30).await };
        }
        if tokio::time::Instant::now() >= deadline {
            return StartCheck::Running { logs: container_logs(docker_name, 15).await };
        }
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    }
}

fn crash_message(docker_name: &str, logs: &str) -> String {
    format!(
        "The container {docker_name} started but stopped running (it exited or keeps restarting), \
         so it was removed. Last log lines:\n{}",
        if logs.is_empty() { "(no output)" } else { logs }
    )
}

/// Remove a container that crashed and free its reservation — after its
/// site no longer proxies to it (the port is free for the next deploy only
/// then). When the site cannot be written back, the row (and the port) stays.
async fn release_failed_container(db: &sqlx::PgPool, account_id: Uuid, name: &str, docker_name: &str) {
    remove_existing_container(docker_name).await;
    let row: Option<(Uuid, Option<Uuid>, Option<i32>)> = sqlx::query_as(
        "SELECT id, domain_id, port FROM docker_containers WHERE account_id = $1 AND name = $2 AND status != 'deleted'",
    )
    .bind(account_id)
    .bind(name)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some((id, domain_id, port)) = row else { return };
    let soft_delete = || async {
        sqlx::query("UPDATE docker_containers SET status = 'deleted', updated_at = NOW() WHERE id = $1").bind(id).execute(db).await?;
        Ok::<(), AppError>(())
    };
    let r = match (domain_id, port.and_then(|p| u16::try_from(p).ok())) {
        (Some(did), Some(p)) => {
            crate::services::site_backends::detach_and_release(db, &crate::services::nginx::known_paths(), did, &[p], soft_delete).await
        }
        _ => soft_delete().await,
    };
    if let Err(e) = r {
        tracing::warn!(container = name, error = %e, "a crashed container's website could not be written back: its row and port stay (remove it to retry)");
    }
}

pub async fn deploy_compose(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    // In a task of its own: when the
    // request goes away, the claim, the helper and the end or the roll back
    // still run to completion, and the stack's lock is let go only then.
    let (user, state) = (user.clone(), state.clone());
    tokio::spawn(async move { deploy_compose_run(args, &user, &state, false).await })
        .await
        .map_err(|e| AppError::Internal(format!("the Compose deploy task failed: {e}")))?
}

/// The panel's conversion of a stack deployed
/// before pinning — the same deploy (the owner's own files, sanitized and
/// checked as on every deploy, as the owner `user`), but nothing is built or
/// pulled: the helper's `convert` uses the images the stack ran.
pub async fn convert_compose_stack(args: Value, user: &AuthUser, state: &Arc<AppState>) -> Result<ToolsCallResult, AppError> {
    let (user, state) = (user.clone(), state.clone());
    tokio::spawn(async move { deploy_compose_run(args, &user, &state, true).await })
        .await
        .map_err(|e| AppError::Internal(format!("the Compose conversion task failed: {e}")))?
}

async fn deploy_compose_run(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
    convert: bool,
) -> Result<ToolsCallResult, AppError> {
    let domain_name = args
        .get("domain")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("domain is required".to_owned()))?;

    let compose_yaml = args
        .get("compose_yaml")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("compose_yaml is required".to_owned()))?;

    if compose_yaml.len() > 256 * 1024 {
        return Err(AppError::Validation(
            "compose_yaml exceeds the 256 KiB limit".to_owned(),
        ));
    }

    let (docroot, sys_user, domain_row) = resolve_domain_context(domain_name, user, state).await?;
    ensure_runtime_allowed(state, domain_row.account_id, "docker").await?;
    // The plan's Docker check and limits.
    let limits = crate::services::docker::docker_plan_limits(&state.db, domain_row.account_id).await?;
    let compose_dir = format!("{docroot}/.docker");
    let project_name = resolve_compose_project(&state.db, domain_row.account_id, domain_row.id, &sys_user, domain_name).await?;
    // One operation at a time on this stack, for the whole deploy;
    // a second one is refused (409). "Not on a
    // domain sent to a local app" is checked with the claim below.
    let project_lock = crate::services::compose_stacks::try_lock_project(&project_name)?;

    // Ensure compose directory, owned by the tenant BEFORE anything is
    // written into it: the files below are written as the tenant, and a
    // root-made directory refused them ("tee: …/.docker/docker-compose.yml:
    // Permission denied", panel.example-apps.com 2026-11-06). Also repairs a
    // directory an older version left owned by root.
    let _ = crate::sudo::Sudo::new()
        .args(["mkdir", "-p", "--", &compose_dir])
        .output()
        .await;
    let _ = crate::sudo::Sudo::new()
        .args(["chown", "-R", &format!("{sys_user}:{sys_user}"), "--", &compose_dir])
        .output()
        .await;

    // Sanitize the compose file: parse it, allowlist every key, resolve every
    // bind source under the tenant home, and pin the runtime identity. What gets
    // written is the re-serialized document, never the tenant's raw text.
    let home_canon = crate::services::docker::tenant_home_canonical(
        &state.config.paths.home_base,
        &sys_user,
    )?;
    let compose_dir_canon =
        crate::services::docker::resolve_mount_source(Path::new(&compose_dir), &home_canon, false)?;
    let (uid, gid) = crate::services::docker::tenant_uid_gid(&sys_user).await?;
    // Variables come only from the `.env` submitted with this call; compose
    // itself is run with `--env-file /dev/null` and never reads a `.env` from
    // the (tenant-writable) project directory.
    let compose_env = match args.get("files").and_then(|f| f.get(".env")) {
        Some(Value::String(text)) => parse_compose_dotenv(text)?,
        Some(_) => {
            return Err(AppError::Validation(
                "files['.env'] must be a string".to_owned(),
            ));
        }
        None => HashMap::new(),
    };
    // A conversion reads the file the panel itself wrote, with its own
    // hardening in it: exactly that is taken out (and added again below);
    // anything else is checked as on every deploy.
    let unhardened;
    let compose_yaml = if convert {
        unhardened = strip_panel_hardening(compose_yaml)?;
        unhardened.as_str()
    } else {
        compose_yaml
    };
    let sanitized_yaml = sanitize_compose_yaml(
        compose_yaml,
        &compose_env,
        &compose_dir_canon,
        &home_canon,
        uid,
        gid,
    )?;
    // The plan's per-container memory and CPU on every service, and its
    // container count over all of the account's containers. Existing stacks
    // above it keep running; a new deploy is refused.
    let sanitized_yaml = cap_compose_limits(&sanitized_yaml, limits.plan.docker_memory_limit_mb, limits.plan.docker_cpu_limit_pct)?;
    // No host port a website is sent to, nor one of the panel's. The ports
    // are claimed in the stack's row in one short step before anything runs
    // (no server-wide lock is held across the build and `up`);
    // a local proxy set checks that row.
    let project_dir_arg = compose_dir_canon.to_string_lossy().into_owned();
    // A stack that builds takes the account's build slot and a server-wide
    // build permit like every other build, until the helper (and its
    // builder clean-up) has finished. A conversion
    // builds nothing.
    let (_build_slot, _build_permit) = if !convert && compose_has_build(&sanitized_yaml) {
        let slot = crate::services::docker::begin_account_build(domain_row.account_id)?;
        let permit = state
            .docker_build_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AppError::Internal("Docker build semaphore closed".to_owned()))?;
        (Some(slot), Some(permit))
    } else {
        (None, None)
    };
    // The services count against the plan with the account's single
    // containers, reserved under the creation lock; an
    // existing stack's own services are never refused.
    let service_count = i32::try_from(compose_service_count(&sanitized_yaml)).unwrap_or(i32::MAX);
    let (claimed, services_had) = crate::services::compose_stacks::claim_ports_and_services(
        &state.db,
        &state.config,
        domain_row.account_id,
        Some(domain_row.id),
        domain_name,
        &project_name,
        &project_dir_arg,
        &sys_user,
        &compose_published_ports(&sanitized_yaml),
        Some(crate::services::compose_stacks::ServicesClaim {
            count: service_count,
            max_containers: limits.plan.max_docker_containers,
            plan_name: &limits.plan.name,
            converting: convert,
        }),
    )
    .await?;
    // From here the stack is marked busy: cleared however this task ends.
    let _mark = crate::services::compose_stacks::BusyMark::new(state.db.clone(), &project_name, project_lock);
    // The stack's row now holds the domain (a local proxy refuses it) and its
    // ports: no database lock or connection is held while the helper builds,
    // pulls and starts.
    let prepared = prepare_compose_run(&args, &compose_dir, &sys_user, &sanitized_yaml).await;
    let staging = match prepared {
        Ok(staging) => staging,
        Err(e) => {
            // Nothing ran: the claim goes back.
            crate::services::compose_stacks::restore_services(&state.db, &project_name, services_had).await;
            crate::services::compose_stacks::release_claim(&state.db, &project_name, claimed).await;
            return Err(e);
        }
    };
    let staged_path = staging.path().join("docker-compose.yml");
    let staged_arg = staged_path.to_string_lossy().into_owned();
    // The account is still active: nothing ran.
    if let Err(e) = crate::services::accounts::ensure_active(&state.db, domain_row.account_id).await {
        crate::services::compose_stacks::restore_services(&state.db, &project_name, services_had).await;
        crate::services::compose_stacks::release_claim(&state.db, &project_name, claimed).await;
        return Err(e);
    }
    let fresh = claimed.is_none();
    let up_out = match crate::sudo::Sudo::new()
        .args([
            "--non-interactive",
            COMPOSE_UP_HELPER,
            project_name.as_str(),
            staged_arg.as_str(),
            project_dir_arg.as_str(),
            sys_user.as_str(),
        ])
        // The account's own images of the other schemes (an image the
        // account built with docker_build_image is its own too).
        .arg(format!("account={}", domain_row.account_id))
        .args(convert.then_some("convert"))
        .output()
        .await
    {
        Ok(out) => out,
        Err(e) => {
            // The helper did not start: nothing ran, the claim goes back.
            crate::services::compose_stacks::restore_services(&state.db, &project_name, services_had).await;
            crate::services::compose_stacks::release_claim(&state.db, &project_name, claimed).await;
            return Err(AppError::SystemCommand(format!("docker compose up: {e}")));
        }
    };
    drop(staging);

    let output_log = String::from_utf8_lossy(&up_out.stdout).to_string();
    let stderr_log = String::from_utf8_lossy(&up_out.stderr).to_string();

    if !up_out.status.success() {
        // A new stack: what started of it goes down, then its claim goes.
        // A redeploy keeps its row (the old and the new ports): its earlier
        // containers may still serve; docker_remove takes it down. When
        // `down` fails the row stays too — it is listed with the account's
        // containers, so the claim is never invisible.
        // `up` may have created containers: the reserved count stays.
        // A new stack's row (and so its count) goes only when
        // its `down` succeeded (after_failed_up); a redeploy keeps the higher
        // of the old and the new count until it is deployed or removed.
        let _ = services_had;
        let note = crate::services::compose_stacks::after_failed_up(&state.db, &project_name, &sys_user, fresh, claimed).await;
        // The reason, not the raw build output.
        return Err(AppError::SystemCommand(format!(
            "docker compose up failed: {}{note}",
            crate::services::docker::build_failure_text("", &stderr_log)
        )));
    }

    // Recorded, so the stack is listed with the containers and is brought
    // down by docker_remove / delete_app / domain deletion. (Its row was
    // written before `up` with the old and new ports; now only the new.)
    crate::services::compose_stacks::record(
        &state.db,
        domain_row.account_id,
        Some(domain_row.id),
        domain_name,
        &project_name,
        &project_dir_arg,
        &sys_user,
        &compose_published_ports(&sanitized_yaml),
    )
    .await
    .map_err(|e| AppError::Internal(format!("the stack started, but its ports could not be recorded (its claim keeps them; try again): {e}")))?;
    // The stack's services now (a smaller stack frees its reservation).
    crate::services::compose_stacks::set_services(&state.db, &project_name, service_count).await;

    Ok(ToolsCallResult::json(&json!({
        "status": "deployed",
        "domain": domain_name,
        "compose_file": compose_path_of(&compose_dir),
        "project_name": project_name,
        "output": format!("{output_log}\n{stderr_log}").trim(),
    })))
}

/// Where a deploy writes the compose file.
fn compose_path_of(compose_dir: &str) -> String {
    format!("{compose_dir}/docker-compose.yml")
}

/// The steps of a Compose deploy between the port claim and `up`: the
/// tenant's files, ownership, missing bind sources (as the tenant), and the
/// panel-made staging copy of the sanitized file (see below).
async fn prepare_compose_run(args: &Value, compose_dir: &str, sys_user: &str, sanitized_yaml: &str) -> Result<tempfile::TempDir, AppError> {
    let compose_dir = compose_dir.to_owned();
    let sys_user = sys_user.to_owned();
    // Write docker-compose.yml.
    let compose_path = format!("{compose_dir}/docker-compose.yml");
    // Replaced, not written into, with a deadline: the write returns
    // whatever kind of file is at the path.
    crate::services::system_user::replace_file_as_user(
        &sys_user,
        &compose_path,
        sanitized_yaml.as_bytes(),
    )
    .await?;

    // Write additional files if provided.
    if let Some(files) = args.get("files").and_then(|v| v.as_object()) {
        write_files(files, &compose_dir, &sys_user).await?;
    }

    // Set ownership.
    let _ = crate::sudo::Sudo::new()
        .args([
            "chown",
            "-R",
            &format!("{sys_user}:{sys_user}"),
            "--",
            &compose_dir,
        ])
        .output()
        .await;

    // Missing bind sources are created now, AS THE TENANT. Left to compose,
    // dockerd would create them as root, which docker-compose-up.sh refuses.
    // (Checked as the tenant: the panel cannot see into their 0700 folders.)
    // Each source once, at most MAX_BIND_SOURCES of them, and a check that
    // did not finish is an error, not "missing".
    let sources = compose_bind_sources(&sanitized_yaml);
    if sources.len() > MAX_BIND_SOURCES {
        return Err(AppError::Validation(format!(
            "A Docker Compose stack may mount at most {MAX_BIND_SOURCES} host folders or files; this one mounts {}.",
            sources.len()
        )));
    }
    for source in sources {
        let exists = match crate::services::system_user::run_as_user_within(
            &sys_user,
            &["timeout", "-k", "5", "30", "test", "-e", &source],
            45,
        )
        .await
        {
            Ok(()) => true,
            Err(e) if e.to_string().contains("did not finish") => return Err(e),
            Err(_) => false,
        };
        if !exists {
            crate::services::system_user::run_as_user_within(&sys_user, &["timeout", "-k", "5", "30", "mkdir", "-p", "--", &source], 45)
                .await?;
        }
    }

    // Run docker compose from a panel-made copy of the sanitized file through
    // the root-owned docker-compose-up.sh wrapper, which copies it again,
    // re-checks the merged model (`docker compose config`) and runs `up -d`
    // with `--env-file /dev/null`. The copy in the tenant's project directory
    // is theirs to read and edit, but it is also theirs to overwrite between
    // the write above and the command below — pointing `-f` at it would hand
    // the sanitizer's output back to the tenant to replace. Every path in the
    // sanitized document is absolute, so the project directory only anchors
    // relative lookups; the project name is set explicitly (see
    // `compose_project_name`) because its directory-basename default is
    // `.docker` for every tenant and would collide.
    let staging = tempfile::Builder::new()
        .prefix("amira-compose-")
        .tempdir()
        .map_err(|e| AppError::Io(format!("create compose staging dir: {e}")))?;
    let staged_path = staging.path().join("docker-compose.yml");
    tokio::fs::write(&staged_path, sanitized_yaml.as_bytes())
        .await
        .map_err(|e| AppError::Io(format!("stage compose file: {e}")))?;

    Ok(staging)
}

// ── Docker port allocation ────────────────────────────────────────

const DOCKER_MCP_PORT_START: i32 = 13500;
const DOCKER_MCP_PORT_END: i32 = 13999;

async fn allocate_docker_port(
    db: &sqlx::PgPool,
    account_id: Uuid,
    domain_id: Uuid,
    name: &str,
    container_port: i32,
    limits: &mut crate::services::docker::DockerPlanLimits,
) -> Result<i32, AppError> {

    // Reserve the selected port in the same transaction that holds the lock.
    // Returning an unrecorded port would release the lock too early and leave
    // a race before `docker run`/the later metadata update.
    let mut tx = db.begin().await?;

    // Acquire advisory lock (hash of "mcp_docker_port").
    sqlx::query("SELECT pg_advisory_xact_lock(7283947102)")
        .execute(&mut *tx)
        .await?;

    // A name published on ANOTHER domain is refused, checked and reserved
    // under this lock (so two first deploys of one name on two domains
    // cannot both pass); the reservation names its domain at once.
    let row: Option<(Uuid, Option<i32>, Option<Uuid>, Option<i32>, Option<i32>)> = sqlx::query_as(
        "SELECT id, port, domain_id, memory_limit_mb, cpu_limit_pct FROM docker_containers WHERE account_id = $1 AND name = $2 AND status != 'deleted'",
    )
    .bind(account_id)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    // A reused container runs with its stored limits, capped by the plan;
    // the defaults are for a new one.
    if let Some((_, _, _, mem, cpu)) = row {
        limits.memory_mb = crate::services::docker::effective_limit(mem, limits.memory_mb, Some(limits.plan.docker_memory_limit_mb));
        limits.cpu_pct = crate::services::docker::effective_limit(cpu, limits.cpu_pct, Some(limits.plan.docker_cpu_limit_pct));
    }
    let existing = row.map(|(id, port, domain_id, _, _)| (id, port, domain_id));
    if let Some((_, _, Some(other))) = existing.filter(|(_, _, d)| d.is_some_and(|d| d != domain_id)) {
        let other: String = sqlx::query_scalar("SELECT domain FROM domains WHERE id = $1").bind(other).fetch_optional(&mut *tx).await?.unwrap_or_else(|| "another domain".to_owned());
        return Err(AppError::Conflict(format!(
            "A container named {name} is published on {other}: remove it there first, or give this one another name."
        )));
    }
    if let Some((id, port, None)) = existing {
        // A row from before 1.29 whose port another domain's site still
        // proxies to is that domain's.
        if let Some(p) = port {
            let other: Option<String> = sqlx::query_scalar(
                "SELECT w.domain FROM web_proxy_sites w JOIN domains d ON d.domain = w.domain WHERE w.port = $1 AND d.account_id = $2 AND d.id <> $3 LIMIT 1",
            )
            .bind(p)
            .bind(account_id)
            .bind(domain_id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(other) = other {
                return Err(AppError::Conflict(format!(
                    "A container named {name} is published on {other}: remove it there first, or give this one another name."
                )));
            }
        }
        sqlx::query("UPDATE docker_containers SET domain_id = $1 WHERE id = $2").bind(domain_id).bind(id).execute(&mut *tx).await?;
    }
    let existing: Option<(Uuid, Option<i32>)> = existing.map(|(id, port, _)| (id, port));

    if let Some((_, Some(port))) = existing {
        tx.commit().await?;
        return Ok(port);
    }

    let used: Vec<(Option<i32>,)> = sqlx::query_as(
        // Never a port a site still proxies to.
        "SELECT port FROM docker_containers WHERE port >= $1 AND port <= $2 AND status != 'deleted' UNION SELECT w.port FROM web_proxy_sites w WHERE w.port IS NOT NULL",
    )
    .bind(DOCKER_MCP_PORT_START)
    .bind(DOCKER_MCP_PORT_END)
    .fetch_all(&mut *tx)
    .await?;

    let used_set: std::collections::HashSet<i32> = used.into_iter().filter_map(|(p,)| p).collect();

    for port in DOCKER_MCP_PORT_START..=DOCKER_MCP_PORT_END {
        if !used_set.contains(&port) {
            if let Some((id, None)) = existing {
                sqlx::query(
                    "UPDATE docker_containers SET port = $1, container_port = $2, status = 'created', updated_at = NOW() WHERE id = $3",
                )
                .bind(port)
                .bind(container_port)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            } else {
                // A new container counts against the plan, as on REST (the
                // same lock: DOCKER_CREATION_LOCK_ID); its limits are stored.
                crate::services::docker::enforce_container_limit(&mut tx, account_id, limits.plan.max_docker_containers, &limits.plan.name).await?;
                sqlx::query(
                    r#"INSERT INTO docker_containers
                       (account_id, name, image, tag, port, container_port, status, restart_policy, domain_id, memory_limit_mb, cpu_limit_pct)
                       VALUES ($1, $2, 'mcp-reservation', 'latest', $3, $4, 'created', 'unless-stopped', $5, $6, $7)"#,
                )
                .bind(account_id)
                .bind(name)
                .bind(port)
                .bind(container_port)
                .bind(domain_id)
                .bind(limits.memory_mb)
                .bind(limits.cpu_pct)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
            return Ok(port);
        }
    }

    Err(AppError::Conflict("no available Docker ports".to_owned()))
}

async fn store_container_id(
    db: &sqlx::PgPool,
    account_id: Uuid,
    name: &str,
    container_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE docker_containers SET container_id = $1, status = 'running', updated_at = NOW() \
         WHERE account_id = $2 AND name = $3 AND status != 'deleted'",
    )
    .bind(container_id)
    .bind(account_id)
    .bind(name)
    .execute(db)
    .await?;
    Ok(())
}

async fn register_container(
    db: &sqlx::PgPool,
    domain_id: Uuid,
    account_id: Uuid,
    name: &str,
    image: &str,
    tag: &str,
    host_port: i32,
    container_port: i32,
) -> Result<(), AppError> {
    let done = sqlx::query(
        r#"INSERT INTO docker_containers (account_id, name, image, tag, port, container_port, status, restart_policy, domain_id)
           VALUES ($1, $2, $3, $4, $5, $6, 'running', 'unless-stopped', $7)
           ON CONFLICT (account_id, name) WHERE status != 'deleted' DO UPDATE SET
             image = EXCLUDED.image,
             tag = EXCLUDED.tag,
             port = EXCLUDED.port,
             container_port = EXCLUDED.container_port,
             domain_id = EXCLUDED.domain_id,
             status = 'running',
             updated_at = NOW()
           WHERE docker_containers.domain_id IS NULL OR docker_containers.domain_id = EXCLUDED.domain_id"#,
    )
    .bind(account_id)
    .bind(name)
    .bind(image)
    .bind(tag)
    .bind(host_port)
    .bind(container_port)
    .bind(domain_id)
    .execute(db)
    .await?;
    // The row of this name is another domain's: refused.
    if done.rows_affected() == 0 {
        return Err(AppError::Conflict(format!("A container named {name} is published on another domain: remove it there first, or give this one another name.")));
    }

    Ok(())
}

// ── Validation helpers ───────────────────────────────────────────

/// Validate that an environment variable name is safe (alphanumeric + underscores only).
pub(super) fn validate_env_var_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() {
        return Err(AppError::Validation(
            "env var name cannot be empty".to_owned(),
        ));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(AppError::Validation(format!(
            "invalid env var name '{name}' — only A-Z, a-z, 0-9, _ allowed"
        )));
    }
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(AppError::Validation(format!(
            "env var name '{name}' cannot start with a digit"
        )));
    }
    Ok(())
}

fn format_dotenv_line(name: &str, value: &str) -> Result<String, AppError> {
    if value.len() > 64 * 1024 || value.chars().any(char::is_control) {
        return Err(AppError::Validation(format!(
            "environment value for '{name}' contains control characters or is too large"
        )));
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$");
    Ok(format!("{name}=\"{escaped}\""))
}

fn validate_composer_package(package: &str) -> Result<(), AppError> {
    let parts: Vec<&str> = package.split('/').collect();
    let valid_part = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part.len() <= 100
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if package.len() > 200 || parts.len() != 2 || !parts.iter().all(|part| valid_part(part)) {
        return Err(AppError::Validation(
            "invalid composer package name — expected 'vendor/package' format".to_owned(),
        ));
    }
    Ok(())
}

fn validate_deploy_php_version(version: &str) -> Result<(), AppError> {
    if !matches!(version, "8.1" | "8.2" | "8.3" | "8.4") {
        return Err(AppError::Validation(
            "php_version must be one of 8.1, 8.2, 8.3, or 8.4".to_owned(),
        ));
    }
    Ok(())
}

/// Validate a Docker image reference before it reaches `docker pull`.
///
/// The sudoers rule anchors the argument on a leading alphanumeric so an option
/// can never occupy the slot; this rejects the same shapes up front (and the
/// characters that are not legal in a reference at all) with a useful message.
fn validate_image_ref(image: &str) -> Result<(), AppError> {
    let valid = !image.is_empty()
        && image.len() <= 255
        && image.starts_with(|c: char| c.is_ascii_alphanumeric())
        && image
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/:@-".contains(c))
        && !image.contains("..");
    if !valid {
        return Err(AppError::Validation(
            "image must be a Docker reference starting with a letter or digit".to_owned(),
        ));
    }
    Ok(())
}

/// Sanitize a Docker container name: only [a-zA-Z0-9_.-] allowed.
fn sanitize_container_name(name: &str) -> Result<String, AppError> {
    let sanitized: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();

    // Must not be empty after sanitization, and must start and end with an
    // alphanumeric: the docker-run wrapper anchors `--name` on
    // `[A-Za-z0-9][A-Za-z0-9_.-]*`, and a leading `-` would be read as a flag.
    let sanitized = sanitized
        .trim_matches(|c: char| c == '-' || c == '_' || c == '.')
        .to_owned();
    if sanitized.is_empty() {
        return Err(AppError::Validation(
            "container name is invalid after sanitization".to_owned(),
        ));
    }

    // Limit length.
    if sanitized.len() > 63 {
        return Ok(sanitized[..63].to_owned());
    }

    Ok(sanitized)
}

/// Sanitize an app/proxy name for Nginx config: only [a-zA-Z0-9_-] allowed.
pub fn sanitize_proxy_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect()
}

/// Build a Docker Compose project name that is unique per (tenant, domain).
///
/// Compose derives the project name from the project directory's basename when
/// none is given. Every tenant's stack lives in `<docroot>/.docker`, so that
/// default resolves to `docker` for *every* tenant: container names and
/// named volumes (`<project>_<volume>`, one daemon-wide namespace) would
/// collide. Naming the project explicitly keeps each tenant's stack in its
/// own namespace.
///
/// Compose requires the name to match `[a-z0-9][a-z0-9_-]*`, so every other
/// character — the dots in a domain, most obviously — is folded to `-`. The
/// tenant's system user is never truncated, so the per-tenant namespace holds
/// even for an absurdly long domain.
/// The project of this domain's stack (`a.b.example` and `a-b.example` both
/// fold to `amira_<user>_a-b-example`, and each needs a project of its own):
/// the name its row records; else [`compose_project_name`], made unique
/// when another domain's stack has that name already.
async fn resolve_compose_project(db: &sqlx::PgPool, account_id: Uuid, domain_id: Uuid, sys_user: &str, domain: &str) -> Result<String, AppError> {
    if let Some(name) = sqlx::query_scalar::<_, String>("SELECT project_name FROM compose_stacks WHERE domain_id = $1 OR (domain_id IS NULL AND account_id = $2 AND lower(domain) = lower($3)) ORDER BY created_at LIMIT 1")
        .bind(domain_id)
        .bind(account_id)
        .bind(domain)
        .fetch_optional(db)
        .await?
    {
        return Ok(name);
    }
    // A new name: the base, else the base with more and more of the
    // domain's id until unused. The claim refuses a row of
    // another domain whatever the name.
    let base = compose_project_name(sys_user, domain);
    for len in [0usize, 8, 12, 16, 32] {
        let name = collision_free_project_name(&base, domain_id, len);
        let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM compose_stacks WHERE project_name = $1)").bind(&name).fetch_one(db).await?;
        if !taken {
            return Ok(name);
        }
    }
    Err(AppError::Conflict(format!("No free Docker Compose project name for {domain}: remove an old stack of this account and try again.")))
}

/// `base` with `len` hex characters of the domain's id (`0`: the base).
/// Pure.
#[must_use]
pub(crate) fn collision_free_project_name(base: &str, domain_id: Uuid, len: usize) -> String {
    if len == 0 {
        return base.to_owned();
    }
    let hex = domain_id.simple().to_string();
    format!("{base}-{}", &hex[..len.min(hex.len())])
}

pub(crate) fn compose_project_name(sys_user: &str, domain: &str) -> String {
    /// Keeps `<project>-<service>-<n>` inside Docker's name length limit.
    const MAX_DOMAIN_CHARS: usize = 100;

    fn push_sanitized(out: &mut String, raw: &str, limit: usize) {
        for c in raw.chars().take(limit) {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                out.push(c);
            } else {
                out.push('-');
            }
        }
    }

    // The literal prefix guarantees the leading-character rule regardless of
    // what the tenant's system user or domain start with.
    let mut name = String::from("amira_");
    push_sanitized(&mut name, sys_user, usize::MAX);
    name.push('_');
    push_sanitized(&mut name, domain, MAX_DOMAIN_CHARS);
    name
}

/// Root-owned `docker compose up` wrapper (installer/solo/lib/sudoers.sh). It
/// is the only way the panel runs compose as root.
const COMPOSE_UP_HELPER: &str = "/usr/local/lib/amira-solo/docker-compose-up.sh";

/// Absolute host paths bind-mounted by a sanitized compose document.
/// Every service of a sanitized model capped at the plan's per-container
/// memory (MB) and CPU (% of a core): a lower `mem_limit` / `cpus` of the
/// service stays, anything else becomes the plan's; `memswap_limit` equals
/// the memory, and `deploy.resources.limits` goes (it would conflict). A
/// plan maximum of 0 is "no limit". Pure.
fn cap_compose_limits(sanitized_yaml: &str, max_mb: i32, max_cpu_pct: i32) -> Result<String, AppError> {
    use serde_yaml::Value;
    let mut doc: Value = serde_yaml::from_str(sanitized_yaml).map_err(|e| AppError::Validation(format!("compose file: {e}")))?;
    let Some(services) = doc.get_mut("services").and_then(Value::as_mapping_mut) else {
        return Ok(sanitized_yaml.to_owned());
    };
    for body in services.values_mut() {
        let Some(m) = body.as_mapping_mut() else { continue };
        if max_mb > 0 {
            let asked = m.get("mem_limit").and_then(compose_memory_mb);
            let mb = asked.filter(|v| *v > 0 && *v <= i64::from(max_mb)).unwrap_or(i64::from(max_mb));
            m.insert(Value::from("mem_limit"), Value::from(format!("{mb}m")));
            m.insert(Value::from("memswap_limit"), Value::from(format!("{mb}m")));
        }
        if max_cpu_pct > 0 {
            let max = f64::from(max_cpu_pct) / 100.0;
            let asked = m.get("cpus").and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())));
            let cpus = asked.filter(|v| *v > 0.0 && *v <= max).unwrap_or(max);
            m.insert(Value::from("cpus"), Value::from(cpus));
        }
        if let Some(deploy) = m.get_mut("deploy").and_then(Value::as_mapping_mut) {
            if let Some(res) = deploy.get_mut("resources").and_then(Value::as_mapping_mut) {
                res.remove("limits");
            }
        }
    }
    serde_yaml::to_string(&doc).map_err(|e| AppError::Internal(format!("compose file: {e}")))
}

/// A Compose memory value in MB (a number of bytes, or with b/k/m/g).
fn compose_memory_mb(v: &serde_yaml::Value) -> Option<i64> {
    if let Some(n) = v.as_i64() {
        return Some(n / (1024 * 1024));
    }
    let s = v.as_str()?.trim().to_ascii_lowercase();
    let s = s.trim_end_matches('b');
    let (num, mult) = match s.chars().last()? {
        'k' => (&s[..s.len() - 1], 1.0 / 1024.0),
        'm' => (&s[..s.len() - 1], 1.0),
        'g' => (&s[..s.len() - 1], 1024.0),
        _ => (s, 1.0 / (1024.0 * 1024.0)),
    };
    let n: f64 = num.trim().parse().ok()?;
    #[allow(clippy::cast_possible_truncation)]
    Some((n * mult) as i64)
}

/// Whether any service of a sanitized model has `build:`. Pure.
fn compose_has_build(sanitized_yaml: &str) -> bool {
    serde_yaml::from_str::<serde_yaml::Value>(sanitized_yaml)
        .ok()
        .and_then(|d| d.get("services").and_then(serde_yaml::Value::as_mapping).map(|m| m.values().any(|v| v.get("build").is_some())))
        .unwrap_or(false)
}

/// How many services a sanitized model has. Pure.
fn compose_service_count(sanitized_yaml: &str) -> usize {
    serde_yaml::from_str::<serde_yaml::Value>(sanitized_yaml)
        .ok()
        .and_then(|d| d.get("services").and_then(serde_yaml::Value::as_mapping).map(serde_yaml::Mapping::len))
        .unwrap_or(0)
}

/// Host folders and files one stack may mount.
const MAX_BIND_SOURCES: usize = 64;

/// The absolute bind sources of a sanitized model, each once, in order.
fn compose_bind_sources(sanitized_yaml: &str) -> Vec<String> {
    let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(sanitized_yaml) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(services) = doc.get("services").and_then(|s| s.as_mapping()) else {
        return out;
    };
    for body in services.values() {
        let Some(volumes) = body.get("volumes").and_then(|v| v.as_sequence()) else {
            continue;
        };
        for entry in volumes {
            let source = if let Some(short) = entry.as_str() {
                short.split_once(':').map(|(src, _)| src.to_owned())
            } else {
                entry.get("source").and_then(|v| v.as_str()).map(ToOwned::to_owned)
            };
            if let Some(src) = source.filter(|s| s.starts_with('/')) {
                if !out.contains(&src) {
                    out.push(src);
                }
            }
        }
    }
    out
}

/// Capabilities added back for a container that deliberately runs as root.
///
/// Mirrors `services::docker::ROOT_CONTAINER_CAPS`: `cap_drop: [ALL]` still
/// applies, and only what official images need at startup is restored.
const DOCKER_ROOT_CAPS: &[&str] = &[
    "CHOWN",
    "SETUID",
    "SETGID",
    "FOWNER",
    "DAC_OVERRIDE",
    "NET_BIND_SERVICE",
    "KILL",
];

// ── Compose sanitizer ────────────────────────────────────────────

/// Top-level compose keys a tenant may set. `x-*` extension keys are also kept.
const COMPOSE_TOP_LEVEL_KEYS: &[&str] = &["version", "services", "volumes", "networks"];

/// Service keys a tenant may set.
///
/// This is an allowlist, not a denylist: `privileged`, `cap_add`, `security_opt`,
/// `devices`, `pid`, `ipc`, `network_mode`, `userns_mode`, `cgroup_parent`,
/// `sysctls`, `group_add`, `device_cgroup_rules` and every other container-escape
/// knob is refused simply by not appearing here.
const COMPOSE_SERVICE_KEYS: &[&str] = &[
    "image",
    "build",
    "command",
    "entrypoint",
    "environment",
    "env_file",
    "ports",
    "volumes",
    "restart",
    "depends_on",
    "healthcheck",
    "working_dir",
    "labels",
    "expose",
    "user",
];

/// Volume-section keys a tenant may set on a named volume.
///
/// `driver_opts` is refused: `{type: none, device: /, o: bind}` turns a "named"
/// volume into a bind mount of the host root.
const COMPOSE_VOLUME_KEYS: &[&str] = &["name", "labels", "external", "driver"];

/// Network-section keys a tenant may set.
const COMPOSE_NETWORK_KEYS: &[&str] = &["name", "labels", "driver", "internal", "attachable"];

fn yaml_key(key: &str) -> serde_yaml::Value {
    serde_yaml::Value::String(key.to_owned())
}

fn yaml_string_seq(values: &[&str]) -> serde_yaml::Value {
    serde_yaml::Value::Sequence(
        values
            .iter()
            .map(|v| serde_yaml::Value::String((*v).to_owned()))
            .collect(),
    )
}

// ── Compose variable interpolation ───────────────────────────────
//
// Docker Compose expands `${VAR}` / `$VAR` (with `:-`, `-`, `:?`, `?`, `:+`,
// `+` forms) AFTER it has read the file. Validating the raw text therefore
// validated something other than what ran: `user: "${U}"` with `U=0:0`, or a
// bind `source: "${V}"` with `V=../../..`, passed the sanitizer and became
// root / an out-of-home mount once compose read the project `.env`.
//
// So the panel interpolates itself, from the `.env` the caller submitted,
// BEFORE validation; any `$` it cannot resolve is refused; the validated
// document is written with every `$` escaped as `$$`; and `docker compose`
// runs with `--env-file /dev/null` (docker-compose-up.sh) — compose has
// nothing left to expand and no file to expand it from.

/// Deepest `${A:-${B:-${C}}}` nesting the interpolator follows.
const COMPOSE_INTERPOLATION_MAX_DEPTH: usize = 8;

/// Parse the caller's `.env` text the way compose reads a project `.env`:
/// `KEY=VALUE` lines, optional `export `, `#` comments, single quotes literal,
/// double quotes with `\n`/`\t`/`\\`/`\"` escapes. Unquoted and double-quoted
/// values may reference keys defined above them.
fn parse_compose_dotenv(text: &str) -> Result<HashMap<String, String>, AppError> {
    let mut env: HashMap<String, String> = HashMap::new();
    for (lineno, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((key, rest)) = line.split_once('=') else {
            // A bare `KEY` line reads the caller's shell in compose; there is
            // no shell here, so the key stays unset (and is refused if used).
            continue;
        };
        let key = key.trim();
        let mut key_chars = key.chars();
        let valid_key = key_chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && key_chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
        if !valid_key {
            return Err(AppError::Validation(format!(
                ".env line {}: '{key}' is not a valid variable name",
                lineno + 1
            )));
        }
        let rest = rest.trim_start();
        let value = if let Some(body) = rest.strip_prefix('\'') {
            let end = body.find('\'').ok_or_else(|| {
                AppError::Validation(format!(".env line {}: unterminated ' quote", lineno + 1))
            })?;
            body[..end].to_owned()
        } else if let Some(body) = rest.strip_prefix('"') {
            // Unescape into interpolation input: a literal dollar (`\$`) is
            // carried as `$$` so the interpolation pass keeps it literal.
            let mut unescaped = String::new();
            let mut closed = false;
            let mut it = body.chars();
            while let Some(c) = it.next() {
                match c {
                    '"' => {
                        closed = true;
                        break;
                    }
                    '\\' => match it.next() {
                        Some('n') => unescaped.push('\n'),
                        Some('t') => unescaped.push('\t'),
                        Some('r') => unescaped.push('\r'),
                        Some('$') => unescaped.push_str("$$"),
                        Some(other @ ('\\' | '"')) => unescaped.push(other),
                        Some(other) => {
                            unescaped.push('\\');
                            unescaped.push(other);
                        }
                        None => unescaped.push('\\'),
                    },
                    other => unescaped.push(other),
                }
            }
            if !closed {
                return Err(AppError::Validation(format!(
                    ".env line {}: unterminated \" quote",
                    lineno + 1
                )));
            }
            interpolate_compose_str(&unescaped, &env, 0)
                .map_err(|e| AppError::Validation(format!(".env line {}: {e}", lineno + 1)))?
        } else {
            // Unquoted: an inline comment starts at whitespace + `#`.
            let cut = rest
                .char_indices()
                .find(|&(idx, c)| c == '#' && idx > 0 && rest[..idx].ends_with([' ', '\t']))
                .map_or(rest.len(), |(idx, _)| idx);
            interpolate_compose_str(rest[..cut].trim_end(), &env, 0)
                .map_err(|e| AppError::Validation(format!(".env line {}: {e}", lineno + 1)))?
        };
        env.insert(key.to_owned(), value);
    }
    Ok(env)
}

/// Expand compose variable references in one string against `env`.
///
/// `$$` is a literal `$`. A reference to a variable that is not defined (and
/// has no default), or any other use of `$`, is an error: compose would
/// silently substitute an empty string or its own process's value, and either
/// way the validated text would not be what runs.
fn interpolate_compose_str(
    input: &str,
    env: &HashMap<String, String>,
    depth: usize,
) -> Result<String, String> {
    if depth > COMPOSE_INTERPOLATION_MAX_DEPTH {
        return Err("variable defaults are nested too deeply".to_owned());
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c != '$' {
            out.push(c);
            i += 1;
            continue;
        }
        match chars.get(i + 1) {
            Some('$') => {
                out.push('$');
                i += 2;
            }
            Some('{') => {
                // Find the matching `}` (defaults may nest `${...}`).
                let mut level = 1usize;
                let mut j = i + 2;
                while j < chars.len() {
                    if chars[j] == '$' && chars.get(j + 1) == Some(&'{') {
                        level += 1;
                        j += 2;
                        continue;
                    }
                    if chars[j] == '}' {
                        level -= 1;
                        if level == 0 {
                            break;
                        }
                    }
                    j += 1;
                }
                if j >= chars.len() {
                    return Err(
                        "unterminated '${' (write '$$' for a literal dollar sign)".to_owned()
                    );
                }
                let inner: String = chars[i + 2..j].iter().collect();
                out.push_str(&expand_compose_braced(&inner, env, depth)?);
                i = j + 1;
            }
            Some(n) if n.is_ascii_alphabetic() || *n == '_' => {
                let mut j = i + 1;
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                let name: String = chars[i + 1..j].iter().collect();
                let value = env.get(&name).ok_or_else(|| undefined_compose_var(&name))?;
                out.push_str(value);
                i = j;
            }
            _ => {
                return Err(
                    "a '$' that is not a variable reference (write '$$' for a literal dollar sign)"
                        .to_owned(),
                );
            }
        }
    }
    Ok(out)
}

fn undefined_compose_var(name: &str) -> String {
    format!(
        "variable '{name}' is not defined — set it in the '.env' entry of 'files', \
         give it a default (${{{name}:-value}}), or write '$$' for a literal dollar sign"
    )
}

/// Expand the body of one `${...}` reference.
fn expand_compose_braced(
    inner: &str,
    env: &HashMap<String, String>,
    depth: usize,
) -> Result<String, String> {
    let name_len = inner
        .char_indices()
        .take_while(|&(idx, c)| c == '_' || c.is_ascii_alphabetic() || (idx > 0 && c.is_ascii_digit()))
        .count();
    if name_len == 0 {
        return Err(format!("'${{{inner}}}' is not a valid variable reference"));
    }
    let (name, op) = inner.split_at(name_len);
    let value = env.get(name);
    let set_non_empty = value.is_some_and(|v| !v.is_empty());
    let nested = |text: &str| interpolate_compose_str(text, env, depth + 1);

    if op.is_empty() {
        return value.cloned().ok_or_else(|| undefined_compose_var(name));
    }
    if let Some(default) = op.strip_prefix(":-") {
        return match value {
            Some(v) if set_non_empty => Ok(v.clone()),
            _ => nested(default),
        };
    }
    if let Some(message) = op.strip_prefix(":?") {
        return match value {
            Some(v) if set_non_empty => Ok(v.clone()),
            _ => Err(format!("variable '{name}' is required: {message}")),
        };
    }
    if let Some(alt) = op.strip_prefix(":+") {
        return if set_non_empty { nested(alt) } else { Ok(String::new()) };
    }
    if let Some(default) = op.strip_prefix('-') {
        return match value {
            Some(v) => Ok(v.clone()),
            None => nested(default),
        };
    }
    if let Some(message) = op.strip_prefix('?') {
        return value
            .cloned()
            .ok_or_else(|| format!("variable '{name}' is required: {message}"));
    }
    if let Some(alt) = op.strip_prefix('+') {
        return if value.is_some() { nested(alt) } else { Ok(String::new()) };
    }
    Err(format!("'${{{inner}}}' is not a valid variable reference"))
}

/// Interpolate every string scalar of a parsed compose document.
///
/// Compose never interpolates mapping keys, so a `$` in a key is refused
/// rather than guessed at.
fn interpolate_compose_value(
    value: &serde_yaml::Value,
    env: &HashMap<String, String>,
    path: &str,
) -> Result<serde_yaml::Value, AppError> {
    match value {
        serde_yaml::Value::String(s) => interpolate_compose_str(s, env, 0)
            .map(serde_yaml::Value::String)
            .map_err(|e| AppError::Validation(format!("{path}: {e}"))),
        serde_yaml::Value::Sequence(seq) => seq
            .iter()
            .enumerate()
            .map(|(idx, item)| interpolate_compose_value(item, env, &format!("{path}[{idx}]")))
            .collect::<Result<Vec<_>, _>>()
            .map(serde_yaml::Value::Sequence),
        serde_yaml::Value::Mapping(map) => {
            let mut out = serde_yaml::Mapping::new();
            for (key, item) in map {
                let label = key.as_str().map_or_else(|| "?".to_owned(), ToOwned::to_owned);
                if label.contains('$') {
                    return Err(AppError::Validation(format!(
                        "{path}.{label}: '$' is not allowed in a key"
                    )));
                }
                let child = if path.is_empty() { label } else { format!("{path}.{label}") };
                out.insert(key.clone(), interpolate_compose_value(item, env, &child)?);
            }
            Ok(serde_yaml::Value::Mapping(out))
        }
        serde_yaml::Value::Tagged(tagged) => Err(AppError::Validation(format!(
            "{path}: YAML tag '{}' is not allowed",
            tagged.tag
        ))),
        other => Ok(other.clone()),
    }
}

/// Escape every `$` in the validated document as `$$`, so compose's own
/// interpolation pass turns it back into exactly the value that was checked.
fn escape_compose_dollars(value: serde_yaml::Value) -> serde_yaml::Value {
    match value {
        serde_yaml::Value::String(s) if s.contains('$') => {
            serde_yaml::Value::String(s.replace('$', "$$"))
        }
        serde_yaml::Value::Sequence(seq) => {
            serde_yaml::Value::Sequence(seq.into_iter().map(escape_compose_dollars).collect())
        }
        serde_yaml::Value::Mapping(map) => serde_yaml::Value::Mapping(
            map.into_iter()
                .map(|(k, v)| (k, escape_compose_dollars(v)))
                .collect(),
        ),
        other => other,
    }
}

/// Parse, allowlist-validate and re-serialize a compose file.
///
/// The returned YAML is what gets written to disk — never the tenant's raw text.
/// Matching text in the raw document cannot decide this (`- /:/host`,
/// long-form `source:`, `privileged: yes`, aliases, quoting), and rewriting the
/// parsed document also guarantees the injected `user`, `security_opt` and
/// `cap_drop` cannot be shadowed by a duplicate key later in the file.
///
/// `compose_dir` is the directory the file is written to (relative paths in the
/// compose file resolve against it); `home_canon` is the tenant's canonical home.
///
/// `env` holds the variables from the caller's `.env`: every `${VAR}` is
/// resolved against it BEFORE validation (see `interpolate_compose_value`), and
/// every `$` in the output is escaped so compose cannot expand it again.
fn sanitize_compose_yaml(
    yaml: &str,
    env: &HashMap<String, String>,
    compose_dir: &Path,
    home_canon: &Path,
    uid: u32,
    gid: u32,
) -> Result<String, AppError> {
    let parsed: serde_yaml::Value = serde_yaml::from_str(yaml)
        .map_err(|e| AppError::Validation(format!("invalid compose YAML: {e}")))?;
    let doc = interpolate_compose_value(&parsed, env, "")?;

    let mapping = doc
        .as_mapping()
        .ok_or_else(|| AppError::Validation("compose file must be a YAML mapping".to_owned()))?;

    let mut out = serde_yaml::Mapping::new();
    let mut saw_services = false;

    for (key, value) in mapping {
        let name = key.as_str().ok_or_else(|| {
            AppError::Validation("compose top-level keys must be strings".to_owned())
        })?;

        if name.starts_with("x-") {
            out.insert(key.clone(), value.clone());
            continue;
        }

        if !COMPOSE_TOP_LEVEL_KEYS.contains(&name) {
            return Err(AppError::Validation(format!(
                "compose file may not set top-level key '{name}' \
                 (allowed: services, volumes, networks, version, x-*)"
            )));
        }

        let sanitized = match name {
            "services" => {
                saw_services = true;
                sanitize_compose_services(value, compose_dir, home_canon, uid, gid)?
            }
            "volumes" => sanitize_compose_section(value, "volumes", COMPOSE_VOLUME_KEYS)?,
            "networks" => sanitize_compose_section(value, "networks", COMPOSE_NETWORK_KEYS)?,
            _ => value.clone(),
        };
        out.insert(key.clone(), sanitized);
    }

    if !saw_services {
        return Err(AppError::Validation(
            "compose file must define a 'services' section".to_owned(),
        ));
    }

    serde_yaml::to_string(&escape_compose_dollars(serde_yaml::Value::Mapping(out)))
        .map_err(|e| AppError::Internal(format!("failed to serialize sanitized compose: {e}")))
}

/// Validate every service and inject the runtime-identity/hardening keys.
fn sanitize_compose_services(
    value: &serde_yaml::Value,
    compose_dir: &Path,
    home_canon: &Path,
    uid: u32,
    gid: u32,
) -> Result<serde_yaml::Value, AppError> {
    let services = value
        .as_mapping()
        .ok_or_else(|| AppError::Validation("'services' must be a mapping".to_owned()))?;

    if services.is_empty() {
        return Err(AppError::Validation(
            "compose file must define at least one service".to_owned(),
        ));
    }

    let mut out = serde_yaml::Mapping::new();

    for (service_key, service_value) in services {
        let service = service_key.as_str().ok_or_else(|| {
            AppError::Validation("compose service names must be strings".to_owned())
        })?;
        let body = service_value.as_mapping().ok_or_else(|| {
            AppError::Validation(format!("service '{service}' must be a mapping"))
        })?;

        let mut clean = serde_yaml::Mapping::new();

        for (key, value) in body {
            let field = key.as_str().ok_or_else(|| {
                AppError::Validation(format!("service '{service}' has a non-string key"))
            })?;

            if !COMPOSE_SERVICE_KEYS.contains(&field) {
                return Err(AppError::Validation(format!(
                    "service '{service}': '{field}' is not an allowed compose key (allowed: {})",
                    COMPOSE_SERVICE_KEYS.join(", ")
                )));
            }

            let checked = match field {
                "build" => check_compose_build(service, value, compose_dir, home_canon)?,
                "volumes" => check_compose_volumes(service, value, compose_dir, home_canon)?,
                "ports" => check_compose_ports(service, value)?,
                "env_file" => check_compose_env_file(service, value, compose_dir, home_canon)?,
                "user" => check_compose_user(service, value)?,
                _ => value.clone(),
            };
            clean.insert(key.clone(), checked);
        }

        if !clean.contains_key("image") && !clean.contains_key("build") {
            return Err(AppError::Validation(format!(
                "service '{service}' must set 'image' or 'build'"
            )));
        }

        // Runtime identity. By default a service runs as the tenant's uid.
        // Two tenant-supplied escape hatches exist:
        //   * a non-root `user:` for images that need a specific uid;
        //   * `user: root`/`0`, but only for a service with no bind mount —
        //     without the uid pin, in-container uid 0 writes as host root
        //     through any bind, which `cap_drop: [ALL]` does not prevent.
        //
        // A service with a host bind mount always runs as exactly the tenant's
        // uid:gid. Any other identity writes through the bind as that host
        // uid, and a user NAME cannot be checked here at all — it is resolved
        // in the image's /etc/passwd, where any name may be uid 0.
        let wants_root = clean.get("user").is_some_and(compose_user_is_root);
        let has_bind = compose_service_has_bind_mount(clean.get("volumes"));
        if wants_root && has_bind {
            return Err(AppError::Validation(format!(
                "service '{service}': a service running as root may not bind-mount host paths \
                 (in-container uid 0 writes as host root through a bind mount); \
                 use named volumes instead"
            )));
        }
        let pinned = format!("{uid}:{gid}");
        if has_bind {
            if let Some(requested) = clean.get("user").and_then(|v| v.as_str()) {
                if requested != pinned && requested != uid.to_string() {
                    return Err(AppError::Validation(format!(
                        "service '{service}': a service with a bind mount always runs as the \
                         site's own user ({pinned}), so 'user: {requested}' cannot be used with it; \
                         remove 'user', or use named volumes instead of host folders"
                    )));
                }
            }
            clean.insert(yaml_key("user"), serde_yaml::Value::String(pinned));
        } else if !clean.contains_key("user") {
            clean.insert(yaml_key("user"), serde_yaml::Value::String(pinned));
        }
        clean.insert(
            yaml_key("security_opt"),
            yaml_string_seq(&["no-new-privileges:true"]),
        );
        clean.insert(yaml_key("cap_drop"), yaml_string_seq(&["ALL"]));
        if wants_root {
            clean.insert(yaml_key("cap_add"), yaml_string_seq(DOCKER_ROOT_CAPS));
        }

        out.insert(service_key.clone(), serde_yaml::Value::Mapping(clean));
    }

    Ok(serde_yaml::Value::Mapping(out))
}

/// The keys [`sanitize_compose_services`] adds to every service, with
/// exactly its values (the same since 1.28.6), taken out of a compose file
/// the panel wrote, so the file passes the sanitizer again. A key with any
/// other value is left (and refused by the sanitizer, as any tenant's).
/// Pure.
pub(crate) fn strip_panel_hardening(yaml: &str) -> Result<String, AppError> {
    let mut doc: serde_yaml::Value = serde_yaml::from_str(yaml).map_err(|e| AppError::Validation(format!("invalid compose YAML: {e}")))?;
    let seq = |v: &[&str]| yaml_string_seq(v);
    if let Some(services) = doc.get_mut("services").and_then(|v| v.as_mapping_mut()) {
        for (_, body) in services.iter_mut() {
            let Some(body) = body.as_mapping_mut() else { continue };
            for (key, panel) in [
                ("security_opt", seq(&["no-new-privileges:true"])),
                ("cap_drop", seq(&["ALL"])),
                ("cap_add", seq(DOCKER_ROOT_CAPS)),
            ] {
                if body.get(key) == Some(&panel) {
                    body.remove(key);
                }
            }
            // The plan's caps the panel wrote (put back by cap_compose_limits;
            // a file the panel wrote converts again).
            for key in ["mem_limit", "memswap_limit", "cpus"] {
                body.remove(key);
            }
        }
    }
    serde_yaml::to_string(&doc).map_err(|e| AppError::Internal(format!("compose YAML: {e}")))
}

/// Allowlist the keys of the top-level `volumes`/`networks` sections.
fn sanitize_compose_section(
    value: &serde_yaml::Value,
    section: &str,
    allowed: &[&str],
) -> Result<serde_yaml::Value, AppError> {
    if value.is_null() {
        return Ok(value.clone());
    }
    let entries = value
        .as_mapping()
        .ok_or_else(|| AppError::Validation(format!("'{section}' must be a mapping")))?;

    for (name, body) in entries {
        let entry = name
            .as_str()
            .ok_or_else(|| AppError::Validation(format!("'{section}' names must be strings")))?;
        if body.is_null() {
            continue;
        }
        let body = body.as_mapping().ok_or_else(|| {
            AppError::Validation(format!("'{section}.{entry}' must be a mapping"))
        })?;
        for (key, val) in body {
            let field = key.as_str().ok_or_else(|| {
                AppError::Validation(format!("'{section}.{entry}' has a non-string key"))
            })?;
            if !allowed.contains(&field) {
                return Err(AppError::Validation(format!(
                    "'{section}.{entry}': '{field}' is not allowed (allowed: {})",
                    allowed.join(", ")
                )));
            }
            if field == "driver" && val.as_str() != Some("local") && val.as_str() != Some("bridge")
            {
                return Err(AppError::Validation(format!(
                    "'{section}.{entry}': driver must be 'local' or 'bridge'"
                )));
            }
            if field == "external" && val.as_bool() == Some(true) {
                return Err(AppError::Validation(format!(
                    "'{section}.{entry}': external {section} are not allowed"
                )));
            }
        }
    }

    Ok(value.clone())
}

/// Resolve a compose path (absolute, or relative to the compose directory) and
/// prove it stays inside the tenant home with no symlinked component.
fn compose_path_in_home(
    raw: &str,
    compose_dir: &Path,
    home_canon: &Path,
    context: &str,
) -> Result<String, AppError> {
    // Variables were already expanded (`interpolate_compose_value`); a `$`
    // still here would be escaped for compose but is never a sane host path.
    if raw.is_empty() || raw.starts_with('~') || raw.contains('$') || raw.chars().any(char::is_control) {
        return Err(AppError::Validation(format!(
            "{context}: '{raw}' is not a valid path"
        )));
    }

    let candidate = if raw.starts_with('/') {
        PathBuf::from(raw)
    } else {
        compose_dir.join(raw)
    };

    // Compose creates missing bind sources itself, so a not-yet-existing tail is
    // accepted as long as every existing component is a real directory.
    let resolved = crate::services::docker::resolve_mount_source(&candidate, home_canon, true)
        .map_err(|e| match e {
            AppError::Validation(msg) => AppError::Validation(format!("{context}: {msg}")),
            other => other,
        })?;

    resolved
        .to_str()
        .map(std::borrow::ToOwned::to_owned)
        .ok_or_else(|| AppError::Validation(format!("{context}: path is not valid UTF-8")))
}

/// Validate a service `build:` entry — the build context must live in the home.
fn check_compose_build(
    service: &str,
    value: &serde_yaml::Value,
    compose_dir: &Path,
    home_canon: &Path,
) -> Result<serde_yaml::Value, AppError> {
    let context_label = format!("service '{service}' build context");

    if let Some(context) = value.as_str() {
        let resolved = compose_path_in_home(context, compose_dir, home_canon, &context_label)?;
        return Ok(serde_yaml::Value::String(resolved));
    }

    let body = value.as_mapping().ok_or_else(|| {
        AppError::Validation(format!(
            "service '{service}': 'build' must be a path or a mapping"
        ))
    })?;

    const BUILD_KEYS: &[&str] = &["context", "dockerfile", "args", "target", "labels"];
    let mut clean = serde_yaml::Mapping::new();

    for (key, val) in body {
        let field = key.as_str().ok_or_else(|| {
            AppError::Validation(format!("service '{service}': build has a non-string key"))
        })?;
        if !BUILD_KEYS.contains(&field) {
            return Err(AppError::Validation(format!(
                "service '{service}': build key '{field}' is not allowed (allowed: {})",
                BUILD_KEYS.join(", ")
            )));
        }
        let checked = match field {
            "context" => {
                let raw = val.as_str().ok_or_else(|| {
                    AppError::Validation(format!(
                        "service '{service}': build.context must be a string"
                    ))
                })?;
                serde_yaml::Value::String(compose_path_in_home(
                    raw,
                    compose_dir,
                    home_canon,
                    &context_label,
                )?)
            }
            "dockerfile" => {
                let raw = val.as_str().ok_or_else(|| {
                    AppError::Validation(format!(
                        "service '{service}': build.dockerfile must be a string"
                    ))
                })?;
                if raw.starts_with('/') || raw.split('/').any(|c| c == "..") {
                    return Err(AppError::Validation(format!(
                        "service '{service}': build.dockerfile must be relative to the build context"
                    )));
                }
                val.clone()
            }
            _ => val.clone(),
        };
        clean.insert(key.clone(), checked);
    }

    if !clean.contains_key("context") {
        return Err(AppError::Validation(format!(
            "service '{service}': build.context is required"
        )));
    }

    Ok(serde_yaml::Value::Mapping(clean))
}

/// Validate a service `volumes:` list. Bind sources must canonicalize under the
/// tenant home with no symlinked component; named volumes are allowed as-is.
fn check_compose_volumes(
    service: &str,
    value: &serde_yaml::Value,
    compose_dir: &Path,
    home_canon: &Path,
) -> Result<serde_yaml::Value, AppError> {
    let entries = value.as_sequence().ok_or_else(|| {
        AppError::Validation(format!("service '{service}': 'volumes' must be a list"))
    })?;

    let label = format!("service '{service}' volume");
    let mut out = Vec::with_capacity(entries.len());

    for entry in entries {
        if let Some(short) = entry.as_str() {
            let Some((source, rest)) = short.split_once(':') else {
                // Anonymous volume ("/data") — no host path involved.
                out.push(entry.clone());
                continue;
            };
            if !rest.starts_with('/') {
                return Err(AppError::Validation(format!(
                    "{label} '{short}': the container path must be absolute"
                )));
            }
            if is_compose_bind_source(source) {
                let resolved = compose_path_in_home(source, compose_dir, home_canon, &label)?;
                out.push(serde_yaml::Value::String(format!("{resolved}:{rest}")));
            } else {
                check_compose_volume_name(source, &label)?;
                out.push(entry.clone());
            }
            continue;
        }

        let body = entry.as_mapping().ok_or_else(|| {
            AppError::Validation(format!("{label}: entries must be strings or mappings"))
        })?;

        const MOUNT_KEYS: &[&str] = &[
            "type",
            "source",
            "target",
            "read_only",
            "consistency",
            "volume",
            "tmpfs",
            "bind",
        ];
        let mount_type = body
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("volume");
        if !matches!(mount_type, "bind" | "volume" | "tmpfs") {
            return Err(AppError::Validation(format!(
                "{label}: mount type '{mount_type}' is not allowed (bind, volume, tmpfs)"
            )));
        }

        let mut clean = serde_yaml::Mapping::new();
        for (key, val) in body {
            let field = key.as_str().ok_or_else(|| {
                AppError::Validation(format!("{label}: mapping has a non-string key"))
            })?;
            if !MOUNT_KEYS.contains(&field) {
                return Err(AppError::Validation(format!(
                    "{label}: key '{field}' is not allowed (allowed: {})",
                    MOUNT_KEYS.join(", ")
                )));
            }
            let checked = if field == "source" {
                let raw = val.as_str().ok_or_else(|| {
                    AppError::Validation(format!("{label}: 'source' must be a string"))
                })?;
                if mount_type == "bind" || is_compose_bind_source(raw) {
                    serde_yaml::Value::String(compose_path_in_home(
                        raw,
                        compose_dir,
                        home_canon,
                        &label,
                    )?)
                } else {
                    check_compose_volume_name(raw, &label)?;
                    val.clone()
                }
            } else {
                val.clone()
            };
            clean.insert(key.clone(), checked);
        }

        out.push(serde_yaml::Value::Mapping(clean));
    }

    Ok(serde_yaml::Value::Sequence(out))
}

/// Compose treats a source as a host path when it starts with `/`, `.` or `~`.
fn is_compose_bind_source(source: &str) -> bool {
    source.starts_with('/') || source.starts_with('.') || source.starts_with('~')
}

/// Named volumes must be plain identifiers (no path smuggling).
fn check_compose_volume_name(name: &str, label: &str) -> Result<(), AppError> {
    if name.is_empty()
        || name.len() > 100
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::Validation(format!(
            "{label}: '{name}' is not a valid named volume"
        )));
    }
    Ok(())
}

/// Validate a service `ports:` list — host ports must bind loopback only, so the
/// panel's Nginx stays the only public entry point.
fn check_compose_ports(
    service: &str,
    value: &serde_yaml::Value,
) -> Result<serde_yaml::Value, AppError> {
    let entries = value.as_sequence().ok_or_else(|| {
        AppError::Validation(format!("service '{service}': 'ports' must be a list"))
    })?;

    for entry in entries {
        if let Some(short) = entry.as_str() {
            let spec = short.split('/').next().unwrap_or(short);
            let parts: Vec<&str> = spec.split(':').collect();
            if parts.len() != 3 || parts[0] != "127.0.0.1" {
                return Err(AppError::Validation(format!(
                    "service '{service}': port '{short}' must bind loopback explicitly, \
                     e.g. '127.0.0.1:8080:80'"
                )));
            }
            check_compose_host_port(service, parts[1])?;
            continue;
        }

        let body = entry.as_mapping().ok_or_else(|| {
            AppError::Validation(format!(
                "service '{service}': port entries must be strings or mappings"
            ))
        })?;

        const PORT_KEYS: &[&str] = &["target", "published", "protocol", "host_ip", "mode"];
        for (key, val) in body {
            let field = key.as_str().ok_or_else(|| {
                AppError::Validation(format!("service '{service}': port has a non-string key"))
            })?;
            if !PORT_KEYS.contains(&field) {
                return Err(AppError::Validation(format!(
                    "service '{service}': port key '{field}' is not allowed (allowed: {})",
                    PORT_KEYS.join(", ")
                )));
            }
            if field == "mode" && val.as_str() != Some("ingress") {
                return Err(AppError::Validation(format!(
                    "service '{service}': port mode '{}' is not allowed",
                    val.as_str().unwrap_or("?")
                )));
            }
        }

        if body.get("host_ip").and_then(|v| v.as_str()) != Some("127.0.0.1") {
            return Err(AppError::Validation(format!(
                "service '{service}': published ports must set host_ip: 127.0.0.1"
            )));
        }

        let published = body
            .get("published")
            .ok_or_else(|| {
                AppError::Validation(format!("service '{service}': port needs 'published'"))
            })
            .map(|v| match v {
                serde_yaml::Value::Number(n) => n.to_string(),
                serde_yaml::Value::String(s) => s.clone(),
                _ => String::new(),
            })?;
        check_compose_host_port(service, &published)?;
    }

    Ok(value.clone())
}

/// The 127.0.0.1 host ports a sanitized compose file publishes (short
/// `127.0.0.1:18092:80` and long `published:` forms), for the load balancer's
/// "own ports" check.
fn compose_published_ports(yaml: &str) -> Vec<i32> {
    let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(yaml) else { return Vec::new() };
    let mut out = Vec::new();
    let Some(services) = doc.get("services").and_then(serde_yaml::Value::as_mapping) else { return out };
    for (_, service) in services {
        let Some(ports) = service.get("ports").and_then(serde_yaml::Value::as_sequence) else { continue };
        for p in ports {
            let raw = if let Some(short) = p.as_str() {
                let spec = short.split('/').next().unwrap_or(short);
                let parts: Vec<&str> = spec.split(':').collect();
                if parts.len() == 3 { Some(parts[1].to_owned()) } else { None }
            } else {
                p.get("published").map(|v| match v {
                    serde_yaml::Value::Number(n) => n.to_string(),
                    serde_yaml::Value::String(s) => s.clone(),
                    _ => String::new(),
                })
            };
            if let Some(port) = raw.and_then(|r| r.trim().parse::<i32>().ok()).filter(|p| (1024..=65535).contains(p)) {
                if !out.contains(&port) {
                    out.push(port);
                }
            }
        }
    }
    out
}

/// Host ports must be unprivileged (Nginx owns 80/443 on this box).
fn check_compose_host_port(service: &str, raw: &str) -> Result<(), AppError> {
    let port: u32 = raw.trim().parse().map_err(|_| {
        AppError::Validation(format!(
            "service '{service}': host port '{raw}' is not a number"
        ))
    })?;
    if !(1024..=65535).contains(&port) {
        return Err(AppError::Validation(format!(
            "service '{service}': host port {port} must be in 1024-65535"
        )));
    }
    Ok(())
}

/// Validate a service `env_file:` entry — files must live in the tenant home.
fn check_compose_env_file(
    service: &str,
    value: &serde_yaml::Value,
    compose_dir: &Path,
    home_canon: &Path,
) -> Result<serde_yaml::Value, AppError> {
    let label = format!("service '{service}' env_file");

    if let Some(single) = value.as_str() {
        return Ok(serde_yaml::Value::String(compose_path_in_home(
            single,
            compose_dir,
            home_canon,
            &label,
        )?));
    }

    let entries = value.as_sequence().ok_or_else(|| {
        AppError::Validation(format!("{label}: must be a path or a list of paths"))
    })?;

    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let raw = entry
            .as_str()
            .ok_or_else(|| AppError::Validation(format!("{label}: entries must be strings")))?;
        out.push(serde_yaml::Value::String(compose_path_in_home(
            raw,
            compose_dir,
            home_canon,
            &label,
        )?));
    }

    Ok(serde_yaml::Value::Sequence(out))
}

/// Type-check a service `user:` override.
///
/// Whether the value names root is decided in `sanitize_compose_services`,
/// which is the only place that also knows the service's volume list.
fn check_compose_user(
    service: &str,
    value: &serde_yaml::Value,
) -> Result<serde_yaml::Value, AppError> {
    let raw = match value {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) if n.as_u64().is_some() => n.to_string(),
        _ => {
            return Err(AppError::Validation(format!(
                "service '{service}': 'user' must be a string or a non-negative number"
            )));
        }
    };
    // `user[:group]`, each a name or a number. Anything else (whitespace,
    // signs, empty parts) is refused rather than left for docker to interpret.
    let valid_part = |part: &str| {
        !part.is_empty()
            && part.len() <= 64
            && part.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && part.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
            && (!part.chars().all(|c| c.is_ascii_digit()) || part.parse::<u32>().is_ok())
    };
    let mut parts = raw.split(':');
    let user_ok = parts.next().is_some_and(valid_part);
    let group_ok = parts.next().is_none_or(valid_part);
    if !user_ok || !group_ok || parts.next().is_some() {
        return Err(AppError::Validation(format!(
            "service '{service}': 'user: {raw}' must be 'user' or 'user:group' \
             (names or numeric ids)"
        )));
    }
    Ok(serde_yaml::Value::String(raw))
}

/// Whether a (type-checked) `user:` value selects uid 0.
///
/// A numeric user part is compared as a number, so `0`, `00` and `000:1000`
/// are all root; the name `root` is root in any case spelling.
fn compose_user_is_root(value: &serde_yaml::Value) -> bool {
    let raw = match value {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) => n.to_string(),
        _ => return false,
    };
    let user_part = raw.split(':').next().unwrap_or("");
    if !user_part.is_empty() && user_part.chars().all(|c| c.is_ascii_digit()) {
        // Unparseable (absurdly long) digit strings count as root: refuse
        // rather than guess what docker makes of them.
        return user_part.parse::<u64>().map_or(true, |id| id == 0);
    }
    user_part.eq_ignore_ascii_case("root")
}

/// Whether a sanitized service `volumes:` list contains a host bind mount.
///
/// Runs on the value `check_compose_volumes` produced, where every bind source
/// has already been rewritten to an absolute in-home path and every named
/// volume has been proven to be a plain identifier.
fn compose_service_has_bind_mount(volumes: Option<&serde_yaml::Value>) -> bool {
    let Some(entries) = volumes.and_then(|v| v.as_sequence()) else {
        return false;
    };
    entries.iter().any(|entry| {
        if let Some(short) = entry.as_str() {
            // No colon means an anonymous volume ("/data"), not a host path.
            return short
                .split_once(':')
                .is_some_and(|(source, _)| is_compose_bind_source(source));
        }
        let Some(body) = entry.as_mapping() else {
            return false;
        };
        match body
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("volume")
        {
            "bind" => true,
            "tmpfs" => false,
            _ => body
                .get("source")
                .and_then(|v| v.as_str())
                .is_some_and(is_compose_bind_source),
        }
    })
}

#[cfg(test)]
mod docker_compose_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const UID: u32 = 1001;
    const GID: u32 = 1002;

    /// Tenant home with a `public_html/site/.docker` compose directory in it.
    fn tenant() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(dir.path()).expect("canonicalize");
        let compose_dir = home.join("public_html").join("site").join(".docker");
        std::fs::create_dir_all(&compose_dir).expect("create compose dir");
        (dir, home, compose_dir)
    }

    fn sanitize(yaml: &str) -> Result<String, AppError> {
        let (_guard, home, compose_dir) = tenant();
        sanitize_compose_yaml(yaml, &HashMap::new(), &compose_dir, &home, UID, GID)
    }

    /// The file 1.29.0 wrote for a stack with
    /// a host folder (only its home path is replaced).
    const WRITTEN_BY_1_29_0: &str = "services:
  web:
    image: busybox:1.36
    restart: unless-stopped
    command:
    - sh
    - -c
    - echo boot >> /data/boots.txt; echo v >> /vol/v.txt; httpd -f -p 8080 -h /data
    volumes:
    - HOME/public_html/site/.docker/data:/data
    - named:/vol
    ports:
    - 127.0.0.1:18931:8080
    user: 1001:1002
    security_opt:
    - no-new-privileges:true
    cap_drop:
    - ALL
volumes:
  named: null
";

    #[test]
    fn a_conversion_takes_exactly_the_panels_own_hardening() {
        let (_guard, home, compose_dir) = tenant();
        std::fs::create_dir_all(compose_dir.join("data")).unwrap();
        let on_disk = WRITTEN_BY_1_29_0.replace("HOME", home.to_str().unwrap());
        let again = |y: &str| sanitize_compose_yaml(y, &HashMap::new(), &compose_dir, &home, UID, GID);
        // As written: the sanitizer refuses its own keys.
        assert!(again(&on_disk).is_err());
        let converted = again(&strip_panel_hardening(&on_disk).unwrap()).expect("the 1.29.0 file converts");
        let doc: serde_yaml::Value = serde_yaml::from_str(&converted).unwrap();
        let web = &doc["services"]["web"];
        assert_eq!(web["user"].as_str(), Some("1001:1002"));
        assert_eq!(web["security_opt"], yaml_string_seq(&["no-new-privileges:true"]));
        assert_eq!(web["cap_drop"], yaml_string_seq(&["ALL"]));
        // What this build writes converts to itself (also a root service
        // with the panel's cap_add).
        let request = "services:\n  web:\n    image: nginx\n    volumes:\n      - ./data:/d\n  db:\n    image: mysql:8\n    user: root\n    volumes:\n      - dbdata:/var/lib/mysql\nvolumes:\n  dbdata: {}\n";
        let written = again(request).unwrap();
        assert!(written.contains("cap_add"), "{written}");
        assert_eq!(again(&strip_panel_hardening(&written).unwrap()).unwrap(), written, "a conversion of this build's file is the same file");
        // Anything but the panel's own values is still refused.
        for (from, to) in [
            ("- no-new-privileges:true", "- seccomp:unconfined"),
            ("- ALL", "- NET_RAW"),
            ("    cap_drop:", "    cap_add:\n    - SYS_ADMIN\n    cap_drop:"),
        ] {
            let tampered = on_disk.replace(from, to);
            assert_ne!(tampered, on_disk);
            assert!(again(&strip_panel_hardening(&tampered).unwrap()).is_err(), "{to}");
        }
    }

    const MINIMAL: &str = r#"
services:
  web:
    image: nginx:1.27-alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:80"
"#;

    #[test]
    fn colliding_project_names_get_a_domain_suffix() {
        let base = compose_project_name("usr_a", "a.b.example");
        assert_eq!(base, compose_project_name("usr_a", "a-b.example"), "the collision");
        let (d1, d2) = (Uuid::new_v4(), Uuid::new_v4());
        let one = collision_free_project_name(&base, d1, 8);
        let two = collision_free_project_name(&base, d2, 8);
        assert_ne!(one, two);
        assert_eq!(collision_free_project_name(&base, d1, 0), base);
        assert!(one.starts_with(&format!("{base}-")) && one.len() == base.len() + 9, "{one}");
        assert_eq!(collision_free_project_name(&base, d1, 32).len(), base.len() + 33);
        assert!(one.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-'));
    }

    #[test]
    fn compose_project_name_is_unique_per_tenant_and_domain() {
        // The whole point: two tenants deploying the same domain-shaped stack
        // must not land in one project (which would share named volumes).
        let a = compose_project_name("usr_admin", "example.com");
        let b = compose_project_name("usr_bob", "example.com");
        assert_eq!(a, "amira_usr_admin_example-com");
        assert_ne!(a, b);

        // ...and one tenant's two domains stay separate too.
        assert_ne!(
            compose_project_name("usr_admin", "a.example.com"),
            compose_project_name("usr_admin", "b.example.com")
        );
    }

    #[test]
    fn compose_project_name_is_always_a_legal_compose_name() {
        for (user, domain) in [
            ("usr_admin", "Example.COM"),
            ("usr_x", "sub.dom-ain.co.uk"),
            ("usr_x", "xn--bcher-kva.example"),
            ("usr_x", &"a".repeat(300)),
            ("usr_x", "weird!$name#.com"),
        ] {
            let name = compose_project_name(user, domain);
            assert!(
                name.starts_with("amira_"),
                "must keep the leading-char guarantee: {name}"
            );
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-'),
                "compose requires [a-z0-9][a-z0-9_-]*: {name}"
            );
            // The tenant segment is never truncated, so the namespace holds.
            assert!(name.starts_with(&format!("amira_{user}_")), "{name}");
            assert!(name.len() <= 6 + user.len() + 1 + 100, "{name}");
        }
    }

    #[test]
    fn accepts_minimal_compose_and_injects_hardening() {
        let out = sanitize(MINIMAL).expect("minimal compose is accepted");
        let doc: serde_yaml::Value = serde_yaml::from_str(&out).unwrap();
        let web = doc
            .get("services")
            .and_then(|s| s.get("web"))
            .expect("web service survived");

        assert_eq!(web.get("user").and_then(|v| v.as_str()), Some("1001:1002"));
        assert_eq!(
            web.get("security_opt")
                .and_then(|v| v.as_sequence())
                .and_then(|s| s.first())
                .and_then(|v| v.as_str()),
            Some("no-new-privileges:true")
        );
        assert_eq!(
            web.get("cap_drop")
                .and_then(|v| v.as_sequence())
                .and_then(|s| s.first())
                .and_then(|v| v.as_str()),
            Some("ALL")
        );
        assert_eq!(
            web.get("image").and_then(|v| v.as_str()),
            Some("nginx:1.27-alpine")
        );
    }

    #[test]
    fn rejects_forbidden_service_keys() {
        let forbidden = [
            "privileged: true",
            "privileged: yes",
            "cap_add: [SYS_ADMIN]",
            "cap_add: [NET_BIND_SERVICE]",
            "security_opt: [\"seccomp:unconfined\"]",
            "devices: [\"/dev/sda:/dev/sda\"]",
            "pid: host",
            "ipc: host",
            "network_mode: host",
            "network_mode: bridge",
            "userns_mode: host",
            "cgroup_parent: /",
            "sysctls: {net.ipv4.ip_forward: 1}",
            "group_add: [docker]",
            "device_cgroup_rules: [\"c 1:3 rwm\"]",
            "extra_hosts: [\"host:127.0.0.1\"]",
        ];

        for clause in forbidden {
            let yaml = format!("services:\n  web:\n    image: nginx\n    {clause}\n");
            let err = sanitize(&yaml)
                .expect_err(&format!("'{clause}' must be rejected"));
            assert!(
                format!("{err:?}").contains("not an allowed compose key"),
                "'{clause}' rejected for the wrong reason: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_unknown_top_level_key() {
        let err = sanitize("services:\n  web:\n    image: nginx\nconfigs:\n  a: {}\n")
            .expect_err("unknown top-level key must be rejected");
        assert!(format!("{err:?}").contains("top-level key"), "{err:?}");
    }

    #[test]
    fn keeps_extension_top_level_keys() {
        let out = sanitize("x-shared: &a {}\nservices:\n  web:\n    image: nginx\n")
            .expect("x-* keys are kept");
        assert!(out.contains("x-shared"));
    }

    #[test]
    fn rejects_bind_mount_outside_home() {
        for mount in ["/:/host", "/home:/h", "/etc:/etc", "/var/run/docker.sock:/s"] {
            let yaml =
                format!("services:\n  web:\n    image: nginx\n    volumes:\n      - \"{mount}\"\n");
            let err = sanitize(&yaml).expect_err(&format!("'{mount}' must be rejected"));
            assert!(
                format!("{err:?}").contains("must be under"),
                "'{mount}' rejected for the wrong reason: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_long_form_bind_outside_home() {
        let yaml = "services:\n  web:\n    image: nginx\n    volumes:\n      - type: bind\n        source: /\n        target: /host\n";
        let err = sanitize(yaml).expect_err("long-form bind escape must be rejected");
        assert!(format!("{err:?}").contains("must be under"), "{err:?}");
    }

    #[test]
    fn rejects_symlinked_bind_source() {
        let (_guard, home, compose_dir) = tenant();
        let link = home.join("data");
        symlink("/", &link).unwrap();

        let yaml = format!(
            "services:\n  web:\n    image: nginx\n    volumes:\n      - \"{}:/data\"\n",
            link.display()
        );
        let err = sanitize_compose_yaml(&yaml, &HashMap::new(), &compose_dir, &home, UID, GID)
            .expect_err("symlinked bind source must be rejected");
        assert!(format!("{err:?}").contains("symlink"), "{err:?}");
    }

    #[test]
    fn accepts_relative_bind_and_named_volume() {
        let (_guard, home, compose_dir) = tenant();
        let yaml = "services:\n  web:\n    image: nginx\n    volumes:\n      - \"./data:/data\"\n      - \"dbdata:/var/lib/db\"\nvolumes:\n  dbdata:\n";
        let out = sanitize_compose_yaml(yaml, &HashMap::new(), &compose_dir, &home, UID, GID).expect("accepted");

        // The relative bind is rewritten to its resolved absolute path.
        assert!(
            out.contains(&format!("{}/data:/data", compose_dir.display())),
            "relative bind not resolved: {out}"
        );
        assert!(out.contains("dbdata:/var/lib/db"), "{out}");
    }

    #[test]
    fn rejects_relative_bind_escaping_the_project() {
        let (_guard, home, compose_dir) = tenant();
        let yaml = "services:\n  web:\n    image: nginx\n    volumes:\n      - \"../../../../etc:/etc\"\n";
        assert!(sanitize_compose_yaml(yaml, &HashMap::new(), &compose_dir, &home, UID, GID).is_err());
    }

    #[test]
    fn rejects_named_volume_with_driver_opts_bind() {
        let yaml = "services:\n  web:\n    image: nginx\n    volumes:\n      - \"escape:/host\"\nvolumes:\n  escape:\n    driver: local\n    driver_opts:\n      type: none\n      device: /\n      o: bind\n";
        let err = sanitize(yaml).expect_err("driver_opts bind must be rejected");
        assert!(format!("{err:?}").contains("driver_opts"), "{err:?}");
    }

    #[test]
    fn compose_published_ports_are_read_in_both_forms() {
        let yaml = "services:\n  web:\n    ports:\n      - \"127.0.0.1:18092:80\"\n  api:\n    ports:\n      - host_ip: 127.0.0.1\n        published: 18093\n        target: 3000\n";
        assert_eq!(super::compose_published_ports(yaml), vec![18092, 18093]);
        assert!(super::compose_published_ports("not: [yaml").is_empty());
    }

    #[test]
    fn rejects_non_loopback_published_port() {
        for spec in ["8080:80", "0.0.0.0:8080:80", "80"] {
            let yaml =
                format!("services:\n  web:\n    image: nginx\n    ports:\n      - \"{spec}\"\n");
            let err = sanitize(&yaml).expect_err(&format!("'{spec}' must be rejected"));
            assert!(format!("{err:?}").contains("loopback"), "{err:?}");
        }
    }

    #[test]
    fn rejects_privileged_host_port() {
        let yaml = "services:\n  web:\n    image: nginx\n    ports:\n      - \"127.0.0.1:80:80\"\n";
        let err = sanitize(yaml).expect_err("privileged host port must be rejected");
        assert!(format!("{err:?}").contains("1024-65535"), "{err:?}");
    }

    #[test]
    fn accepts_root_user_without_bind_mounts_and_adds_minimal_caps() {
        for value in ["\"0:0\"", "0", "root"] {
            let yaml = format!("services:\n  web:\n    image: nginx\n    user: {value}\n");
            let out = sanitize(&yaml).expect("root without binds is allowed");
            let doc: serde_yaml::Value = serde_yaml::from_str(&out).unwrap();
            let web = &doc["services"]["web"];

            // The tenant's own root override survives — no uid pin injected.
            assert_eq!(compose_user_is_root(&web["user"]), true, "{out}");
            assert_eq!(
                web.get("cap_drop")
                    .and_then(|v| v.as_sequence())
                    .map(|s| s.len()),
                Some(1),
                "{out}"
            );
            let caps: Vec<&str> = web["cap_add"]
                .as_sequence()
                .expect("cap_add injected")
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(caps, DOCKER_ROOT_CAPS, "{out}");
            assert!(out.contains("no-new-privileges"), "{out}");
        }
    }

    #[test]
    fn accepts_root_user_with_a_named_volume() {
        let yaml = r#"
services:
  db:
    image: mysql:8
    user: root
    volumes:
      - dbdata:/var/lib/mysql
volumes:
  dbdata:
"#;
        let out = sanitize(yaml).expect("root + named volume is allowed");
        assert!(out.contains("dbdata:/var/lib/mysql"), "{out}");
        assert!(out.contains("DAC_OVERRIDE"), "{out}");
    }

    #[test]
    fn rejects_root_user_with_a_bind_mount() {
        for volume in [
            "- ./site:/app",
            "- type: bind\n        source: ./site\n        target: /app",
        ] {
            let yaml = format!(
                "services:\n  web:\n    image: nginx\n    user: \"0\"\n    volumes:\n      {volume}\n"
            );
            let err = sanitize(&yaml).expect_err("root + bind mount must be rejected");
            let msg = format!("{err:?}");
            assert!(msg.contains("running as root may not bind-mount"), "{msg}");
        }
    }

    #[test]
    fn root_user_with_bind_mount_is_rejected_regardless_of_key_order() {
        let yaml = r#"
services:
  web:
    image: nginx
    volumes:
      - ./site:/app
    user: root
"#;
        let err = sanitize(yaml).expect_err("key order must not matter");
        assert!(
            format!("{err:?}").contains("running as root may not bind-mount"),
            "{err:?}"
        );
    }

    #[test]
    fn anonymous_volume_is_not_treated_as_a_bind_mount() {
        let yaml = r#"
services:
  web:
    image: nginx
    user: root
    volumes:
      - /var/cache/nginx
"#;
        let out = sanitize(yaml).expect("anonymous volume is not a host bind");
        assert!(out.contains("NET_BIND_SERVICE"), "{out}");
    }

    #[test]
    fn non_root_service_gets_no_cap_add() {
        let out = sanitize(MINIMAL).expect("minimal compose is accepted");
        assert!(!out.contains("cap_add"), "{out}");
    }

    #[test]
    fn keeps_explicit_non_root_user() {
        let yaml = "services:\n  web:\n    image: nginx\n    user: \"33:33\"\n";
        let out = sanitize(yaml).expect("non-root override is allowed");
        assert!(out.contains("33:33"), "{out}");
    }

    #[test]
    fn rejects_build_context_outside_home() {
        let yaml = "services:\n  web:\n    build:\n      context: /etc\n";
        let err = sanitize(yaml).expect_err("outside-home build context must be rejected");
        assert!(format!("{err:?}").contains("build context"), "{err:?}");
    }

    #[test]
    fn rejects_service_without_image_or_build() {
        let err = sanitize("services:\n  web:\n    command: sleep 1\n")
            .expect_err("service needs image or build");
        assert!(format!("{err:?}").contains("must set 'image' or 'build'"), "{err:?}");
    }

    #[test]
    fn rejects_compose_without_services() {
        assert!(sanitize("volumes:\n  data:\n").is_err());
        assert!(sanitize("services: {}\n").is_err());
    }

    // ── Variable interpolation ──────────────────────────────────────

    fn sanitize_env(yaml: &str, dotenv: &str) -> Result<String, AppError> {
        let (_guard, home, compose_dir) = tenant();
        let env = parse_compose_dotenv(dotenv)?;
        sanitize_compose_yaml(yaml, &env, &compose_dir, &home, UID, GID)
    }

    const BIND: &str = "    volumes:\n      - ./site:/app\n";

    #[test]
    fn root_user_hidden_in_a_variable_is_still_root() {
        // `${U:-0}` with no U defaults to 0; `${U}` with U=0:0 is root too.
        for (user, dotenv) in [("\"${U:-0}\"", ""), ("\"${U}\"", "U=0:0"), ("$U", "U=root")] {
            let yaml = format!("services:\n  web:\n    image: nginx\n    user: {user}\n{BIND}");
            let err = sanitize_env(&yaml, dotenv).expect_err(&format!("{user} must be root"));
            assert!(
                format!("{err:?}").contains("running as root may not bind-mount"),
                "{user}: {err:?}"
            );
        }
    }

    #[test]
    fn numeric_root_spellings_are_root() {
        for user in ["\"00\"", "\"000:1000\"", "ROOT", "0"] {
            let yaml = format!("services:\n  web:\n    image: nginx\n    user: {user}\n{BIND}");
            let err = sanitize(&yaml).expect_err(&format!("{user} must be root"));
            assert!(format!("{err:?}").contains("running as root"), "{user}: {err:?}");
        }
    }

    #[test]
    fn bind_mount_pins_the_tenant_uid_even_with_another_user() {
        // A name may be uid 0 inside the image; another uid writes through
        // the bind as that host uid. Both are refused with a bind mount.
        for user in ["\"33:33\"", "app", "\"1001:0\""] {
            let yaml = format!("services:\n  web:\n    image: nginx\n    user: {user}\n{BIND}");
            let err = sanitize(&yaml).expect_err(&format!("{user} + bind must be refused"));
            assert!(format!("{err:?}").contains("site's own user"), "{user}: {err:?}");
        }
        // The tenant's own uid is fine, and is normalised to uid:gid.
        let yaml = format!("services:\n  web:\n    image: nginx\n    user: \"1001\"\n{BIND}");
        let out = sanitize(&yaml).expect("own uid is allowed");
        assert!(out.contains("user: 1001:1002"), "{out}");
    }

    #[test]
    fn malformed_user_values_are_refused() {
        for user in ["\" 0\"", "\"-1\"", "\"a:b:c\"", "\":\"", "1.5", "\"99999999999\""] {
            let yaml = format!("services:\n  web:\n    image: nginx\n    user: {user}\n");
            assert!(sanitize(&yaml).is_err(), "{user} must be refused");
        }
    }

    #[test]
    fn bind_source_from_a_variable_is_validated_after_expansion() {
        let yaml = "services:\n  web:\n    image: nginx\n    volumes:\n      - type: bind\n        source: \"${V}\"\n        target: /mnt\n";
        let err = sanitize_env(yaml, "V=../../../..").expect_err("escape via variable");
        let msg = format!("{err:?}");
        assert!(msg.contains("must be under") || msg.contains("'..'"), "{msg}");

        let short = "services:\n  web:\n    image: nginx\n    volumes:\n      - \"${V:-/etc}:/mnt\"\n";
        assert!(sanitize_env(short, "").is_err(), "default to /etc must be refused");
    }

    #[test]
    fn undefined_variables_and_stray_dollars_are_refused() {
        for value in ["\"${NOPE}\"", "\"$NOPE\"", "\"a$\"", "\"${\"", "\"$1\"", "\"${U:?set it}\""] {
            let yaml = format!("services:\n  web:\n    image: nginx\n    command: {value}\n");
            assert!(sanitize(&yaml).is_err(), "{value} must be refused");
        }
        let err = sanitize("services:\n  web:\n    image: \"${IMG}\"\n").expect_err("undefined");
        assert!(format!("{err:?}").contains("not defined"), "{err:?}");
    }

    #[test]
    fn dollar_in_a_key_is_refused() {
        let yaml = "services:\n  web:\n    image: nginx\n    environment:\n      \"${K}\": v\n";
        assert!(sanitize_env(yaml, "K=X").is_err());
    }

    #[test]
    fn expanded_values_are_escaped_so_compose_cannot_expand_them_again() {
        let yaml = "services:\n  web:\n    image: \"nginx:${TAG:-1.27}\"\n    environment:\n      PASS: \"${PASS}\"\n      LIT: \"a$$b\"\n";
        let out = sanitize_env(yaml, "PASS='p$HOME'\n").expect("accepted");
        let doc: serde_yaml::Value = serde_yaml::from_str(&out).unwrap();
        let web = &doc["services"]["web"];
        assert_eq!(web["image"].as_str(), Some("nginx:1.27"), "{out}");
        // Every `$` is doubled: compose turns `$$` back into exactly one `$`.
        assert_eq!(web["environment"]["PASS"].as_str(), Some("p$$HOME"), "{out}");
        assert_eq!(web["environment"]["LIT"].as_str(), Some("a$$b"), "{out}");
    }

    #[test]
    fn dotenv_parsing_follows_compose() {
        let env = parse_compose_dotenv(
            "# comment\n\nexport A=1\nB = two words # trailing\nC='lit $A'\nD=\"x${A}y\\n\"\nE=${A}${A}\nF=a#b\nBARE\n",
        )
        .expect("parses");
        assert_eq!(env["A"], "1");
        assert_eq!(env["B"], "two words");
        assert_eq!(env["C"], "lit $A");
        assert_eq!(env["D"], "x1y\n");
        assert_eq!(env["E"], "11");
        assert_eq!(env["F"], "a#b");
        assert!(!env.contains_key("BARE"));
        assert!(parse_compose_dotenv("1BAD=x").is_err());
        assert!(parse_compose_dotenv("A=\"open").is_err());
        assert!(parse_compose_dotenv("A=$UNDEFINED").is_err());
    }

    #[test]
    fn interpolation_operators() {
        let mut env = HashMap::new();
        env.insert("SET".to_owned(), "v".to_owned());
        env.insert("EMPTY".to_owned(), String::new());
        let i = |s: &str| interpolate_compose_str(s, &env, 0);
        assert_eq!(i("${SET:-d}").unwrap(), "v");
        assert_eq!(i("${EMPTY:-d}").unwrap(), "d");
        assert_eq!(i("${EMPTY-d}").unwrap(), "");
        assert_eq!(i("${UNSET-d}").unwrap(), "d");
        assert_eq!(i("${SET:+alt}").unwrap(), "alt");
        assert_eq!(i("${EMPTY:+alt}").unwrap(), "");
        assert_eq!(i("${EMPTY+alt}").unwrap(), "alt");
        assert_eq!(i("${UNSET:-${SET}}").unwrap(), "v");
        assert_eq!(i("$$SET").unwrap(), "$SET");
        assert!(i("${EMPTY:?need}").is_err());
        assert!(i("${UNSET?need}").is_err());
        assert!(i("${UNSET:-${ALSO_UNSET}}").is_err());
    }

    #[test]
    fn compose_bind_sources_lists_absolute_binds_only() {
        let (_guard, home, compose_dir) = tenant();
        let yaml = "services:\n  web:\n    image: nginx\n    volumes:\n      - ./data:/data\n      - named:/n\n      - type: bind\n        source: ./b\n        target: /b\nvolumes:\n  named:\n";
        let out = sanitize_compose_yaml(yaml, &HashMap::new(), &compose_dir, &home, UID, GID)
            .expect("accepted");
        let sources = compose_bind_sources(&out);
        assert_eq!(
            sources,
            vec![
                format!("{}/data", compose_dir.display()),
                format!("{}/b", compose_dir.display())
            ]
        );
    }
}

#[cfg(test)]
mod deploy_detection_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn next_js_runs_through_npm_start() {
        let pkg = json!({"scripts": {"build": "next build", "start": "next start"}, "dependencies": {"next": "15"}});
        assert_eq!(choose_node_entry(Some(&pkg), &|_| false), crate::services::pm2::NPM_START);
        // Even when an index.js happens to exist, the start script decides.
        assert_eq!(choose_node_entry(Some(&pkg), &|c| c == "index.js"), crate::services::pm2::NPM_START);
    }

    #[test]
    fn node_file_start_scripts_and_main_are_run_directly() {
        let pkg = json!({"main": "lib/app", "scripts": {"start": "node --env-file=.env server.js"}});
        assert_eq!(choose_node_entry(Some(&pkg), &|c| c == "server.js"), "server.js");
        assert_eq!(choose_node_entry(Some(&pkg), &|c| c == "lib/app.js"), "lib/app.js");
        // Declared file missing: npm start (the script knows best).
        assert_eq!(choose_node_entry(Some(&pkg), &|_| false), crate::services::pm2::NPM_START);
        // No package.json scripts: a common file name.
        assert_eq!(choose_node_entry(None, &|c| c == "app.js"), "app.js");
        assert_eq!(choose_node_entry(None, &|_| false), "index.js");
    }

    fn py(files: &[(&str, &str)]) -> PythonServe {
        let paths: Vec<String> = files.iter().map(|(p, _)| (*p).to_owned()).collect();
        let contents: HashMap<String, String> = files.iter().map(|(p, c)| ((*p).to_owned(), (*c).to_owned())).collect();
        detect_python_app(&paths, &contents)
    }

    #[test]
    fn fastapi_runs_on_uvicorn_with_the_right_module() {
        let d = py(&[("main.py", "from fastapi import FastAPI\napi: FastAPI = FastAPI(title='x')\n"), ("requirements.txt", "fastapi==0.115\nuvicorn")]);
        assert_eq!(d, PythonServe { asgi: true, module: "main:api".into(), label: "FastAPI" });
        let d = py(&[("app/main.py", "import fastapi\napp = fastapi.FastAPI()\n"), ("app/__init__.py", "")]);
        assert_eq!((d.asgi, d.module.as_str()), (true, "app.main:app"));
        // Only the requirement tells: still ASGI, module by convention.
        let d = py(&[("main.py", "from routes import build\napp = build()\n"), ("requirements.txt", "FastAPI>=0.100")]);
        assert_eq!((d.asgi, d.module.as_str()), (true, "main:app"));
    }

    #[test]
    fn django_uses_its_project_wsgi_module() {
        let d = py(&[
            ("manage.py", "os.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"mysite.settings\")"),
            ("blog/wsgi.py", ""),
            ("mysite/wsgi.py", "application = get_wsgi_application()"),
            ("requirements.txt", "Django>=5"),
        ]);
        assert_eq!(d, PythonServe { asgi: false, module: "mysite.wsgi:application".into(), label: "Django" });
    }

    #[test]
    fn flask_keeps_working() {
        let d = py(&[("app.py", "from flask import Flask\nserver = Flask(__name__)\n"), ("requirements.txt", "flask\nflask-cors")]);
        assert_eq!(d, PythonServe { asgi: false, module: "app:server".into(), label: "Flask" });
        let d = py(&[("app.py", "x"), ("requirements.txt", "flask")]);
        assert_eq!((d.asgi, d.module.as_str()), (false, "app:app"));
        // "flask-fastapi-bridge" is not FastAPI; indented assignments are not module level.
        assert!(!mentions_package("flask-fastapi-bridge", "fastapi"));
        assert_eq!(assigned_object("def f():\n    app = FastAPI()\n", &["FastAPI"]), None);
        assert_eq!(assigned_object("x == FastAPI()\n", &["FastAPI"]), None);
    }

    #[test]
    fn python_entry_points_are_parsed() {
        assert_eq!(parse_python_entry("main:app").unwrap(), (None, "main:app".into()));
        assert_eq!(parse_python_entry("uvicorn main:app").unwrap(), (Some(true), "main:app".into()));
        assert_eq!(parse_python_entry("gunicorn mysite.wsgi").unwrap(), (Some(false), "mysite.wsgi:application".into()));
        assert_eq!(parse_python_entry("main").unwrap(), (None, "main:app".into()));
        // A file name is its module.
        assert_eq!(parse_python_entry("app.py").unwrap(), (None, "app:app".into()));
        assert_eq!(parse_python_entry("app/main.py:api").unwrap(), (None, "app.main:api".into()));
        assert!(parse_python_entry("../x.py").is_err());
        assert!(parse_python_entry("main:app; rm -rf /").is_err());
        assert!(parse_python_entry("uvicorn main:app --reload").is_err());
        assert!(parse_python_entry("-m:app").is_err());
    }
}

#[cfg(test)]
mod archive_has_file_tests {
    use base64::Engine;

    fn tgz(names: &[String]) -> String {
        let mut out = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut out, flate2::Compression::fast());
            let mut b = tar::Builder::new(gz);
            for n in names {
                let mut h = tar::Header::new_gnu();
                h.set_size(0);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, n, std::io::empty()).unwrap();
            }
            b.into_inner().unwrap().finish().unwrap();
        }
        base64::engine::general_purpose::STANDARD.encode(out)
    }

    /// The composer.json probe stops at MAX_ARCHIVE_ENTRIES.
    #[test]
    fn composer_probe_is_bounded() {
        let small = tgz(&["index.php".into(), "composer.json".into()]);
        assert!(super::archive_has_file(&small, "composer.json").unwrap());
        let many: Vec<String> = (0..=super::MAX_ARCHIVE_ENTRIES).map(|i| format!("f{i}")).collect();
        assert!(super::archive_has_file(&tgz(&many), "composer.json").is_err());
    }
}
