//! MCP tools for Docker container lifecycle management.
//!
//! Exposes stop, start, restart, remove, inspect, stats, rebuild,
//! environment update, image build, and system prune operations.

use std::path::Component;
use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::AppError;
use crate::models::docker::DockerContainer;
use crate::models::AuthUser;
use crate::services::docker;
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{resolve_encryption_key, schema, str_map_type, str_type};

/// Maximum Dockerfile content size (1 MB).
const MAX_DOCKERFILE_SIZE: usize = 1_048_576;
/// Maximum aggregate build context size (10 MB).
const MAX_BUILD_CONTEXT_SIZE: usize = 10_485_760;
/// Docker build timeout (10 minutes).
const BUILD_TIMEOUT_SECS: u64 = 600;
/// `BUILD_TIMEOUT_SECS` as the `timeout(1)` argument. The panel has no root
/// `kill` grant, and the build's `sudo` / `docker` processes are root-owned, so
/// the deadline is enforced by a root `timeout -k 10 600 docker build ...`
/// (TERM, then KILL 10 s later) — that exact argv is the sudoers rule.
const BUILD_TIMEOUT_ARG: &str = "600";

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "docker_stop".into(),
            description: "Stop a running Docker container.".into(),
            input_schema: schema(
                &[("container_name", "Docker container name", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "docker_start".into(),
            description: "Start a stopped Docker container.".into(),
            input_schema: schema(
                &[("container_name", "Docker container name", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "docker_restart".into(),
            description: "Restart a Docker container.".into(),
            input_schema: schema(
                &[("container_name", "Docker container name", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "docker_remove".into(),
            description: "Delete a Docker container permanently. A running container is \
                stopped first, and it disappears from the panel."
                .into(),
            input_schema: schema(
                &[("container_name", "Docker container name", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "docker_inspect".into(),
            description: "Get detailed information about a Docker container \
                including image, ports, status, volumes, resource limits, \
                and build info. Environment variable values are redacted."
                .into(),
            input_schema: schema(
                &[("container_name", "Docker container name", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "docker_stats".into(),
            description: "Get live resource usage stats for a running Docker container. \
                Returns CPU percentage, memory usage/limit, and network I/O."
                .into(),
            input_schema: schema(
                &[("container_name", "Docker container name", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "docker_rebuild".into(),
            description: "Rebuild a Docker container from its current settings. \
                For image-based containers: removes and recreates with same config. \
                For Dockerfile containers: triggers a full build and deploy."
                .into(),
            input_schema: schema(
                &[("container_name", "Docker container name", str_type())],
                &[],
            ),
        },
        ToolDef {
            name: "docker_update_env".into(),
            description: "Update environment variables on a Docker container. \
                Merges new vars with existing ones (set a value to empty string to remove). \
                Rebuilds the container to apply changes."
                .into(),
            input_schema: schema(
                &[
                    ("container_name", "Docker container name", str_type()),
                    (
                        "env_vars",
                        "Environment variables as key-value object",
                        str_map_type(),
                    ),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "docker_prune".into(),
            description: "Clean up unused Docker resources to free disk space (admin only). kind: \
                'dangling_images' (default: untagged leftovers and dangling build cache, plus \
                unused networks), 'unused_images' (every image no container uses), 'build_cache' \
                (all of it), 'networks', or 'all'. Never removes a container (running or stopped) \
                or a volume."
                .into(),
            input_schema: schema(
                &[],
                &[(
                    "kind",
                    "dangling_images | unused_images | build_cache | networks | all",
                    str_type(),
                )],
            ),
        },
        ToolDef {
            name: "docker_engine_info".into(),
            description: "Docker engine overview (admin only): version, containerd, disk usage \
                of images / containers / volumes / build cache with reclaimable space, and \
                whether a Docker package update is pending and installed automatically."
                .into(),
            input_schema: schema(&[], &[]),
        },
        ToolDef {
            name: "docker_build_image".into(),
            description: "Build a Docker image from a Dockerfile. Provide the Dockerfile \
                content and optional additional files for build context. Returns the \
                built image tag. Max 1MB Dockerfile, 10MB total context, 10min timeout."
                .into(),
            input_schema: schema(
                &[
                    (
                        "image_name",
                        "Name for the built image (e.g. 'myapp')",
                        str_type(),
                    ),
                    ("dockerfile", "Dockerfile content", str_type()),
                ],
                &[
                    ("tag", "Image tag (default: 'latest')", str_type()),
                    (
                        "files",
                        "Additional build context files as path→content map",
                        str_map_type(),
                    ),
                ],
            ),
        },
    ]
}

// ── Helpers ───────────────────────────────────────────────────────────────

/// Resolve a container by name with ownership check.
pub(super) async fn resolve_container(
    name: &str,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<DockerContainer, AppError> {
    sqlx::query_as::<_, DockerContainer>(
        "SELECT * FROM docker_containers WHERE name = $1 AND account_id = $2 AND status != 'deleted'",
    )
    .bind(name)
    .bind(user.id)
    .fetch_optional(&state.db)
    .await?
    .ok_or(AppError::NotFound)
}

fn require_container_name(args: &Value) -> Result<&str, AppError> {
    args.get("container_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("container_name is required".into()))
}

/// Validate env var key: non-empty, alphanumeric + underscore, no leading digit.
fn validate_env_key(key: &str) -> Result<(), AppError> {
    if key.is_empty()
        || key.len() > 256
        || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || key.starts_with(|c: char| c.is_ascii_digit())
    {
        return Err(AppError::BadRequest(format!(
            "invalid env var key: {key}. Must be alphanumeric/underscore, no leading digit"
        )));
    }
    Ok(())
}

/// Validate a build context file path using Path components.
fn validate_build_path(path: &str) -> Result<(), AppError> {
    let p = std::path::Path::new(path);
    if p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AppError::BadRequest(format!("invalid file path: {path}")));
    }
    Ok(())
}

/// Clean up a build directory, logging but not failing on errors.
async fn cleanup_build_dir(dir: &std::path::Path) {
    if dir.exists() {
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
}

// ── Handlers ──────────────────────────────────────────────────────────────

pub async fn docker_stop(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let name = require_container_name(&args)?;
    let container = resolve_container(name, user, state).await?;
    let updated = docker::stop_container(&state.db, container.id, user.id).await?;
    crate::mcp::secret_output::container_result(&updated)
}

pub async fn docker_start(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let name = require_container_name(&args)?;
    let container = resolve_container(name, user, state).await?;
    let updated = docker::start_container(&state.db, container.id, user.id).await?;
    crate::mcp::secret_output::container_result(&updated)
}

pub async fn docker_restart(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let name = require_container_name(&args)?;
    let container = resolve_container(name, user, state).await?;
    let updated = docker::restart_container(&state.db, container.id, user.id).await?;
    crate::services::domains::repair_site_of_container(&state.db, &state.config.paths, container.id).await;
    crate::mcp::secret_output::container_result(&updated)
}

pub async fn docker_remove(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let name = require_container_name(&args)?;
    let container = match resolve_container(name, user, state).await {
        Ok(c) => c,
        Err(e) => {
            // A Docker Compose stack, named by its project or its domain.
            if let Some(stack) = crate::services::compose_stacks::find_for(&state.db, user, name).await? {
                let log = crate::services::compose_stacks::take_down(&state.db, &stack).await?;
                return Ok(ToolsCallResult::json(&json!({
                    "status": "removed",
                    "compose_project": stack.project_name,
                    "domain": stack.domain,
                    "note": "named volumes are kept",
                    "output": log,
                })));
            }
            return Err(e);
        }
    };
    // MCP `docker_remove` keeps named volumes: an agent removing a container
    // must not silently destroy a database's data directory. Reclaiming them
    // is an explicit REST call (DELETE /docker/volumes/{name}).
    docker::delete_container(&state.db, container.id, user.id, false, Some(&state.config.paths)).await?;
    crate::services::load_balancer::spawn_recheck_loopback_backends(state.db.clone(), state.config.paths.clone());
    Ok(ToolsCallResult::json(&json!({
        "status": "removed",
        "container_name": name,
    })))
}

pub async fn docker_inspect(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let name = require_container_name(&args)?;
    let container = resolve_container(name, user, state).await?;

    // Every env value hidden (secret_output::MASKED).
    crate::mcp::secret_output::container_result(&container)
}

pub async fn docker_stats(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let name = require_container_name(&args)?;
    let container = resolve_container(name, user, state).await?;
    let stats = docker::get_stats(&state.db, container.id, user.id).await?;
    Ok(ToolsCallResult::json(&stats))
}

pub async fn docker_rebuild(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let name = require_container_name(&args)?;
    let container = resolve_container(name, user, state).await?;
    let encryption_key = resolve_encryption_key(state);
    let updated = docker::rebuild_container(
        &state.db,
        container.id,
        user.id,
        encryption_key.as_ref(),
        Some(state.docker_build_semaphore.clone()),
    )
    .await?;
    crate::services::domains::repair_site_of_container(&state.db, &state.config.paths, container.id).await;
    crate::mcp::secret_output::container_result(&updated)
}

pub async fn docker_update_env(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    let name = require_container_name(&args)?;
    let new_env = args
        .get("env_vars")
        .ok_or_else(|| AppError::BadRequest("env_vars is required".into()))?;

    let container = resolve_container(name, user, state).await?;

    let new_obj = new_env
        .as_object()
        .cloned()
        .ok_or_else(|| AppError::BadRequest("env_vars must be a JSON object".into()))?;
    let merged_value = Value::Object(merge_env_update(container.env_vars.as_ref(), new_obj)?);

    // Update env_vars in the database with account_id guard.
    sqlx::query(
        "UPDATE docker_containers SET env_vars = $1, updated_at = NOW() WHERE id = $2 AND account_id = $3",
    )
    .bind(&merged_value)
    .bind(container.id)
    .bind(user.id)
    .execute(&state.db)
    .await?;

    // Rebuild to apply the new env vars.
    let encryption_key = resolve_encryption_key(state);
    let updated = docker::rebuild_container(
        &state.db,
        container.id,
        user.id,
        encryption_key.as_ref(),
        Some(state.docker_build_semaphore.clone()),
    )
    .await?;
    crate::services::domains::repair_site_of_container(&state.db, &state.config.paths, container.id).await;

    crate::mcp::secret_output::container_result(&updated)
}

/// The env a `docker_update_env` call stores: the stored env with the given
/// entries merged in. A placeholder ("[hidden secret: see the panel]",
/// "***") leaves the stored entry exactly as it is (an empty value
/// included); one for a name nothing stores is refused. A real empty string
/// removes the name; any other value replaces it. Pure.
fn merge_env_update(stored: Option<&Value>, update: serde_json::Map<String, Value>) -> Result<serde_json::Map<String, Value>, AppError> {
    let mut merged = stored.and_then(Value::as_object).cloned().unwrap_or_default();
    // Refuses a placeholder for a name without a stored value.
    let mut checked = update.clone();
    crate::mcp::secret_output::restore_placeholders(&mut checked, stored)?;
    for (key, val) in &update {
        validate_env_key(key)?;
        if crate::mcp::secret_output::is_placeholder(val) {
            continue;
        }
        if val.as_str().unwrap_or_default().is_empty() {
            merged.remove(key);
        } else {
            merged.insert(key.clone(), val.clone());
        }
    }
    Ok(merged)
}

#[cfg(test)]
mod env_update_tests {
    use super::merge_env_update;
    use serde_json::json;

    /// A placeholder keeps the stored value exactly, an empty one included;
    /// an explicit empty string still removes a name.
    #[test]
    fn a_placeholder_keeps_a_stored_empty_value_and_a_real_empty_removes() {
        let stored = json!({"EMPTY": "", "SECRET": "s3cr3t", "OLD": "x"});
        let update = json!({"EMPTY": "***", "SECRET": "[hidden secret: see the panel]", "OLD": "", "NEW": "1"});
        let out = merge_env_update(Some(&stored), update.as_object().unwrap().clone()).unwrap();
        assert_eq!(out.get("EMPTY"), Some(&json!("")), "the empty value is kept, not removed");
        assert_eq!(out.get("SECRET"), Some(&json!("s3cr3t")));
        assert!(!out.contains_key("OLD"), "an explicit empty string removes the name");
        assert_eq!(out.get("NEW"), Some(&json!("1")));
        // A placeholder for a name nothing stores: refused.
        let err = merge_env_update(Some(&stored), json!({"NOPE": "***"}).as_object().unwrap().clone());
        assert!(err.is_err());
    }
}

pub async fn docker_prune(
    args: Value,
    user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    use crate::services::docker_engine::{prune, PruneKind};

    if user.role != "admin" {
        return Ok(ToolsCallResult::error("Admin access required".to_owned()));
    }
    let kind = args
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("dangling_images");
    let kinds: Vec<PruneKind> = match kind {
        // The tool's original cleanup: dangling images and build cache,
        // unused networks.
        "dangling_images" => vec![PruneKind::DanglingImages, PruneKind::Networks],
        other => vec![serde_json::from_value(Value::String(other.to_owned())).map_err(|_| {
            AppError::BadRequest(
                "kind must be dangling_images, unused_images, build_cache, networks or all"
                    .into(),
            )
        })?],
    };
    let mut steps = Vec::new();
    for k in kinds {
        steps.extend(prune(k).await.steps);
    }
    Ok(ToolsCallResult::json(&json!({ "kind": kind, "steps": steps })))
}

pub async fn docker_engine_info(
    _args: Value,
    user: &AuthUser,
    _state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    if user.role != "admin" {
        return Ok(ToolsCallResult::error("Admin access required".to_owned()));
    }
    Ok(ToolsCallResult::json(
        &crate::services::docker_engine::engine_info().await?,
    ))
}

/// Maximum build output size returned to the user (64 KB).
/// Prevents leaking secrets from verbose build logs (ARG/ENV/RUN echo).
const MAX_BUILD_OUTPUT_SIZE: usize = 65_536;

/// Truncate build output to prevent leaking secrets from verbose build logs.
fn truncate_build_output(output: &str) -> String {
    if output.len() <= MAX_BUILD_OUTPUT_SIZE {
        output.to_owned()
    } else {
        let truncated = &output[..MAX_BUILD_OUTPUT_SIZE];
        format!("{truncated}\n... (output truncated at {MAX_BUILD_OUTPUT_SIZE} bytes)")
    }
}

pub async fn docker_build_image(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    // In a task of its own: the build slot, the
    // permit and the clean-up live until the build ended.
    let (user, state) = (user.clone(), state.clone());
    tokio::spawn(async move { docker_build_image_run(args, &user, &state).await })
        .await
        .map_err(|e| AppError::Internal(format!("the image build task failed: {e}")))?
}

async fn docker_build_image_run(
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    // The plan allows Docker (not the licence alone).
    crate::services::docker::docker_plan_limits(&state.db, user.id).await?;
    let image_name = args
        .get("image_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("image_name is required".into()))?;

    // Validate image name: alphanumeric, hyphens, underscores, dots only (no slashes).
    if image_name.is_empty()
        || image_name.len() > 128
        || !image_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
    {
        return Err(AppError::BadRequest(
            "image_name must be 1-128 alphanumeric characters (plus .-_)".into(),
        ));
    }

    let dockerfile = args
        .get("dockerfile")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("dockerfile is required".into()))?;

    // Enforce Dockerfile size limit.
    if dockerfile.len() > MAX_DOCKERFILE_SIZE {
        return Err(AppError::BadRequest(format!(
            "Dockerfile content exceeds {} byte limit",
            MAX_DOCKERFILE_SIZE
        )));
    }

    let tag = args.get("tag").and_then(|v| v.as_str()).unwrap_or("latest");

    // Validate tag.
    if tag.is_empty()
        || tag.len() > 100
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
    {
        return Err(AppError::BadRequest(
            "tag must be 1-100 alphanumeric characters (plus .-_)".into(),
        ));
    }

    // Namespace images per user to prevent image poisoning.
    let account_prefix = &user.id.to_string()[..8];
    let namespaced_image = format!("amira_{account_prefix}/{image_name}:{tag}");

    // One build per account, then a server-wide permit.
    let _slot = crate::services::docker::begin_account_build(user.id)?;
    // Acquire build semaphore to limit concurrent builds.
    let _permit = state
        .docker_build_semaphore
        .acquire()
        .await
        .map_err(|_| AppError::Internal("Build semaphore closed".into()))?;

    // Create a temp directory for build context.
    let build_id = uuid::Uuid::new_v4();
    let build_dir = std::path::PathBuf::from(format!("/tmp/amira_docker_build_{build_id}"));
    // 0700, as McpBuildDir.
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(&build_dir)
        .map_err(|e| AppError::Io(format!("failed to create build dir {}: {e}", build_dir.display())))?;

    // Write Dockerfile.
    let dockerfile_path = build_dir.join("Dockerfile");
    if let Err(e) = tokio::fs::write(&dockerfile_path, dockerfile.as_bytes()).await {
        cleanup_build_dir(&build_dir).await;
        return Err(AppError::Io(format!("failed to write Dockerfile: {e}")));
    }

    // Track total context size.
    let mut total_size = dockerfile.len();

    // Write additional context files if provided.
    if let Some(files) = args.get("files").and_then(|v| v.as_object()) {
        // Canonicalize build_dir now (must succeed since we just created it).
        let canonical_build = build_dir.canonicalize().map_err(|e| {
            let d = build_dir.clone();
            tokio::spawn(async move { cleanup_build_dir(&d).await });
            AppError::Internal(format!("failed to canonicalize build dir: {e}"))
        })?;

        for (path, content) in files {
            validate_build_path(path).map_err(|e| {
                let d = build_dir.clone();
                tokio::spawn(async move { cleanup_build_dir(&d).await });
                e
            })?;

            let content_str = content.as_str().unwrap_or_default();
            total_size += content_str.len();
            if total_size > MAX_BUILD_CONTEXT_SIZE {
                cleanup_build_dir(&build_dir).await;
                return Err(AppError::BadRequest(format!(
                    "total build context exceeds {} byte limit",
                    MAX_BUILD_CONTEXT_SIZE
                )));
            }

            let file_path = build_dir.join(path);

            // Create parent directories and verify path stays inside build_dir.
            if let Some(parent) = file_path.parent() {
                if let Err(e) = tokio::fs::create_dir_all(parent).await {
                    cleanup_build_dir(&build_dir).await;
                    return Err(AppError::Io(format!(
                        "failed to create directory for {path}: {e}"
                    )));
                }
                // Canonicalize MUST succeed — fail hard if it doesn't.
                let canonical_parent = parent.canonicalize().map_err(|e| {
                    let d = build_dir.clone();
                    tokio::spawn(async move { cleanup_build_dir(&d).await });
                    AppError::BadRequest(format!("path escapes build context: {path} ({e})"))
                })?;
                if !canonical_parent.starts_with(&canonical_build) {
                    cleanup_build_dir(&build_dir).await;
                    return Err(AppError::BadRequest(format!(
                        "path escapes build context: {path}"
                    )));
                }
            }

            if let Err(e) = tokio::fs::write(&file_path, content_str.as_bytes()).await {
                cleanup_build_dir(&build_dir).await;
                return Err(AppError::Io(format!("failed to write {path}: {e}")));
            }
        }
    }

    // The deadline is enforced as root by timeout(1) (see
    // BUILD_TIMEOUT_ARG): `sudo` and the docker CLI run as root, so the panel
    // cannot signal them itself.
    let account_arg = format!("--account={}", user.id);
    let child = crate::sudo::Sudo::new()
        .args([
            "timeout",
            "-k",
            "10",
            BUILD_TIMEOUT_ARG,
            crate::services::docker::DOCKER_GUARD,
            "build",
            // The account's full id: its own build cache.
            &account_arg,
            // Builds have network access (2026-11-06): Dockerfiles install
            // packages (apt, npm, cargo); with --network=none every such build
            // failed. The build sees only the files the caller supplied and the
            // container it makes has network anyway. An explicit flag keeps the
            // sudoers rule as narrow as before.
            "--network=default",
            "-t",
            &namespaced_image,
            build_dir.to_str().unwrap_or("."),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| {
            let d = build_dir.clone();
            tokio::spawn(async move { cleanup_build_dir(&d).await });
            AppError::SystemCommand(format!("failed to spawn docker build: {e}"))
        })?;

    // timeout(1) stops the build at BUILD_TIMEOUT_SECS (+10 s grace before
    // KILL); this outer deadline only guards against a wedged sudo.
    let build_result = tokio::time::timeout(
        std::time::Duration::from_secs(BUILD_TIMEOUT_SECS + 30),
        child.wait_with_output(),
    )
    .await;

    // Clean up build directory.
    cleanup_build_dir(&build_dir).await;

    match build_result {
        Err(_) => Err(AppError::SystemCommand(format!(
            "Docker build timed out after {BUILD_TIMEOUT_SECS}s"
        ))),
        Ok(Err(e)) => Err(AppError::SystemCommand(format!("docker build failed: {e}"))),
        // timeout(1) exits 124 after TERM and 137 when it had to KILL.
        Ok(Ok(output)) if matches!(output.status.code(), Some(124 | 137)) => {
            Err(AppError::SystemCommand(format!(
                "Docker build timed out after {BUILD_TIMEOUT_SECS}s"
            )))
        }
        Ok(Ok(output)) => {
            // Truncate build output to prevent secret leakage.
            let stdout = truncate_build_output(&String::from_utf8_lossy(&output.stdout));
            let stderr = truncate_build_output(&String::from_utf8_lossy(&output.stderr));

            if !output.status.success() {
                Ok(ToolsCallResult::json(&json!({
                    "status": "failed",
                    "image": namespaced_image,
                    "error": stderr,
                    "output": stdout,
                })))
            } else {
                Ok(ToolsCallResult::json(&json!({
                    "status": "built",
                    "image": namespaced_image,
                    "output": stdout,
                })))
            }
        }
    }
}

#[cfg(test)]
mod build_timeout_tests {
    use super::{BUILD_TIMEOUT_ARG, BUILD_TIMEOUT_SECS};

    #[test]
    fn timeout_argument_matches_the_deadline_and_sudoers_rule() {
        // installer/solo/lib/sudoers.sh pins `timeout -k 10 600`.
        assert_eq!(BUILD_TIMEOUT_ARG.parse::<u64>().ok(), Some(BUILD_TIMEOUT_SECS));
        assert_eq!(BUILD_TIMEOUT_ARG, "600");
    }
}
