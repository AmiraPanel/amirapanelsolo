//! Docker container management service.
//!
//! Manages the lifecycle of user Docker containers: create, start, stop,
//! restart, rebuild, delete, logs, and stats. Containers are run with
//! resource limits derived from the user's hosting plan and exposed on
//! localhost ports in the 13000-13999 range.

use sqlx::{PgPool, Postgres, Transaction};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::docker::{
    CreateDockerContainerRequest, CreateDockerfileContainerRequest, DockerContainer,
    DockerContainerStats, DockerDeployEvent, DockerWebhookInfo, SetupDockerGitDeployRequest,
    UpdateDockerContainerRequest,
};
use crate::models::Plan;
use crate::services::crypto;

/// Port range for Docker container port-forwarding.
const DOCKER_PORT_START: i32 = 13000;
const DOCKER_PORT_END: i32 = 13999;

/// Serializes container-limit checks and port reservation across API/MCP workers.
pub(crate) const DOCKER_CREATION_LOCK_ID: i64 = 7_283_947_102;

/// Capabilities granted to an opt-in `run_as_root` container.
///
/// `--cap-drop=ALL` still applies; these are added back because official images
/// (nginx, mysql, postgres, redis, ...) need them during startup to create
/// runtime directories, chown state and drop to their own service account.
/// Deliberately excluded: SYS_ADMIN, SYS_PTRACE, SYS_MODULE, MKNOD, NET_ADMIN,
/// NET_RAW, AUDIT_WRITE, SETPCAP and everything else that helps a container
/// escape or reach the host.
const ROOT_CONTAINER_CAPS: &[&str] = &[
    "CHOWN",
    "SETUID",
    "SETGID",
    "FOWNER",
    "DAC_OVERRIDE",
    "NET_BIND_SERVICE",
    "KILL",
];

// ── Input validation ────────────────────────────────────────────────

/// Validate container name: alphanumeric, hyphens, underscores, 1-100 chars.
fn validate_container_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::Validation(
            "Container name must be 1-100 characters".to_owned(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::Validation(
            "Container name may only contain letters, digits, hyphens, and underscores".to_owned(),
        ));
    }
    if name.starts_with('-') || name.starts_with('_') {
        return Err(AppError::Validation(
            "Container name must not start with a hyphen or underscore".to_owned(),
        ));
    }
    Ok(())
}

/// Validate Docker image name: no shell metacharacters.
fn validate_image(image: &str) -> Result<(), AppError> {
    if image.is_empty() || image.len() > 255 {
        return Err(AppError::Validation(
            "Image name must be 1-255 characters".to_owned(),
        ));
    }
    // Allow registry/repo format: alphanumeric, dots, hyphens, underscores, slashes.
    if !image
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ".-_/".contains(c))
    {
        return Err(AppError::Validation(
            "Image name contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validate tag name.
fn validate_tag(tag: &str) -> Result<(), AppError> {
    if tag.is_empty() || tag.len() > 100 {
        return Err(AppError::Validation(
            "Tag must be 1-100 characters".to_owned(),
        ));
    }
    if !tag
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
    {
        return Err(AppError::Validation(
            "Tag contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validate restart policy.
fn validate_restart_policy(policy: &str) -> Result<(), AppError> {
    match policy {
        "no" | "always" | "unless-stopped" | "on-failure" => Ok(()),
        _ => Err(AppError::Validation(
            "Restart policy must be one of: no, always, unless-stopped, on-failure".to_owned(),
        )),
    }
}

/// Validate env vars: keys are alphanumeric+underscore, values have no control chars.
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
        let val_str = match value.as_str() {
            Some(s) => s.to_owned(),
            None => value.to_string(),
        };
        if val_str.len() > 4096 {
            return Err(AppError::Validation(format!(
                "Env var '{key}' value exceeds 4096 character limit"
            )));
        }
        if val_str.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
            return Err(AppError::Validation(format!(
                "Env var '{key}' value contains control characters"
            )));
        }
        result.push((key.clone(), val_str));
    }
    Ok(result)
}

// ── Bind-mount safety ───────────────────────────────────────────────

/// Base directory tenant home directories live under.
///
/// This service has no `PathsConfig` handle; Solo always creates system users
/// under `/home` (the `PathsConfig::home_base` default).
const HOME_BASE: &str = "/home";

/// Canonical home directory of a tenant's system user.
///
/// Every bind-mount source must resolve to a location under this directory.
pub fn tenant_home_canonical(home_base: &str, system_user: &str) -> Result<PathBuf, AppError> {
    let home = Path::new(home_base).join(system_user);
    std::fs::canonicalize(&home).map_err(|_| {
        AppError::Validation(format!(
            "Account home directory {} is missing or inaccessible",
            home.display()
        ))
    })
}

/// Resolve a bind-mount source and prove it is safe to hand to Docker.
///
/// `docker create` only records the mount source as a *string*: the kernel
/// re-resolves it on every `docker start` and on every `--restart` respawn.
/// Canonicalizing once at create time is therefore not enough: the stored
/// path must still name the checked directory at every start. This walks
/// every path component below the account home with `symlink_metadata` and
/// refuses if any component is a symlink, then
/// requires the canonical path to be the walked path itself and to live under
/// `home_canon`.
///
/// With `allow_missing`, a path whose tail does not exist yet passes as
/// long as every existing component is symlink-free (Docker Compose creates
/// missing bind sources itself).
pub fn resolve_mount_source(
    host_path: &Path,
    home_canon: &Path,
    allow_missing: bool,
) -> Result<PathBuf, AppError> {
    if !host_path.is_absolute() {
        return Err(AppError::Validation(format!(
            "Volume host path must be absolute: {}",
            host_path.display()
        )));
    }

    let relative = host_path.strip_prefix(home_canon).map_err(|_| {
        AppError::Validation(format!(
            "Volume host path '{}' must be under {}",
            host_path.display(),
            home_canon.display()
        ))
    })?;

    let mut cursor = home_canon.to_path_buf();
    let mut missing = false;
    for component in relative.components() {
        let Component::Normal(segment) = component else {
            return Err(AppError::Validation(format!(
                "Volume host path '{}' must not contain '.' or '..' components",
                host_path.display()
            )));
        };
        cursor.push(segment);
        if missing {
            continue;
        }
        match std::fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(AppError::Validation(format!(
                        "Volume host path component '{}' is a symlink; bind-mount sources must be real directories under the account home",
                        cursor.display()
                    )));
                }
            }
            Err(_) if allow_missing => missing = true,
            Err(_) => {
                return Err(AppError::Validation(format!(
                    "Volume host path does not exist or is inaccessible: {}",
                    host_path.display()
                )))
            }
        }
    }

    if missing {
        return Ok(cursor);
    }

    let canonical = std::fs::canonicalize(&cursor).map_err(|_| {
        AppError::Validation(format!(
            "Volume host path does not exist or is inaccessible: {}",
            host_path.display()
        ))
    })?;
    if canonical != cursor || !canonical.starts_with(home_canon) {
        return Err(AppError::Validation(format!(
            "Volume host path '{}' resolves outside the account home",
            host_path.display()
        )));
    }

    Ok(canonical)
}

/// Whether a mount source names a host path rather than a Docker named volume.
///
/// Docker treats a source starting with `/`, `.` or `~` as a host path; every
/// other source is a named volume living under the daemon's own storage, which
/// carries no host DAC exposure.
fn is_bind_mount_source(source: &str) -> bool {
    source.starts_with('/') || source.starts_with('.') || source.starts_with('~')
}

/// Prefix of the named volumes an account creates: `amira-vol-<user>-`.
///
/// Docker named volumes share one flat, daemon-wide namespace. Compose
/// projects live under `amira_` (`amira_<user>_<domain>`, Compose then
/// adds `_<volume>`); standalone volumes under `amira-vol-`, so the two can
/// never meet, and the user ends at the first `-` (a system user never has
/// one: `^[a-z][a-z0-9_]{2,31}$`), so the prefix names exactly one account.
/// Earlier forms, still honoured for volumes that exist:
/// * `amira_<user>_<name>` (before 1.29): `usr_a` + `b_db` and `usr_a_b` +
///   `db` met; settled by the LONGEST matching user;
/// * `amira_<user>-<name>` (pre-release test builds): met a Compose volume of a
///   shorter user (`usr_a` + domain `b.example` = `amira_usr_a_b-example_…`);
///   honoured only where the account's own container record names it.
fn volume_prefix(system_user: &str) -> String {
    format!("amira-vol-{system_user}-")
}

/// Prefix of volumes created before 1.29 (`amira_<user>_`).
fn legacy_volume_prefix(system_user: &str) -> String {
    format!("amira_{system_user}_")
}

/// Prefix of the pre-release test builds' volumes (`amira_<user>-`).
fn dash_volume_prefix(system_user: &str) -> String {
    format!("amira_{system_user}-")
}

/// The account a volume name belongs to by its NAME alone: the new form
/// exactly, the pre-1.29 form by the longest matching user. The pre-release
/// `amira_<user>-` form is never decided by name (see [`Owners::owner`]).
fn volume_owner<'a>(name: &str, users: &'a [String]) -> Option<&'a str> {
    if let Some(rest) = name.strip_prefix("amira-vol-") {
        let user = rest.split('-').next().unwrap_or_default();
        return users.iter().find(|u| u.as_str() == user && rest.len() > user.len()).map(String::as_str);
    }
    let mut best: Option<&'a str> = None;
    for user in users {
        if name.starts_with(&legacy_volume_prefix(user)) && best.is_none_or(|b| user.len() > b.len()) {
            best = Some(user.as_str());
        }
    }
    best
}

/// Every account's volume namespaces: system users, the recorded Compose
/// projects (`<project>_<volume>`, Compose's own naming) and which account's
/// container records name which volume.
pub(crate) struct Owners {
    users: Vec<String>,
    /// `(project_name, system user)` from `compose_stacks`.
    projects: Vec<(String, String)>,
    /// `(volume, system user)` from live `docker_containers` rows.
    container_refs: Vec<(String, String)>,
}

impl Owners {
    /// The recorded Compose project a volume belongs to (`<project>_<vol>`).
    fn project_of(&self, name: &str) -> Option<&str> {
        if name.starts_with("amira-vol-") {
            return None;
        }
        self.projects
            .iter()
            .filter(|(p, _)| name.starts_with(&format!("{p}_")))
            .max_by_key(|(p, _)| p.len())
            .map(|(p, _)| p.as_str())
    }

    /// The owner of a volume.
    fn owner(&self, name: &str) -> Option<&str> {
        // The disjoint new form names its owner exactly.
        if name.starts_with("amira-vol-") {
            return volume_owner(name, &self.users);
        }
        // A recorded Compose project's volume: the project's account.
        let by_project = self
            .projects
            .iter()
            .filter(|(p, _)| name.starts_with(&format!("{p}_")))
            .max_by_key(|(p, _)| p.len());
        if let Some((_, user)) = by_project {
            return Some(user.as_str());
        }
        // A pre-release `amira_<user>-` volume: only by the account's own record.
        if let Some((_, user)) = self
            .container_refs
            .iter()
            .find(|(v, u)| v == name && name.starts_with(&dash_volume_prefix(u)))
        {
            return Some(user.as_str());
        }
        if self.users.iter().any(|u| name.starts_with(&dash_volume_prefix(u))) {
            return None;
        }
        volume_owner(name, &self.users)
    }
}

/// What an account may name when it mounts a named volume.
pub(crate) struct VolumeScope {
    system_user: String,
    /// Every account's namespaces, to settle old-style ambiguous names.
    all_users: Owners,
    /// Old-style volumes that already exist (in Docker or in this account's
    /// container rows). Old-style names are never minted.
    legacy_existing: std::collections::HashSet<String>,
}

impl VolumeScope {
    fn owns(&self, full: &str) -> bool {
        self.all_users.owner(full) == Some(self.system_user.as_str())
    }

    /// Map a requested or stored volume name to the full Docker volume name.
    ///
    /// Idempotent: a stored full name maps to itself, so re-validating on
    /// rebuild does not stack prefixes. A name merely *shaped* like another
    /// account's prefix still lands in this account's own namespace.
    fn resolve(&self, requested: &str) -> Result<String, AppError> {
        let new_prefix = volume_prefix(&self.system_user);
        if requested.starts_with(&new_prefix) {
            return Ok(requested.to_owned());
        }
        let legacy_prefix = legacy_volume_prefix(&self.system_user);
        let dash_prefix = dash_volume_prefix(&self.system_user);
        if requested.starts_with(&legacy_prefix) || requested.starts_with(&dash_prefix) {
            // A mount stored by an earlier release. Only an existing volume
            // this account owns may be used.
            if self.legacy_existing.contains(requested) && self.owns(requested) {
                return Ok(requested.to_owned());
            }
            return Err(AppError::Validation(format!(
                "Volume '{requested}' belongs to another account or no longer exists"
            )));
        }
        // A short name: keep using this account's existing volume of that
        // name (data written by an earlier release), else the new namespace.
        for old in [format!("{legacy_prefix}{requested}"), format!("{dash_prefix}{requested}")] {
            if self.legacy_existing.contains(&old) && self.owns(&old) {
                return Ok(old);
            }
        }
        Ok(format!("{new_prefix}{requested}"))
    }
}

/// System users of every account (any status: a suspended account's volumes
/// still exist), the Compose projects and the containers' volumes.
async fn all_system_users(db: &PgPool) -> Result<Owners, AppError> {
    let users = sqlx::query_scalar::<_, String>(
        "SELECT system_username FROM accounts WHERE system_username IS NOT NULL",
    )
    .fetch_all(db)
    .await?;
    let projects = sqlx::query_as::<_, (String, String)>("SELECT project_name, sys_user FROM compose_stacks")
        .fetch_all(db)
        .await?;
    let rows = sqlx::query_as::<_, (Option<serde_json::Value>, String)>(
        "SELECT c.volumes, a.system_username FROM docker_containers c JOIN accounts a ON a.id = c.account_id \
          WHERE c.status <> 'deleted' AND a.system_username IS NOT NULL",
    )
    .fetch_all(db)
    .await?;
    let container_refs = rows
        .iter()
        .flat_map(|(v, u)| named_volumes_of(v.as_ref()).into_iter().map(move |n| (n, u.clone())))
        .collect();
    Ok(Owners { users, projects, container_refs })
}

/// Docker volume names starting with `prefix` (`--filter name=` is a
/// substring match, so the result is re-anchored).
async fn docker_volumes_with_prefix(prefix: &str) -> Result<Vec<String>, AppError> {
    let output = crate::sudo::Sudo::new()
        .args([
            crate::services::docker::DOCKER_GUARD,
            "volume",
            "ls",
            "--quiet",
            &format!("--filter=name={prefix}"),
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker volume ls failed: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::SystemCommand(format!(
            "Failed to list volumes: {stderr}"
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|n| !n.is_empty() && n.starts_with(prefix))
        .map(str::to_owned)
        .collect())
}

/// Build the [`VolumeScope`] of an account.
pub(crate) async fn volume_scope(
    db: &PgPool,
    account_id: Uuid,
    system_user: &str,
) -> Result<VolumeScope, AppError> {
    let all_users = all_system_users(db).await?;
    let legacy_prefix = legacy_volume_prefix(system_user);
    let dash_prefix = dash_volume_prefix(system_user);
    let mut legacy_existing: std::collections::HashSet<String> =
        match docker_volumes_with_prefix(&legacy_prefix).await {
            Ok(names) => names.into_iter().collect(),
            Err(e) => {
                // The account's own container rows below still cover every
                // stored mount, so existing containers keep their volumes.
                tracing::warn!(error = %e, "could not list old-style Docker volumes");
                std::collections::HashSet::new()
            }
        };
    let rows: Vec<Option<serde_json::Value>> = sqlx::query_scalar(
        "SELECT volumes FROM docker_containers WHERE account_id = $1 AND status <> 'deleted'",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    for volumes in &rows {
        legacy_existing.extend(
            named_volumes_of(volumes.as_ref())
                .into_iter()
                .filter(|v| v.starts_with(&legacy_prefix) || v.starts_with(&dash_prefix)),
        );
    }
    Ok(VolumeScope {
        system_user: system_user.to_owned(),
        all_users,
        legacy_existing,
    })
}

/// Named volumes must be plain identifiers so a path can never be smuggled in.
fn validate_named_volume(name: &str) -> Result<(), AppError> {
    if name.is_empty()
        || name.len() > 100
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::Validation(format!(
            "Volume '{name}' is neither an absolute host path nor a valid named volume"
        )));
    }
    Ok(())
}

/// Whether a stored/requested volume list contains at least one bind mount.
fn volumes_contain_bind(volumes: Option<&serde_json::Value>) -> bool {
    volumes.and_then(|v| v.as_array()).is_some_and(|arr| {
        arr.iter()
            .filter_map(serde_json::Value::as_str)
            .any(|m| is_bind_mount_source(m.split(':').next().unwrap_or("")))
    })
}

/// `run_as_root` drops the `--user` pin, so in-container uid 0 maps straight to
/// host uid 0 across a bind mount and `--cap-drop=ALL` does nothing to stop
/// owner-based DAC. Refuse the combination outright; named volumes stay legal.
fn enforce_run_as_root_no_binds(
    run_as_root: bool,
    volumes: Option<&serde_json::Value>,
) -> Result<(), AppError> {
    if run_as_root && volumes_contain_bind(volumes) {
        return Err(AppError::Validation(
            "run_as_root containers cannot bind-mount host paths; use named volumes".to_owned(),
        ));
    }
    Ok(())
}

// ── Container creation via the root-owned spec wrapper ──────────────

/// Root-owned validator that `docker create` / `docker run` go through.
///
/// Installed 0755 root:root by `installer/solo/lib/setup.sh`, outside
/// `/opt/amira-solo` (whose tree is chowned to `amira`).
const DOCKER_RUN_WRAPPER: &str = "/usr/local/lib/amira-solo/docker-run.sh";

/// Runtime identity a container spec asks the wrapper to enforce.
///
/// The wrapper re-derives the tenant's uid/gid from `getent passwd` and
/// re-validates every bind-mount source itself, so these are assertions it
/// checks rather than values it trusts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpecMode {
    /// Image-based container pinned to the tenant uid with `--user`.
    Pinned,
    /// Container running an image built from the tenant's own Dockerfile, whose
    /// `USER` directive governs: no `--user`, so no bind mounts either (a
    /// Dockerfile container with bind mounts is created `Pinned`).
    Dockerfile,
    /// Opt-in `run_as_root`: no `--user`, capped add-back list, no bind mounts.
    Root,
}

impl SpecMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pinned => "pinned",
            Self::Dockerfile => "dockerfile",
            Self::Root => "root",
        }
    }
}

/// Serialize a container spec for `/usr/local/lib/amira-solo/docker-run.sh`.
///
/// Line-delimited so the wrapper needs no JSON parser and an argument
/// containing spaces (an env value, say) survives intact. Split out from
/// `run_container_spec` so the encoding is unit-testable without a docker
/// daemon.
fn build_spec_body(
    mode: SpecMode,
    system_user: &str,
    argv: &[String],
) -> Result<String, AppError> {
    crate::services::system_user::validate_username(system_user)?;

    let mut body = format!(
        "amira-docker-spec 1\nmode={}\ntenant={system_user}\nargv\n",
        mode.as_str()
    );
    for arg in argv {
        // The spec is line-delimited, so a line break in an argument would
        // forge extra argv entries. Env values are already screened for
        // control characters by `validate_env_vars`; this is the backstop.
        if arg.contains('\n') || arg.contains('\r') {
            return Err(AppError::Validation(
                "Docker argument contains a line break".to_owned(),
            ));
        }
        body.push_str(arg);
        body.push('\n');
    }
    Ok(body)
}

/// Execute a `docker create` / `docker run` argv through the root-owned wrapper.
///
/// `amira` has no sudoers grant for either verb: their `-e`/`-v`/`--cap-add`
/// lists are variable-length, and sudoers matches arguments as one space-joined
/// `fnmatch(3)` string, so any rule wide enough for the panel's own argv is also
/// wide enough for `--privileged` and `-v /:/host`. The argv is written to a
/// mode-0600 spec file created with `O_EXCL` and handed to
/// `/usr/local/lib/amira-solo/docker-run.sh`, which re-checks the loopback port
/// binding, the bind-mount sources, the uid pin and the capability set before
/// exec'ing docker.
///
/// `argv` must start with `create` or `run` and end with the image reference.
pub async fn run_container_spec(
    mode: SpecMode,
    system_user: &str,
    argv: &[String],
) -> Result<std::process::Output, AppError> {
    use std::io::Write as _;

    let body = build_spec_body(mode, system_user, argv)?;

    let mut spec = tempfile::Builder::new()
        .prefix("amira-docker-spec-")
        .tempfile_in("/tmp")
        .map_err(|e| AppError::SystemCommand(format!("create docker spec file: {e}")))?;
    spec.write_all(body.as_bytes())
        .and_then(|()| spec.flush())
        .map_err(|e| AppError::SystemCommand(format!("write docker spec file: {e}")))?;

    let output = crate::sudo::Sudo::new()
        .arg(DOCKER_RUN_WRAPPER)
        .arg(spec.path())
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker spec wrapper failed: {e}")))?;

    drop(spec);
    Ok(output)
}

/// Runtime-identity and hardening flags shared by `docker create` and rebuild.
///
/// `identity` is `Some(uid, gid)` for the default (tenant-pinned) case and
/// `None` only for `run_as_root` containers, which trade the uid pin for the
/// minimal `ROOT_CONTAINER_CAPS` set and may not bind-mount the host.
fn push_runtime_hardening(args: &mut Vec<String>, identity: Option<(u32, u32)>) {
    if let Some((uid, gid)) = identity {
        args.push(format!("--user={uid}:{gid}"));
    }
    args.push("--security-opt=no-new-privileges".to_owned());
    args.push("--cap-drop=ALL".to_owned());
    args.push("--pids-limit=512".to_owned());
    if identity.is_none() {
        args.extend(
            ROOT_CONTAINER_CAPS
                .iter()
                .map(|cap| format!("--cap-add={cap}")),
        );
    }
}

/// Split a `host_path:container_path[:mode]` mount specification.
fn split_mount(mount: &str) -> Result<(&str, &str), AppError> {
    mount.split_once(':').ok_or_else(|| {
        AppError::Validation(format!(
            "Volume '{mount}' must be in host_path:container_path format"
        ))
    })
}

/// Re-check one stored mount string immediately before the panel starts a container.
///
/// Refuses when the source no longer resolves to the exact canonical path that
/// was recorded at creation time (a symlink swap, a replaced directory, or a
/// non-canonical stored string).
fn check_stored_mount(
    mount: &str,
    home_canon: &Path,
    container_name: &str,
) -> Result<(), AppError> {
    let (host_path, _target) = split_mount(mount)?;
    if !is_bind_mount_source(host_path) {
        // Named volume: no host path is resolved at start time.
        return validate_named_volume(host_path);
    }
    let resolved = resolve_mount_source(Path::new(host_path), home_canon, false)?;
    if resolved.as_os_str() != std::ffi::OsStr::new(host_path) {
        return Err(AppError::Validation(format!(
            "Refusing to start '{container_name}': bind-mount source '{host_path}' no longer \
             resolves to the path validated when the container was created"
        )));
    }
    Ok(())
}

/// Re-validate every stored bind mount of a container.
///
/// Called immediately before each `docker start`/`docker restart` the panel
/// performs, and again on rebuild, so a post-creation symlink swap is caught
/// before the kernel re-resolves the mount.
fn revalidate_mounts(container: &DockerContainer, system_user: &str) -> Result<(), AppError> {
    let Some(volumes) = container.volumes.as_ref().and_then(|v| v.as_array()) else {
        return Ok(());
    };
    if !volumes_contain_bind(container.volumes.as_ref()) {
        return Ok(());
    }

    let home_canon = tenant_home_canonical(HOME_BASE, system_user)?;
    for item in volumes {
        let mount = item.as_str().ok_or_else(|| {
            AppError::Validation("Stored volume mount is not a string".to_owned())
        })?;
        check_stored_mount(mount, &home_canon, &container.name)?;
    }
    Ok(())
}

/// Load the owning account's system user and re-validate the container's mounts.
///
/// Bind mounts must still resolve to the validated path; named volumes must
/// still belong to the account (a container stored before the volume
/// separator change may name another account's `amira_<user>_...` volume).
/// No-op (and no extra query) for containers without mounts.
pub(crate) async fn revalidate_container_mounts(
    db: &PgPool,
    container: &DockerContainer,
) -> Result<(), AppError> {
    let named = named_volumes_of(container.volumes.as_ref());
    if !container_has_bind_mounts(container) && named.is_empty() {
        return Ok(());
    }

    let system_user = account_system_user(db, container.account_id).await?;
    if !named.is_empty() {
        let users = all_system_users(db).await?;
        check_named_volume_owner(&named, &system_user, &users, &container.name)?;
    }
    revalidate_mounts(container, &system_user)
}

/// Refuse a container whose named volume belongs to another account.
fn check_named_volume_owner(
    named: &[String],
    system_user: &str,
    users: &Owners,
    container_name: &str,
) -> Result<(), AppError> {
    for volume in named {
        if users.owner(volume) != Some(system_user) {
            return Err(AppError::Validation(format!(
                "Refusing to start '{container_name}': volume '{volume}' belongs to another account"
            )));
        }
    }
    Ok(())
}

/// Whether a container has at least one bind mount that must be re-validated
/// before it is (re)started.
pub(crate) fn container_has_bind_mounts(container: &DockerContainer) -> bool {
    volumes_contain_bind(container.volumes.as_ref())
}

/// Look up the system username of an account.
async fn account_system_user(db: &PgPool, account_id: Uuid) -> Result<String, AppError> {
    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;

    account
        .system_username
        .ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))
}

/// Resolve the numeric uid/gid of a tenant's system user via `getent passwd`.
///
/// Panel-created containers are pinned to this uid with `--user`. `--cap-drop=ALL`
/// does not stop owner-based DAC: in-container uid 0 still maps to host uid 0 on
/// a bind mount, so it can create root-owned files in the tenant tree and
/// overwrite any root-owned world-readable file reachable through a mount.
///
/// Images that genuinely require root inside the container are not supported by
/// the image-based create path. They must be rebuilt through the Dockerfile flow
/// with an explicit `USER` directive, or deployed through compose with an
/// explicit non-root `user:` directive — the panel does not override either.
pub async fn tenant_uid_gid(system_user: &str) -> Result<(u32, u32), AppError> {
    crate::services::system_user::validate_username(system_user)?;

    let output = tokio::process::Command::new("getent")
        .args(["passwd", system_user])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("getent passwd failed: {e}")))?;

    if !output.status.success() {
        return Err(AppError::SystemCommand(format!(
            "System user '{system_user}' does not exist"
        )));
    }

    let line = String::from_utf8_lossy(&output.stdout);
    let (uid, gid) = parse_passwd_ids(line.trim()).ok_or_else(|| {
        AppError::SystemCommand(format!(
            "Could not parse uid/gid for system user '{system_user}'"
        ))
    })?;

    if uid == 0 || gid == 0 {
        return Err(AppError::Internal(format!(
            "System user '{system_user}' resolves to uid 0; refusing to run a container as root"
        )));
    }

    Ok((uid, gid))
}

/// Extract the uid and gid fields (3rd and 4th) from a `passwd` entry.
fn parse_passwd_ids(line: &str) -> Option<(u32, u32)> {
    let mut fields = line.split(':');
    let uid = fields.nth(2)?.parse().ok()?;
    let gid = fields.next()?.parse().ok()?;
    Some((uid, gid))
}

/// Validate volume mounts. Bind sources must be real, symlink-free directories
/// under the user's home; named volumes must be plain identifiers. Returns the
/// canonical `source:target` mount strings that are handed to Docker.
/// Build an HTTP Basic `Authorization` header value for a git credential.
///
/// GitHub, GitLab and Bitbucket all accept a personal access token as the
/// Basic password; the username is only meaningful to GitLab, which is why the
/// stored credential username is preferred when present.
fn basic_auth_header(username: &str, token: &str) -> String {
    use base64::Engine as _;
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{token}"));
    format!("AUTHORIZATION: basic {encoded}")
}

fn validate_volumes(
    volumes: &serde_json::Value,
    scope: &VolumeScope,
) -> Result<Vec<String>, AppError> {
    let system_user = scope.system_user.as_str();
    let arr = match volumes.as_array() {
        Some(a) => a,
        None => {
            return Err(AppError::Validation(
                "volumes must be a JSON array of strings".to_owned(),
            ))
        }
    };

    if arr.len() > 10 {
        return Err(AppError::Validation(
            "Maximum of 10 volume mounts allowed".to_owned(),
        ));
    }

    let home_canon = tenant_home_canonical(HOME_BASE, system_user)?;
    let mut result = Vec::new();

    for item in arr {
        let mount = match item.as_str() {
            Some(s) => s,
            None => {
                return Err(AppError::Validation(
                    "Each volume must be a string in host:container format".to_owned(),
                ))
            }
        };

        let (host_path, container_path) = split_mount(mount)?;

        // Reject path traversal in the container-side path (the host side is
        // checked component-by-component by `resolve_mount_source`).
        if container_path.contains("..") {
            return Err(AppError::Validation(
                "Volume paths must not contain '..'".to_owned(),
            ));
        }

        // Container path must be absolute.
        if !container_path.starts_with('/') {
            return Err(AppError::Validation(
                "Container volume path must be absolute".to_owned(),
            ));
        }

        // A named volume is not a path of the host filesystem,
        // so it needs no path resolution — only a shape check.
        if !is_bind_mount_source(host_path) {
            validate_named_volume(host_path)?;
            let namespaced = scope.resolve(host_path)?;
            validate_named_volume(&namespaced)?;
            result.push(format!("{namespaced}:{container_path}"));
            continue;
        }

        // Resolve the host side: real path, no symlinked component, under the home.
        // The canonical path is stored and used as the mount source so that the
        // start-time re-check has an exact value to compare against.
        let canonical = resolve_mount_source(Path::new(host_path), &home_canon, false)?;
        let canonical_str = canonical.to_str().ok_or_else(|| {
            AppError::Validation("Volume host path contains invalid characters".to_owned())
        })?;

        result.push(format!("{canonical_str}:{container_path}"));
    }

    Ok(result)
}

// ── Port allocation ─────────────────────────────────────────────────

/// Allocate a free port by finding the first unused port in the Docker range.
async fn allocate_port(tx: &mut Transaction<'_, Postgres>) -> Result<i32, AppError> {
    let used_ports: Vec<(i32,)> = sqlx::query_as(
        // Never a port a site still proxies to.
        "SELECT port FROM docker_containers WHERE port IS NOT NULL AND status != 'deleted' UNION SELECT w.port FROM web_proxy_sites w WHERE w.port IS NOT NULL",
    )
    .fetch_all(&mut **tx)
    .await?;

    let used: std::collections::HashSet<i32> = used_ports.into_iter().map(|r| r.0).collect();

    for port in DOCKER_PORT_START..=DOCKER_PORT_END {
        if !used.contains(&port) {
            return Ok(port);
        }
    }

    Err(AppError::Conflict(
        "No free ports available for Docker containers".to_owned(),
    ))
}

/// The account's plan, refusing no plan and a plan without Docker: the one
/// check of REST creates and the MCP deploys and builds.
pub(crate) async fn docker_plan(db: &PgPool, plan_id: Option<Uuid>) -> Result<Plan, AppError> {
    let plan = match plan_id {
        Some(id) => sqlx::query_as::<_, Plan>("SELECT * FROM plans WHERE id = $1").bind(id).fetch_optional(db).await?,
        None => None,
    };
    let plan = plan.ok_or_else(|| AppError::BadRequest("Account has no plan assigned".to_owned()))?;
    if !plan.allow_docker {
        return Err(AppError::Forbidden);
    }
    Ok(plan)
}

/// The plan's Docker limits for an account: [`docker_plan`], and the
/// default memory and CPU of a container within its maximums.
pub(crate) struct DockerPlanLimits {
    pub plan: Plan,
    pub memory_mb: i32,
    pub cpu_pct: i32,
}

pub(crate) async fn docker_plan_limits(db: &PgPool, account_id: Uuid) -> Result<DockerPlanLimits, AppError> {
    let plan_id: Option<Uuid> = sqlx::query_scalar("SELECT plan_id FROM accounts WHERE id = $1").bind(account_id).fetch_optional(db).await?.flatten();
    let plan = docker_plan(db, plan_id).await?;
    let memory_mb = within_plan(None, 256, plan.docker_memory_limit_mb, "memory", "MB")?;
    let cpu_pct = within_plan(None, 25, plan.docker_cpu_limit_pct, "CPU", "% of a core")?;
    Ok(DockerPlanLimits { plan, memory_mb, cpu_pct })
}

/// The limit a container is (re)created with from its stored value: the
/// plan's cap when it has
/// a positive one and the stored value is below 1 or above it; otherwise
/// the stored value (a plan's own 0 is "no limit"). Pure.
pub(crate) fn effective_limit(stored: Option<i32>, default: i32, cap: Option<i32>) -> i32 {
    let v = stored.unwrap_or(default);
    match cap {
        Some(c) if c > 0 && (v < 1 || v > c) => c,
        _ => v,
    }
}

/// The account's plan's memory (MB) and CPU (%) caps, `None` without a
/// plan. A database error is an error.
async fn plan_caps(db: &PgPool, account_id: Uuid) -> Result<(Option<i32>, Option<i32>), sqlx::Error> {
    let row: Option<(i32, i32)> = sqlx::query_as(
        "SELECT p.docker_memory_limit_mb, p.docker_cpu_limit_pct FROM plans p JOIN accounts a ON a.plan_id = p.id WHERE a.id = $1",
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    Ok((row.map(|r| r.0), row.map(|r| r.1)))
}

/// `--memory` and `--cpus` for `docker run` from those limits.
pub(crate) fn limit_args(memory_mb: i32, cpu_pct: i32) -> [String; 2] {
    [format!("--memory={memory_mb}m"), format!("--cpus={}", f64::from(cpu_pct) / 100.0)]
}

/// The containers an account has against its plan: its
/// single containers (reservations included) and the services its Compose
/// stacks reserved, but `except_stack`'s. Read under the creation lock.
pub(crate) async fn account_container_count(tx: &mut Transaction<'_, Postgres>, account_id: Uuid, except_stack: Option<&str>) -> Result<i64, AppError> {
    let n: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM docker_containers WHERE account_id = $1 AND status != 'deleted') \
              + (SELECT COALESCE(SUM(services), 0) FROM compose_stacks WHERE account_id = $1 AND project_name IS DISTINCT FROM $2)",
    )
    .bind(account_id)
    .bind(except_stack)
    .fetch_one(&mut **tx)
    .await?;
    Ok(n)
}

pub(crate) async fn enforce_container_limit(
    tx: &mut Transaction<'_, Postgres>,
    account_id: Uuid,
    max_containers: i32,
    plan_name: &str,
) -> Result<(), AppError> {
    let count = account_container_count(tx, account_id, None).await?;

    if max_containers > 0 && count >= i64::from(max_containers) {
        return Err(AppError::Conflict(format!(
            "Docker container limit of the plan {plan_name} reached ({max_containers} containers)"
        )));
    }
    Ok(())
}

fn map_container_insert_error(error: sqlx::Error, name: &str) -> AppError {
    if let sqlx::Error::Database(ref database_error) = error {
        match database_error.constraint() {
            Some("idx_docker_containers_name") => {
                return AppError::Conflict(format!("A container named '{name}' already exists"));
            }
            Some("idx_docker_containers_port_unique") => {
                return AppError::Conflict(
                    "The selected Docker port was allocated concurrently; retry the request"
                        .to_owned(),
                );
            }
            _ => {}
        }
    }
    AppError::Database(error)
}

// ── CRUD operations ─────────────────────────────────────────────────

/// List all containers for an account (excluding deleted).
pub async fn list_containers(
    db: &PgPool,
    account_id: Uuid,
) -> Result<Vec<DockerContainer>, AppError> {
    let containers = sqlx::query_as::<_, DockerContainer>(
        "SELECT * FROM docker_containers WHERE account_id = $1 AND status != 'deleted' ORDER BY created_at DESC",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;

    Ok(containers)
}

/// The container as shown: a row that says "running" for a container
/// Docker has exited (between the panel's 30-second restarts, or left
/// stopped) shows Docker's state. Display
/// only: the row and the supervision are unchanged.
pub async fn with_live_state(container: DockerContainer) -> DockerContainer {
    with_live_states(vec![container]).await.pop().unwrap_or_else(|| unreachable!("one in, one out"))
}

/// [`with_live_state`] over a listing: ONE `docker ps` for all of them,
/// under a 5-second deadline. Unknown leaves the rows as they are.
pub async fn with_live_states(mut containers: Vec<DockerContainer>) -> Vec<DockerContainer> {
    if !containers.iter().any(|c| c.status.as_deref() == Some("running")) {
        return containers;
    }
    let Ok(Ok(out)) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        crate::sudo::Sudo::new().args([DOCKER_GUARD, "states"]).output(),
    )
    .await
    else {
        return containers;
    };
    if !out.status.success() {
        return containers;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let states: std::collections::HashMap<&str, &str> = text.lines().filter_map(|l| l.trim().split_once(' ')).collect();
    for c in &mut containers {
        if c.status.as_deref() != Some("running") {
            continue;
        }
        let name = docker_container_name(&c.name, c.account_id);
        if let Some(state) = states.get(name.as_str()) {
            if *state != "running" && state.chars().all(|ch| ch.is_ascii_lowercase()) {
                c.status = Some((*state).to_owned());
            }
        }
    }
    containers
}

/// Get a single container with ownership check.
pub async fn get_container(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
) -> Result<DockerContainer, AppError> {
    sqlx::query_as::<_, DockerContainer>(
        "SELECT * FROM docker_containers WHERE id = $1 AND account_id = $2 AND status != 'deleted'",
    )
    .bind(id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Create a new Docker container.
pub async fn create_container(
    db: &PgPool,
    account_id: Uuid,
    req: CreateDockerContainerRequest,
) -> Result<DockerContainer, AppError> {
    // Validate inputs.
    validate_container_name(&req.name)?;
    validate_image(&req.image)?;
    validate_tag(&req.tag)?;
    validate_restart_policy(&req.restart_policy)?;

    // Check account is active and get system user.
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

    // The plan allows Docker (shared with the MCP tools).
    let plan = docker_plan(db, account.plan_id).await?;

    // Resource limits within the plan's maximums (asking for more is refused).
    let memory_limit = within_plan(
        req.memory_limit_mb,
        256,
        plan.docker_memory_limit_mb,
        "memory",
        "MB",
    )?;
    let cpu_limit = within_plan(
        req.cpu_limit_pct,
        25,
        plan.docker_cpu_limit_pct,
        "CPU",
        "% of a core",
    )?;
    let container_port = req.container_port.unwrap_or(80);

    // Validate env vars if provided.
    if let Some(ref ev) = req.env_vars {
        validate_env_vars(ev)?;
    }

    // A root container may not bind-mount the host; check before any other
    // volume validation so the actionable message is the one the caller sees.
    enforce_run_as_root_no_binds(req.run_as_root, req.volumes.as_ref())?;

    // Validate volumes if provided.
    let validated_volumes = if let Some(ref vols) = req.volumes {
        let scope = volume_scope(db, account_id, system_user).await?;
        Some(validate_volumes(vols, &scope)?)
    } else {
        None
    };

    // Resolve the tenant identity the container will run as before reserving
    // any resources, so an unusable system user fails fast. `run_as_root`
    // containers have no `--user` pin and therefore no identity to resolve.
    let identity = if req.run_as_root {
        None
    } else {
        Some(tenant_uid_gid(system_user).await?)
    };

    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(DOCKER_CREATION_LOCK_ID)
        .execute(&mut *tx)
        .await?;
    enforce_container_limit(&mut tx, account_id, plan.max_docker_containers, &plan.name).await?;
    let port = allocate_port(&mut tx).await?;

    // Insert DB record.
    let container = sqlx::query_as::<_, DockerContainer>(
        r#"INSERT INTO docker_containers (
            account_id, name, image, tag, port, container_port,
            memory_limit_mb, cpu_limit_pct, env_vars, volumes,
            restart_policy, run_as_root, status
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'created')
        RETURNING *"#,
    )
    .bind(account_id)
    .bind(&req.name)
    .bind(&req.image)
    .bind(&req.tag)
    .bind(port)
    .bind(container_port)
    .bind(memory_limit)
    .bind(cpu_limit)
    .bind(req.env_vars.as_ref().unwrap_or(&serde_json::json!({})))
    .bind(
        validated_volumes
            .as_ref()
            .map(|v| serde_json::json!(v))
            .unwrap_or(serde_json::json!([])),
    )
    .bind(&req.restart_policy)
    .bind(req.run_as_root)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| map_container_insert_error(error, &req.name))?;
    tx.commit().await?;

    // Run `docker create` to actually create the container.
    let docker_name = docker_container_name(&req.name, account_id);
    let mut args = vec![
        "create".to_owned(),
        "--name".to_owned(),
        docker_name.clone(),
        format!("--memory={}m", memory_limit),
        format!("--cpus={}", f64::from(cpu_limit) / 100.0),
        format!("-p=127.0.0.1:{port}:{container_port}"),
        format!("--restart={}", req.restart_policy),
    ];
    // Security hardening. `--user` pins the container to the tenant's uid so
    // in-container root cannot write root-owned files onto bind mounts; an
    // opt-in `run_as_root` container drops that pin and gets a minimal
    // capability set instead (and is barred from bind mounts entirely).
    push_runtime_hardening(&mut args, identity);

    // Add env vars.
    if let Some(ref ev) = req.env_vars {
        if let Ok(pairs) = validate_env_vars(ev) {
            for (key, val) in &pairs {
                args.push("-e".to_owned());
                args.push(format!("{key}={val}"));
            }
        }
    }

    // Add volume mounts.
    if let Some(ref vols) = validated_volumes {
        for vol in vols {
            args.push("-v".to_owned());
            args.push(vol.clone());
        }
    }

    // Image:tag
    args.push(format!("{}:{}", req.image, req.tag));

    let spec_mode = if req.run_as_root {
        SpecMode::Root
    } else {
        SpecMode::Pinned
    };
    let output = run_container_spec(spec_mode, system_user, &args).await?;

    if output.status.success() {
        let cid = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        // Store the Docker container ID.
        if let Err(e) = sqlx::query("UPDATE docker_containers SET container_id = $1 WHERE id = $2")
            .bind(&cid)
            .bind(container.id)
            .execute(db)
            .await
        {
            tracing::error!(error = %e, "Failed to update container_id for {}", docker_name);
        }

        // Re-fetch to get updated container_id.
        return get_container(db, container.id, account_id).await;
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    tracing::error!(error = %stderr, "docker create failed for {}", docker_name);

    // Update status to error.
    if let Err(e) = sqlx::query(
        "UPDATE docker_containers SET status = 'error', updated_at = NOW() WHERE id = $1",
    )
    .bind(container.id)
    .execute(db)
    .await
    {
        tracing::error!(error = %e, "Failed to update container status to error");
    }

    Err(AppError::SystemCommand(format!(
        "Failed to create Docker container: {stderr}"
    )))
}

/// Update a container's settings (requires rebuild to take effect).
pub async fn update_container(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    req: UpdateDockerContainerRequest,
) -> Result<DockerContainer, AppError> {
    let existing = get_container(db, id, account_id).await?;

    // Get plan limits.
    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;

    // The plan's check, as on create.
    let plan = docker_plan(db, account.plan_id).await?;

    let memory_limit = match req.memory_limit_mb {
        Some(mem) => within_plan(Some(mem), mem, plan.docker_memory_limit_mb, "memory", "MB")?,
        None => effective_limit(existing.memory_limit_mb, 256, Some(plan.docker_memory_limit_mb)),
    };

    let cpu_limit = match req.cpu_limit_pct {
        Some(cpu) => within_plan(Some(cpu), cpu, plan.docker_cpu_limit_pct, "CPU", "% of a core")?,
        None => effective_limit(existing.cpu_limit_pct, 25, Some(plan.docker_cpu_limit_pct)),
    };

    let container_port = req
        .container_port
        .unwrap_or(existing.container_port.unwrap_or(80));

    let env_vars = if let Some(ref ev) = req.env_vars {
        validate_env_vars(ev)?;
        ev.clone()
    } else {
        existing.env_vars.unwrap_or(serde_json::json!({}))
    };

    let restart_policy = req.restart_policy.as_deref().unwrap_or(
        existing
            .restart_policy
            .as_deref()
            .unwrap_or("unless-stopped"),
    );

    if let Some(ref rp) = req.restart_policy {
        validate_restart_policy(rp)?;
    }

    let container = sqlx::query_as::<_, DockerContainer>(
        r#"UPDATE docker_containers SET
            container_port = $3,
            memory_limit_mb = $4,
            cpu_limit_pct = $5,
            env_vars = $6,
            restart_policy = $7,
            updated_at = NOW()
        WHERE id = $1 AND account_id = $2
        RETURNING *"#,
    )
    .bind(id)
    .bind(account_id)
    .bind(container_port)
    .bind(memory_limit)
    .bind(cpu_limit)
    .bind(&env_vars)
    .bind(restart_policy)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // Apply the new memory/CPU ceilings to the live container. Without this
    // the API answers 200 with the new numbers while the container keeps
    // running under the old cgroup limits until someone happens to rebuild it.
    //
    // Port, env vars and restart policy still need a rebuild — `docker update`
    // cannot change those — so this is deliberately limited to the two limits
    // it CAN change. Best-effort: the row is already committed and is the
    // source of truth for the next rebuild.
    let docker_name = docker_container_name(&existing.name, account_id);
    if container_exists(&docker_name).await {
        if let Err(e) = apply_live_limits(&docker_name, memory_limit, cpu_limit).await {
            tracing::warn!(
                container = %docker_name,
                error = %e,
                "could not apply the new resource limits to the running container; \
                 they will take effect on the next rebuild"
            );
        }
    }

    Ok(container)
}

/// A resource limit within the plan's maximum. Asking for more is refused
/// with the maximum named (it used to be lowered silently: a container
/// created with 1024 MB ran with the plan's 512 MB and nothing said so).
/// Unset = `default`, capped at the maximum.
fn within_plan(
    requested: Option<i32>,
    default: i32,
    max: i32,
    what: &str,
    unit: &str,
) -> Result<i32, AppError> {
    match requested {
        // 0 would ask Docker for no limit.
        Some(v) if v < 1 => Err(AppError::Validation(format!("The {what} limit must be at least 1 {unit}"))),
        Some(v) if v > max => Err(AppError::Validation(format!(
            "The plan allows at most {max} {unit} of {what} per container (asked for {v}); \
             raise the plan's Docker limit first"
        ))),
        Some(v) => Ok(v),
        None => Ok(default.min(max)),
    }
}

/// Whether the Docker daemon still knows about `docker_name`.
async fn container_exists(docker_name: &str) -> bool {
    crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "inspect", "-f", "{{.State.Running}}", docker_name])
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// `docker update` the memory and CPU ceilings of an existing container.
///
/// `--memory-swap` is pinned to `--memory` because the daemon rejects a memory
/// limit above the already-configured swap limit; equal values mean "no swap
/// beyond RAM", which is what the create path's `--memory` alone implies for
/// our purposes. The argv shape is anchored in `installer/solo/lib/sudoers.sh`
/// — keep the three flags, their order and the `=` form in sync with it.
async fn apply_live_limits(
    docker_name: &str,
    memory_limit_mb: i32,
    cpu_limit_pct: i32,
) -> Result<(), AppError> {
    let memory = format!("--memory={memory_limit_mb}m");
    let memory_swap = format!("--memory-swap={memory_limit_mb}m");
    let cpus = format!("--cpus={}", f64::from(cpu_limit_pct) / 100.0);

    let output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "update", &memory, &memory_swap, &cpus, docker_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker update failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::SystemCommand(format!(
            "docker update failed for {docker_name}: {stderr}"
        )));
    }
    Ok(())
}

/// Start a container.
/// Suspension: stop the account's running containers and remember which
/// (so unsuspend starts only those). Best effort per container.
pub async fn stop_for_suspension(db: &PgPool, account_id: Uuid) {
    // Every container of the account that Docker may still be running, not
    // only rows marked 'running': a redeploy leaves the old container up
    // while its row says 'building', and a failed one while it says 'error'.
    let others: Vec<(Uuid, String, String)> = sqlx::query_as(
        "SELECT id, name, status FROM docker_containers \
          WHERE account_id = $1 AND status NOT IN ('running', 'stopped', 'deleted')",
    )
    .bind(account_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for (id, name, status) in others {
        let docker_name = docker_container_name(&name, account_id);
        if !container_is_running(&docker_name).await {
            continue;
        }
        let out = crate::sudo::Sudo::new()
            .args([crate::services::docker::DOCKER_GUARD, "stop", &docker_name])
            .output()
            .await;
        if !out.is_ok_and(|o| o.status.success()) {
            tracing::warn!(%id, status, "could not stop a suspended account's container");
            continue;
        }
        // A finished build of a suspended account is not started either
        // (execute_build_and_deploy); unsuspend starts the container again.
        let _ = sqlx::query(
            "UPDATE docker_containers SET stopped_by_suspension = TRUE, \
                    status = CASE WHEN status = 'building' THEN status ELSE 'stopped' END, \
                    updated_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .execute(db)
        .await;
    }
    let running: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM docker_containers WHERE account_id = $1 AND status = 'running'",
    )
    .bind(account_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for id in running {
        match stop_container(db, id, account_id).await {
            Ok(_) => {
                let _ = sqlx::query("UPDATE docker_containers SET stopped_by_suspension = TRUE WHERE id = $1")
                    .bind(id)
                    .execute(db)
                    .await;
            }
            Err(e) => tracing::warn!(error = %e, %id, "could not stop a suspended account's container"),
        }
    }
}

/// Whether Docker reports the container as running.
async fn container_is_running(docker_name: &str) -> bool {
    crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "inspect", "-f", "{{.State.Running}}", docker_name])
        .output()
        .await
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
}

/// Unsuspend: start again what [`stop_for_suspension`] stopped (the start
/// re-checks bind mounts as always).
pub async fn start_after_suspension(db: &PgPool, account_id: Uuid) {
    let stopped: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE docker_containers SET stopped_by_suspension = FALSE \
         WHERE account_id = $1 AND stopped_by_suspension RETURNING id",
    )
    .bind(account_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for id in stopped {
        if let Err(e) = start_container(db, id, account_id).await {
            tracing::warn!(error = %e, %id, "could not start a container after unsuspend");
        }
    }
}

pub async fn start_container(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
) -> Result<DockerContainer, AppError> {
    let container = get_container(db, id, account_id).await?;

    // The row can say "running" for a container a refused restart left
    // stopped; Docker's own state decides.
    if container.status.as_deref() == Some("running")
        && docker_is_running(&docker_container_name(&container.name, account_id)).await != Some(false)
    {
        return Err(AppError::Conflict(
            "Container is already running".to_owned(),
        ));
    }

    // The kernel re-resolves bind-mount sources on every start: re-check them
    // now rather than trusting the canonicalization done at creation time.
    let docker_name = docker_container_name(&container.name, account_id);
    if let Err(e) = revalidate_container_mounts(db, &container).await {
        // A container created before pinning that cannot be converted (its
        // folder does not pass): the owner gets the rebuild message, 409,
        // with the reason.
        if is_unpinned(&docker_name).await {
            return Err(AppError::Conflict(conversion_failed_text(&e.to_string())));
        }
        return Err(e);
    }

    let output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "start", &docker_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker start failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Created before pinning: converted now, or 409 with the text.
        if unpinned_text(&stderr).is_some() {
            return convert_legacy_container(db, &container).await;
        }
        // Gone after a conversion that failed: the pinned recreate from
        // its stored definition is tried again; the rebuild text only
        // when that fails.
        if stderr.contains("No such container") && container_has_bind_mounts(&container) {
            return recreate_gone(db, &container).await;
        }
        if let Some(m) = unsafe_folder_text(&stderr) {
            mark_stopped(db, id).await;
            return Err(AppError::Conflict(m));
        }
        return Err(AppError::SystemCommand(start_failure_message(
            container.run_as_root,
            &stderr,
        )));
    }

    sqlx::query_as::<_, DockerContainer>(
        "UPDATE docker_containers SET status = 'running', updated_at = NOW() WHERE id = $1 RETURNING *",
    )
    .bind(id)
    .fetch_one(db)
    .await
    .map_err(AppError::Database)
}

/// Stop a container.
pub async fn stop_container(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
) -> Result<DockerContainer, AppError> {
    let container = get_container(db, id, account_id).await?;

    if container.status.as_deref() == Some("stopped") {
        return Err(AppError::Conflict(
            "Container is already stopped".to_owned(),
        ));
    }

    let docker_name = docker_container_name(&container.name, account_id);

    let output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "stop", &docker_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker stop failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::warn!(error = %stderr, "docker stop failed for {}", docker_name);
    }

    sqlx::query_as::<_, DockerContainer>(
        "UPDATE docker_containers SET status = 'stopped', updated_at = NOW() WHERE id = $1 RETURNING *",
    )
    .bind(id)
    .fetch_one(db)
    .await
    .map_err(AppError::Database)
}

/// Restart a container.
pub async fn restart_container(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
) -> Result<DockerContainer, AppError> {
    let container = get_container(db, id, account_id).await?;

    // A restart re-resolves every bind-mount source; re-check them first.
    let docker_name = docker_container_name(&container.name, account_id);
    if let Err(e) = revalidate_container_mounts(db, &container).await {
        if is_unpinned(&docker_name).await {
            return Err(AppError::Conflict(conversion_failed_text(&e.to_string())));
        }
        return Err(e);
    }

    let output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "restart", &docker_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker restart failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if unpinned_text(&stderr).is_some() {
            // docker-guard stopped it before it refused: converted now.
            return convert_legacy_container(db, &container).await;
        }
        if stderr.contains("No such container") && container_has_bind_mounts(&container) {
            return recreate_gone(db, &container).await;
        }
        // docker-guard stopped it before it refused: the row says so.
        if let Some(m) = unsafe_folder_text(&stderr) {
            mark_stopped(db, id).await;
            return Err(AppError::Conflict(m));
        }
        return Err(AppError::SystemCommand(format!(
            "Failed to restart container: {stderr}"
        )));
    }

    sqlx::query_as::<_, DockerContainer>(
        "UPDATE docker_containers SET status = 'running', updated_at = NOW() WHERE id = $1 RETURNING *",
    )
    .bind(id)
    .fetch_one(db)
    .await
    .map_err(AppError::Database)
}

/// The root-owned helper every docker verb with a container, volume, image or
/// build argument goes through (installer/solo/lib/sudoers.sh,
/// solo_docker_guard_script): it takes the real argv and accepts exactly the
/// shapes the panel emits, then runs /usr/bin/docker (a sudo rule per verb
/// cannot fix the arguments that follow it).
pub const DOCKER_GUARD: &str = "/usr/local/lib/amira-solo/docker-guard.sh";

// ── Named volumes ───────────────────────────────────────────────────

/// The namespaced named volumes in a stored `volumes` JSON array.
///
/// Bind mounts are skipped: those are host paths inside the tenant's home and
/// must never be removed by a container delete.
fn named_volumes_of(volumes: Option<&serde_json::Value>) -> Vec<String> {
    let Some(arr) = volumes.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(serde_json::Value::as_str)
        .filter_map(|mount| mount.split(':').next())
        .filter(|source| !source.is_empty() && !is_bind_mount_source(source))
        .map(str::to_owned)
        .collect()
}

/// Map every named volume that a still-live container mounts to the container
/// names that mount it.
///
/// Deleted containers are excluded (their rows are soft-deleted), and `exclude`
/// lets the caller drop the container currently being removed.
async fn volume_usage(
    db: &PgPool,
    exclude: Option<Uuid>,
    only_account: Option<Uuid>,
) -> Result<std::collections::HashMap<String, Vec<String>>, AppError> {
    let containers = sqlx::query_as::<_, DockerContainer>(
        "SELECT * FROM docker_containers WHERE status <> 'deleted' \
         AND ($1::uuid IS NULL OR account_id = $1)",
    )
    .bind(only_account)
    .fetch_all(db)
    .await?;

    let mut usage: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for container in &containers {
        if Some(container.id) == exclude {
            continue;
        }
        for volume in named_volumes_of(container.volumes.as_ref()) {
            usage.entry(volume).or_default().push(container.name.clone());
        }
    }
    Ok(usage)
}

/// `sudo docker volume rm <name>` — the name must already be validated as a
/// namespaced volume belonging to the caller.
async fn docker_volume_rm(name: &str) -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "volume", "rm", name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker volume rm failed: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::SystemCommand(format!(
            "Failed to remove volume {name}: {stderr}"
        )));
    }
    Ok(())
}

/// List the account's named volumes as Docker knows them, annotated with
/// whether any live container still mounts each one.
pub async fn list_volumes(
    db: &PgPool,
    account_id: Uuid,
) -> Result<Vec<crate::models::docker::DockerVolume>, AppError> {
    let system_user = account_system_user(db, account_id).await?;
    let users = all_system_users(db).await?;

    // New-style names start with `amira_<user>-`; old-style ones are listed
    // only when this account is their owner (see `volume_owner`).
    let mut names = docker_volumes_with_prefix(&volume_prefix(&system_user)).await?;
    names.extend(docker_volumes_with_prefix(&legacy_volume_prefix(&system_user)).await?);
    names.extend(docker_volumes_with_prefix(&dash_volume_prefix(&system_user)).await?);
    names.sort();
    names.dedup();

    // Only this account's containers are named in `used_by`.
    let usage = volume_usage(db, None, Some(account_id)).await?;
    let mut volumes = Vec::new();
    for name in names {
        if users.owner(&name) != Some(system_user.as_str()) {
            continue;
        }
        let mut used_by = usage.get(&name).cloned().unwrap_or_default();
        // A Compose stack's volume: its containers are not docker_containers
        // rows, so it showed in_use: false while the stack ran.
        if let Some(project) = users.project_of(&name) {
            used_by.push(format!("Compose stack {project}"));
        }
        let short_name = name
            .strip_prefix(&volume_prefix(&system_user))
            .or_else(|| name.strip_prefix(&legacy_volume_prefix(&system_user)))
            .or_else(|| name.strip_prefix(&dash_volume_prefix(&system_user)))
            .unwrap_or(&name)
            .to_owned();
        volumes.push(crate::models::docker::DockerVolume {
            short_name,
            in_use: !used_by.is_empty(),
            name,
            used_by,
        });
    }
    Ok(volumes)
}

/// Remove one named volume belonging to the account. Refuses while any live
/// container still mounts it — Docker would refuse too, but a clear 409 beats
/// a raw daemon error.
pub async fn remove_volume(db: &PgPool, account_id: Uuid, name: &str) -> Result<(), AppError> {
    let system_user = account_system_user(db, account_id).await?;
    let users = all_system_users(db).await?;

    // Accept the full name or the tenant-facing short name; never a volume
    // that belongs to another account.
    validate_named_volume(name)?;
    let candidates = if name.starts_with("amira_") || name.starts_with("amira-vol-") {
        vec![name.to_owned()]
    } else {
        vec![
            format!("{}{name}", volume_prefix(&system_user)),
            format!("{}{name}", legacy_volume_prefix(&system_user)),
            format!("{}{name}", dash_volume_prefix(&system_user)),
        ]
    };
    if !candidates
        .iter()
        .any(|c| users.owner(c) == Some(system_user.as_str()))
    {
        return Err(AppError::Forbidden);
    }
    let mut existing = docker_volumes_with_prefix(&volume_prefix(&system_user)).await?;
    existing.extend(docker_volumes_with_prefix(&legacy_volume_prefix(&system_user)).await?);
    existing.extend(docker_volumes_with_prefix(&dash_volume_prefix(&system_user)).await?);
    let full = candidates
        .into_iter()
        .find(|c| existing.contains(c) && users.owner(c) == Some(system_user.as_str()))
        .ok_or(AppError::NotFound)?;
    validate_named_volume(&full)?;

    // Any live container (of any account) still mounting it blocks removal;
    // only this account's container names are disclosed.
    let all_usage = volume_usage(db, None, None).await?;
    if all_usage.get(&full).is_some_and(|u| !u.is_empty()) {
        let own = volume_usage(db, None, Some(account_id)).await?;
        let names = own.get(&full).cloned().unwrap_or_default();
        return Err(AppError::Conflict(format!(
            "Volume '{full}' is still mounted by: {}",
            if names.is_empty() { "a container".to_owned() } else { names.join(", ") }
        )));
    }

    match docker_volume_rm(&full).await {
        // Mounted by something Docker knows (a running Compose stack): a
        // clear 409, not a 500 "system command failed".
        Err(AppError::SystemCommand(msg)) if volume_rm_refused_in_use(&msg) => Err(AppError::Conflict(match users.project_of(&full) {
            Some(project) => format!(
                "Volume '{full}' is in use by the Compose stack {project}: take the stack down (or remove the volume from its compose file and redeploy) first"
            ),
            None => format!("Volume '{full}' is in use by a container: stop and remove that container first"),
        })),
        other => other,
    }
}

/// Docker refused `volume rm` because a container uses the volume.
fn volume_rm_refused_in_use(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("volume is in use") || s.contains("in use by")
}

/// Delete a container (force remove + soft-delete in DB).
///
/// `remove_volumes` additionally removes the container's **named** volumes
/// (never its bind mounts) that no other live container references. It
/// defaults to false: a named volume is durable storage, and silently
/// destroying a database volume on container delete would be worse than
/// leaking it.
pub async fn delete_container(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    remove_volumes: bool,
    paths: Option<&crate::config::PathsConfig>,
) -> Result<(), AppError> {
    let container = get_container(db, id, account_id).await?;
    let docker_name = docker_container_name(&container.name, account_id);

    // Force remove the Docker container.
    let output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "rm", "-f", &docker_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker rm failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::warn!(error = %stderr, "docker rm -f failed for {} (may already be removed)", docker_name);
    }

    // For Dockerfile containers, also remove the built image.
    if container.source_type.as_deref() == Some("dockerfile") {
        let image_tag = format!("amira_built_{docker_name}:latest");
        let rmi_output = crate::sudo::Sudo::new()
            .args([crate::services::docker::DOCKER_GUARD, "rmi", "-f", &image_tag])
            .output()
            .await;
        if let Ok(out) = rmi_output {
            if !out.status.success() {
                tracing::warn!("docker rmi failed for {} (may not exist)", image_tag);
            }
        }
    }

    // The site the container was published on is
    // written back to what still serves the domain (another backend, else
    // its files) BEFORE the row lets the port go; a failure keeps the row,
    // and with it the port, and is returned (removing again retries).
    // The site's rewrite, its activation and the row's
    // soft delete (which lets the port go) happen under the domain's lock.
    let soft_delete = || async {
        sqlx::query("UPDATE docker_containers SET status = 'deleted', updated_at = NOW() WHERE id = $1")
            .bind(id)
            .execute(db)
            .await?;
        Ok::<(), AppError>(())
    };
    let domain_id: Option<Uuid> = sqlx::query_scalar("SELECT domain_id FROM docker_containers WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .flatten();
    match (paths, domain_id, container.port.and_then(|p| u16::try_from(p).ok())) {
        (Some(paths), Some(did), Some(port)) => {
            crate::services::site_backends::detach_and_release(db, paths, did, &[port], soft_delete).await.map_err(|e| {
                AppError::Conflict(format!("The container was removed, but its website could not be written back to its files yet ({e}); remove it again."))
            })?;
        }
        _ => soft_delete().await?,
    }

    // Named volumes outlive `docker rm -f`, so without this they accumulate
    // silently in the daemon's storage with no REST way to reclaim them.
    // Removal is best-effort: the container row is already gone, and a volume
    // that cannot be removed is still listed by GET /docker/volumes.
    if remove_volumes {
        let usage = volume_usage(db, Some(id), None).await?;
        let owner = account_system_user(db, container.account_id).await?;
        let all_users = all_system_users(db).await?;
        for volume in named_volumes_of(container.volumes.as_ref()) {
            // A row stored before the separator change may name another
            // account's old-style volume: never remove that one.
            if all_users.owner(&volume) != Some(owner.as_str()) {
                tracing::warn!(volume = %volume, "keeping named volume: owned by another account");
                continue;
            }
            if let Some(users) = usage.get(&volume) {
                tracing::info!(
                    volume = %volume,
                    used_by = %users.join(", "),
                    "keeping named volume: still mounted by another container"
                );
                continue;
            }
            if let Err(e) = docker_volume_rm(&volume).await {
                tracing::warn!(volume = %volume, error = %e, "failed to remove named volume");
            }
        }
    }

    Ok(())
}

/// Rebuild a container: remove existing, recreate with current settings, start.
///
/// For Dockerfile-based containers, this triggers a build_and_deploy instead.
pub async fn rebuild_container(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    encryption_key: Option<&[u8; 32]>,
    build_semaphore: Option<Arc<Semaphore>>,
) -> Result<DockerContainer, AppError> {
    let container = get_container(db, id, account_id).await?;

    // For Dockerfile containers, trigger a build_and_deploy instead.
    if container.source_type.as_deref() == Some("dockerfile") {
        let encryption_key = encryption_key.ok_or_else(|| {
            AppError::Internal("encryption_key required for Dockerfile rebuild".to_owned())
        })?;
        let build_semaphore = build_semaphore.ok_or_else(|| {
            AppError::Internal("build_semaphore required for Dockerfile rebuild".to_owned())
        })?;
        let _event = trigger_docker_deploy(
            db,
            id,
            account_id,
            "manual",
            None,
            None,
            encryption_key,
            build_semaphore,
        )
        .await?;
        return get_container(db, id, account_id).await;
    }

    recreate(db, &container, false, FolderOwners::Keep).await
}

/// A container created before its host
/// folders were pinned is CONVERTED by the panel — recreated from its stored
/// definition (image, tag, name, ports, limits, env, volumes), pinned, with
/// the image it ran (`--pull=never`, nothing built) — when it is found
/// stopped: by the panel's supervision, Start or Restart. Its data in its
/// folders and named volumes stays; what it kept only inside the container
/// does not (as with Rebuild). When that fails, the owner is told to rebuild
/// (409, on every surface).
///
/// It runs as the account's user afterwards. When the old one
/// ran as another user (root, or the image's own user), the files it wrote
/// into its host folders are handed to the account before the new one
/// starts ([`hand_over_host_folders`]); otherwise a database it wrote as
/// root cannot be written any more ("attempt to write a readonly database").
pub async fn convert_legacy_container(db: &PgPool, container: &DockerContainer) -> Result<DockerContainer, AppError> {
    tracing::info!(container = %container.name, "a container created before pinning: recreated pinned from its stored definition (same image, no pull)");
    // Asked before the old container is removed.
    let ran_as = config_user(&docker_container_name(&container.name, container.account_id)).await;
    match recreate(db, container, true, FolderOwners::Converted(ran_as.as_deref())).await {
        Ok(c) if c.status.as_deref() == Some("running") => Ok(c),
        Ok(_) => Err(AppError::Conflict(conversion_failed_text("it did not start"))),
        Err(e) => Err(AppError::Conflict(conversion_failed_text(&e.to_string()))),
    }
}

/// A container that is gone (an earlier recreate failed after removing it)
/// is created again, pinned, from its stored settings; the answer when that
/// fails says so, not "created before pinning".
async fn recreate_gone(db: &PgPool, container: &DockerContainer) -> Result<DockerContainer, AppError> {
    match recreate(db, container, true, FolderOwners::Keep).await {
        Ok(c) if c.status.as_deref() == Some("running") => Ok(c),
        Ok(_) => Err(AppError::Conflict(gone_text("it did not start"))),
        Err(e) => Err(AppError::Conflict(gone_text(&e.to_string()))),
    }
}

/// The 409 text of [`recreate_gone`]. Pure.
fn gone_text(why: &str) -> String {
    format!("This container is not there any more (an earlier recreate of it failed), and creating it again from its settings failed too: {why}. Fix the cause, then Start it again or use Rebuild.")
}

/// Whether docker-guard says the container's host binds are not its pins
/// (created before pinning). Unknown is `false`.
async fn is_unpinned(docker_name: &str) -> bool {
    crate::sudo::Sudo::new()
        .args([DOCKER_GUARD, "pinned", docker_name])
        .output()
        .await
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "unpinned")
}

/// The row says the container is stopped (Docker has it stopped).
async fn mark_stopped(db: &PgPool, id: Uuid) {
    let _ = sqlx::query("UPDATE docker_containers SET status = 'stopped', updated_at = NOW() WHERE id = $1").bind(id).execute(db).await;
}

/// Whether Docker runs the container now (`None`: unknown).
async fn docker_is_running(docker_name: &str) -> Option<bool> {
    let out = crate::sudo::Sudo::new()
        .args([DOCKER_GUARD, "inspect", "-f", "{{.State.Running}}", docker_name])
        .output()
        .await
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim() == "true")
}

/// docker-guard's refusal of a host folder that does not pass now: the
/// owner's message (409), not a 500. `None` for any other failure. Pure.
fn unsafe_folder_text(stderr: &str) -> Option<String> {
    stderr.contains("is not safe to mount").then(|| {
        let why = stderr.lines().find(|l| l.contains("is not safe to mount")).unwrap_or(stderr).trim_start_matches("amira-docker-guard: ").trim();
        format!("The container was not started: {why}")
    })
}

/// Whether the image is in the local store (docker-guard image-exists).
async fn image_exists(image_ref: &str) -> bool {
    crate::sudo::Sudo::new()
        .args([DOCKER_GUARD, "image-exists", image_ref])
        .output()
        .await
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "yes")
}

/// What the owner is told when the automatic conversion failed. Pure.
#[must_use]
pub fn conversion_failed_text(why: &str) -> String {
    format!("{LEGACY_REBUILD_TEXT} (The panel tried to convert it itself and could not: {why}.)")
}

/// What a recreate does about the owners of the files in the host folders.
#[derive(Clone, Copy)]
enum FolderOwners<'a> {
    /// Nothing (Rebuild, a container created again after it was gone).
    Keep,
    /// The conversion of a container created before pinning, with the
    /// `.Config.User` it ran as (`None`: it could not be asked).
    Converted(Option<&'a str>),
}

/// The user a container runs as (`docker inspect`'s `.Config.User`; empty:
/// the image's own user, root unless the image says otherwise). `None`:
/// unknown.
async fn config_user(docker_name: &str) -> Option<String> {
    let out = crate::sudo::Sudo::new()
        .args([DOCKER_GUARD, "inspect", "-f", "{{.Config.User}}", docker_name])
        .output()
        .await
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Whether a `.Config.User` value is the account's uid (with any group:
/// the files it wrote are the account's). A name or another number is not.
/// Pure.
fn ran_as_account(user: &str, uid: u32) -> bool {
    user.split(':').next().is_some_and(|u| u == uid.to_string())
}

/// One folder in the answer of `docker-guard.sh handover`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HandedFolder {
    /// `done changed=…`, `incomplete-cap …`, `refused: …`.
    result: String,
    source: String,
}

impl HandedFolder {
    fn done(&self) -> bool {
        self.result.starts_with("done ")
    }

    /// A count of the result (`changed`, `hardlinks`, `otherfs`, `other`).
    fn count(&self, what: &str) -> u64 {
        self.result
            .split_whitespace()
            .find_map(|w| w.strip_prefix(what).and_then(|r| r.strip_prefix('=')))
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    }
}

/// The folders and the record file of `docker-guard.sh handover`. Pure.
fn parse_handover(stdout: &str) -> (Vec<HandedFolder>, Option<String>) {
    let mut folders = Vec::new();
    let mut record = None;
    for line in stdout.lines() {
        let mut it = line.splitn(3, '\t');
        match (it.next(), it.next(), it.next()) {
            (Some("folder"), Some(result), Some(source)) => folders.push(HandedFolder { result: result.to_owned(), source: source.to_owned() }),
            (Some("record"), Some(file), None) => record = Some(file.to_owned()),
            _ => {}
        }
    }
    (folders, record)
}

/// The administrator's alert after a handover (or when there was none to
/// make). `None` = complete. Pure.
fn handover_alert(name: &str, docker_name: &str, ran_as: Option<&str>, folders: &[HandedFolder], record: Option<&str>, complete: bool) -> String {
    let who = match ran_as {
        Some("") => "the image's own user (root unless the image says otherwise)".to_owned(),
        Some(u) => format!("user {u}"),
        None => "a user the panel could not read".to_owned(),
    };
    let places: Vec<&str> = folders.iter().map(|f| f.source.as_str()).collect();
    let places = if places.is_empty() { "its host folders".to_owned() } else { places.join(", ") };
    let changed: u64 = folders.iter().map(|f| f.count("changed")).sum();
    let hardlinks: u64 = folders.iter().map(|f| f.count("hardlinks")).sum();
    let otherfs: u64 = folders.iter().map(|f| f.count("otherfs")).sum();
    let mut left = Vec::new();
    if hardlinks > 0 {
        left.push(format!("{hardlinks} hard-linked file(s)"));
    }
    if otherfs > 0 {
        left.push(format!("{otherfs} folder(s) on another filesystem"));
    }
    let other: u64 = folders.iter().map(|f| f.count("other")).sum();
    if other > 0 {
        left.push(format!("{other} link(s) or special file(s)"));
    }
    let deep: u64 = folders.iter().map(|f| f.count("deep")).sum();
    if deep > 0 {
        left.push(format!("{deep} entr(ies) nested too deep or with too long a path"));
    }
    let failed: u64 = folders.iter().map(|f| f.count("failed")).sum();
    if failed > 0 {
        left.push(format!("{failed} entr(ies) whose owner could not be changed"));
    }
    let left = if left.is_empty() { String::new() } else { format!(" Left as they were (owned by another user): {}.", left.join(", ")) };
    let record = record.map_or_else(String::new, |r| format!(" The previous owners are listed in {r} (readable by root only)."));
    let command = format!("sudo /usr/local/lib/amira-solo/docker-guard.sh handover {docker_name} --all");
    if complete {
        format!(
            "Container {name} was created before Amira Solo pinned its host folders and ran as {who}; it was converted and now runs as the account's user. {changed} file(s) and folder(s) in {places} that the account did not own now belong to the account.{left}{record}"
        )
    } else {
        let why: Vec<String> = folders.iter().filter(|f| !f.done()).map(|f| format!("{}: {}", f.source, f.result)).collect();
        let why = if ran_as.is_none() {
            "the panel could not read which user it ran as, so nothing was changed".to_owned()
        } else if why.is_empty() {
            "the panel could not run the handover".to_owned()
        } else {
            why.join("; ")
        };
        format!(
            "Container {name} was created before Amira Solo pinned its host folders and ran as {who}; it was converted and now runs as the account's user, but the files it wrote in {places} could not all be given to the account ({why}). It may fail to write its data. As root, run: {command} — then restart the container.{left}{record}"
        )
    }
}

/// After the conversion's create and before its start, the
/// files the old container left in its host folders that the account does
/// not own become the account's (`docker-guard.sh handover`: the pinned
/// folders only, by descriptor, no link followed, one filesystem, no
/// hard-linked file, bounded). Logged, and one alert for the administrator
/// naming the container and the folders, with the command to finish it
/// when it is not complete. Never fails the conversion.
/// How long the panel waits for `docker-guard.sh handover`: longer than the
/// helper's own deadline for the whole call (`HANDOVER_SECS`, which ends
/// every walk and still prints what was done), so the answer always
/// arrives; a test compares the two.
const HANDOVER_WAIT_SECS: u64 = 300;

async fn hand_over_host_folders(db: &PgPool, container: &DockerContainer, docker_name: &str, ran_as: Option<&str>) {
    let (folders, record, complete) = if ran_as.is_none() {
        tracing::warn!(container = %container.name, "converted: the user the old container ran as could not be read; its host folders were not handed to the account");
        (Vec::new(), None, false)
    } else {
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(HANDOVER_WAIT_SECS),
            crate::sudo::Sudo::new().args([DOCKER_GUARD, "handover", docker_name]).output(),
        )
        .await;
        match out {
            Ok(Ok(o)) => {
                let (folders, record) = parse_handover(&String::from_utf8_lossy(&o.stdout));
                let complete = o.status.success() && !folders.is_empty() && folders.iter().all(HandedFolder::done);
                if !o.status.success() && folders.is_empty() {
                    tracing::warn!(container = %container.name, error = %String::from_utf8_lossy(&o.stderr).trim(), "converted: its host folders could not be handed to the account");
                }
                (folders, record, complete)
            }
            Ok(Err(e)) => {
                tracing::warn!(container = %container.name, error = %e, "converted: the handover of its host folders could not be run");
                (Vec::new(), None, false)
            }
            Err(_) => {
                tracing::warn!(container = %container.name, "converted: the handover of its host folders did not answer within {HANDOVER_WAIT_SECS} s");
                // Not "nothing changed": the helper may still be at work.
                let unknown = HandedFolder {
                    result: format!("no answer within {HANDOVER_WAIT_SECS} s; the helper may still have changed owners: see the records in /var/lib/amira-solo/handover/"),
                    source: "its host folders".to_owned(),
                };
                (vec![unknown], None, false)
            }
        }
    };
    let changed: u64 = folders.iter().map(|f| f.count("changed")).sum();
    tracing::info!(container = %container.name, changed, complete, record = record.as_deref().unwrap_or(""), "converted: files in its host folders handed to the account");
    let message = handover_alert(&container.name, docker_name, ran_as, &folders, record.as_deref(), complete);
    let meta = serde_json::json!({
        "container": container.name,
        "account_id": container.account_id,
        "ran_as": ran_as,
        "folders": folders.iter().map(|f| serde_json::json!({ "source": f.source, "result": f.result })).collect::<Vec<_>>(),
        "record": record,
        "complete": complete,
    });
    if let Err(e) = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('docker', 'warning', $1, $2)")
        .bind(&message)
        .bind(&meta)
        .execute(db)
        .await
    {
        tracing::error!(container = %container.name, error = %e, "the handover alert could not be recorded");
    }
}

/// Recreate `container` from its database row and start it (Rebuild of an
/// image container; the conversion of a legacy one with `no_pull`).
async fn recreate(db: &PgPool, container: &DockerContainer, no_pull: bool, owners: FolderOwners<'_>) -> Result<DockerContainer, AppError> {
    let (id, account_id) = (container.id, container.account_id);
    // Get system user for volume validation.
    let account =
        sqlx::query_as::<_, crate::models::Account>("SELECT * FROM accounts WHERE id = $1")
            .bind(account_id)
            .fetch_optional(db)
            .await?
            .ok_or(AppError::NotFound)?;
    // Never for an account that is not active.
    if account.status != "active" {
        return Err(AppError::Conflict(format!("The account is {}: the container was not recreated.", account.status)));
    }

    let system_user = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Account has no system user".to_owned()))?;

    // Re-check the stored bind mounts before destroying the current container,
    // so an unsafe mount fails the request instead of leaving nothing running.
    revalidate_mounts(container, system_user)?;

    // Defensive: a row that somehow pairs `run_as_root` with a bind mount must
    // never be rebuilt into a running container.
    enforce_run_as_root_no_binds(container.run_as_root, container.volumes.as_ref())?;

    // Resolve the tenant identity the rebuilt container will run as. `None` for
    // `run_as_root` containers, which carry no `--user` pin.
    let identity = if container.run_as_root {
        None
    } else {
        Some(tenant_uid_gid(system_user).await?)
    };

    let docker_name = docker_container_name(&container.name, account_id);

    // Build docker create command with current DB settings (every check
    // first: the container is removed only after all of them passed).
    let (mem_cap, cpu_cap) = plan_caps(db, container.account_id).await?;
    let memory_limit = effective_limit(container.memory_limit_mb, 256, mem_cap);
    let cpu_limit = effective_limit(container.cpu_limit_pct, 25, cpu_cap);
    let container_port = container.container_port.unwrap_or(80);
    let port = container
        .port
        .ok_or_else(|| AppError::Internal("Container has no allocated port".to_owned()))?;
    let restart_policy = container
        .restart_policy
        .as_deref()
        .unwrap_or("unless-stopped");

    let mut args = vec![
        "create".to_owned(),
        "--name".to_owned(),
        docker_name.clone(),
        format!("--memory={}m", memory_limit),
        format!("--cpus={}", f64::from(cpu_limit) / 100.0),
        format!("-p=127.0.0.1:{port}:{container_port}"),
        format!("--restart={restart_policy}"),
    ];
    if no_pull {
        args.push("--pull=never".to_owned());
    }
    // Same hardening as the create path; see `push_runtime_hardening`.
    push_runtime_hardening(&mut args, identity);

    // Add env vars.
    if let Some(ref ev) = container.env_vars {
        let pairs = validate_env_vars(ev)?;
        for (key, val) in &pairs {
            args.push("-e".to_owned());
            args.push(format!("{key}={val}"));
        }
    }

    // Add volumes.
    if let Some(ref vols) = container.volumes {
        let scope = volume_scope(db, account_id, system_user).await?;
        let validated = validate_volumes(vols, &scope)?;
        for vol in &validated {
            args.push("-v".to_owned());
            args.push(vol.clone());
        }
    }

    // A container built from a Dockerfile runs its BUILT image; the row's
    // image is a placeholder.
    let image_ref = if container.source_type.as_deref() == Some("dockerfile") {
        format!("amira_built_{docker_name}:latest")
    } else {
        format!("{}:{}", container.image, container.tag)
    };
    if no_pull && !image_exists(&image_ref).await {
        return Err(AppError::Conflict(conversion_failed_text(&format!("its image {image_ref} is not on this server any more"))));
    }
    args.push(image_ref);

    // Only now is the old container removed.
    let _ = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "rm", "-f", &docker_name])
        .output()
        .await;

    let spec_mode = if container.run_as_root {
        SpecMode::Root
    } else {
        SpecMode::Pinned
    };
    let output = run_container_spec(spec_mode, system_user, &args).await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if let Err(e) = sqlx::query(
            "UPDATE docker_containers SET status = 'error', updated_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .execute(db)
        .await
        {
            tracing::error!(error = %e, "Failed to update container status to error during rebuild");
        }
        return Err(AppError::SystemCommand(format!(
            "Failed to recreate container: {stderr}"
        )));
    }

    let cid = String::from_utf8_lossy(&output.stdout).trim().to_owned();

    // Update container ID.
    if let Err(e) = sqlx::query(
        "UPDATE docker_containers SET container_id = $1, updated_at = NOW() WHERE id = $2",
    )
    .bind(&cid)
    .bind(id)
    .execute(db)
    .await
    {
        tracing::error!(error = %e, "Failed to update container_id during rebuild");
    }

    // A converted container that ran as another user: its files in the
    // host folders become the account's before it starts.
    if let (FolderOwners::Converted(ran_as), Some((uid, _))) = (owners, identity) {
        if container_has_bind_mounts(container) && !ran_as.is_some_and(|u| ran_as_account(u, uid)) {
            hand_over_host_folders(db, container, &docker_name, ran_as).await;
        }
    }

    // Start the rebuilt container (re-check the mounts one last time).
    revalidate_mounts(container, system_user)?;
    // The account again, right before the start:
    // a suspended account's container is left stopped and marked.
    // A database error fails the recreate (`?`); a deleted account starts
    // nothing; only a status read as not active leaves it stopped and
    // marked.
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM accounts WHERE id = $1").bind(account_id).fetch_optional(db).await?;
    let Some(status) = status else {
        // The replacement is created already: removed (pins released), not
        // left outside the panel.
        let rm = crate::sudo::Sudo::new().args([crate::services::docker::DOCKER_GUARD, "rm", "-f", &docker_name]).output().await;
        if !rm.as_ref().is_ok_and(|o| o.status.success()) {
            tracing::error!(container = %docker_name, "the account is gone: removing the recreated container failed");
        }
        return Err(AppError::NotFound);
    };
    if status != "active" {
        sqlx::query("UPDATE docker_containers SET status = 'stopped', stopped_by_suspension = TRUE, updated_at = NOW() WHERE id = $1").bind(id).execute(db).await?;
        return Err(AppError::Conflict("The account is suspended: the container was recreated but not started.".to_owned()));
    }
    let start_output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "start", &docker_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker start failed: {e}")))?;

    let new_status = if start_output.status.success() {
        "running"
    } else {
        "error"
    };

    sqlx::query_as::<_, DockerContainer>(
        "UPDATE docker_containers SET status = $2, updated_at = NOW() WHERE id = $1 RETURNING *",
    )
    .bind(id)
    .bind(new_status)
    .fetch_one(db)
    .await
    .map_err(AppError::Database)
}

/// Get container logs.
pub async fn get_logs(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
    lines: u32,
) -> Result<String, AppError> {
    let container = get_container(db, id, account_id).await?;
    let docker_name = docker_container_name(&container.name, account_id);

    let lines_str = lines.min(10_000).to_string();
    let output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "logs", "--tail", &lines_str, &docker_name])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker logs failed: {e}")))?;

    // Docker writes stdout to stdout and stderr to stderr; combine both.
    let mut combined = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr_content = String::from_utf8_lossy(&output.stderr);
    if !stderr_content.is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(&stderr_content);
    }

    Ok(combined)
}

/// Get live stats for a container.
pub async fn get_stats(
    db: &PgPool,
    id: Uuid,
    account_id: Uuid,
) -> Result<DockerContainerStats, AppError> {
    let container = get_container(db, id, account_id).await?;

    if container.status.as_deref() != Some("running") {
        return Err(AppError::BadRequest(
            "Container must be running to view stats".to_owned(),
        ));
    }

    let docker_name = docker_container_name(&container.name, account_id);

    let output = crate::sudo::Sudo::new()
        .args([
            crate::services::docker::DOCKER_GUARD,
            "stats",
            "--no-stream",
            "--format",
            "{{json .}}",
            &docker_name,
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("docker stats failed: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "Failed to get container stats: {stderr}"
        )));
    }

    let raw = String::from_utf8_lossy(&output.stdout);
    let stats = parse_docker_stats(&raw)?;

    Ok(stats)
}

// ── Dockerfile build pipeline ────────────────────────────────────────

/// The app's environment variables as a `.env` file for the build context —
/// what Easypanel does. Nuxt, Vite, SvelteKit and Next read `.env` while
/// building, so a frontend that bakes `process.env.X` into its bundle gets
/// the value; npm and the shell do not read it, so `NODE_ENV=production`
/// does not drop devDependencies from `npm ci`. Values that would not
/// survive a bare `KEY=value` line are double-quoted with escapes.
fn build_dotenv(env: &[(String, String)]) -> String {
    let mut out = String::from("# Written by Amira Panel from the app's environment variables\n");
    for (k, v) in env {
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let plain = !v.is_empty()
            && !v.contains(['\n', '\r', '#', '"', '\'', '`', '\\'])
            && v.trim() == v;
        if plain || v.is_empty() {
            out.push_str(&format!("{k}={v}\n"));
        } else {
            let q = v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\r', "\\r");
            out.push_str(&format!("{k}=\"{q}\"\n"));
        }
    }
    out
}


/// Give the app's environment variables to the build: every `ARG NAME` (or
/// `ARG NAME=default`) line whose name is one of them gets that value as its
/// default, so a frontend that bakes `NEXT_PUBLIC_API_URL` (or `VITE_*`) in at
/// build time works as it does on Easypanel or Coolify. The values go into the
/// panel's own clone of the Dockerfile, never onto the docker command line
/// (where they would be visible in `ps` and would not match the sudoers rule).
fn with_build_args(dockerfile: &str, env: &[(String, String)]) -> String {
    let mut out = String::with_capacity(dockerfile.len());
    for line in dockerfile.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let ending = &line[body.len()..];
        let trimmed = body.trim_start();
        let replaced = trimmed
            .get(..4)
            .filter(|kw| kw.eq_ignore_ascii_case("ARG ") || kw.eq_ignore_ascii_case("ARG\t"))
            .and_then(|_| {
                let decl = trimmed[4..].trim();
                let name = decl.split('=').next().unwrap_or("");
                if name.is_empty()
                    || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return None;
                }
                env.iter().find(|(k, _)| k == name).map(|(_, v)| {
                    let quoted = v
                        .replace('\\', "\\\\")
                        .replace('"', "\\\"")
                        .replace('$', "\\$");
                    format!(
                        "{}ARG {name}=\"{quoted}\"",
                        &body[..body.len() - trimmed.len()]
                    )
                })
            });
        out.push_str(replaced.as_deref().unwrap_or(body));
        out.push_str(ending);
    }
    out
}

/// Generate a random webhook secret (64 hex characters from 32 random bytes).
fn generate_webhook_secret() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let bytes: [u8; 32] = rng.gen();
    hex::encode(bytes)
}

/// Validate a Dockerfile path: relative, no `..`, max 500 chars.
fn validate_dockerfile_path(path: &str) -> Result<(), AppError> {
    if path.is_empty() || path.len() > 500 {
        return Err(AppError::Validation(
            "Dockerfile path must be 1-500 characters".to_owned(),
        ));
    }
    if path.starts_with('/') {
        return Err(AppError::Validation(
            "Dockerfile path must be relative".to_owned(),
        ));
    }
    if path.contains("..") {
        return Err(AppError::Validation(
            "Dockerfile path must not contain '..'".to_owned(),
        ));
    }
    Ok(())
}

/// Validate a git repo URL.
fn validate_git_repo_url(url: &str) -> Result<(), AppError> {
    if url.is_empty() || url.len() > 500 {
        return Err(AppError::Validation(
            "Git repo URL must be 1-500 characters".to_owned(),
        ));
    }
    if !url.starts_with("https://") && !url.starts_with("http://") && !url.starts_with("git@") {
        return Err(AppError::Validation(
            "Git repo URL must start with https://, http://, or git@".to_owned(),
        ));
    }
    Ok(())
}

/// [`validate_git_repo_url`] for a hosting account (the clone is run by the
/// panel's user, so it must not reach loopback or the private network):
/// `https://` or `http://` only (no `git@`, ssh), and every address the host
/// resolves to must be public. The administrator may name anything.
async fn check_git_repo_url_for(db: &PgPool, account_id: Uuid, url: &str) -> Result<(), AppError> {
    validate_git_repo_url(url)?;
    if crate::services::load_balancer::account_is_admin(db, account_id).await {
        return Ok(());
    }
    if url.starts_with("git@") {
        return Err(AppError::Validation("Git repo URL must start with https:// (SSH repositories need an administrator)".to_owned()));
    }
    let url = hosting_git_url(url).map_err(|e| AppError::Validation(format!("Git repo URL is not allowed: {e}")))?;
    crate::services::net_guard::check_public_url(&url)
        .await
        .map_err(|e| AppError::Validation(format!("Git repo URL is not allowed: {e}")))
}

/// A hosting account's repository URL as the panel checks it AND hands it to
/// git: the parsed URL's own text, so git and the check read the same
/// host. Refused: a backslash, a control character or
/// whitespace anywhere, a user name or password, any scheme but http(s).
/// Pure.
pub(crate) fn hosting_git_url(url: &str) -> Result<String, String> {
    if url.chars().any(|c| c == '\\' || c.is_control() || c.is_whitespace()) {
        return Err("it contains a backslash, a control character or a space".to_owned());
    }
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("invalid URL: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("only http(s) repositories".to_owned());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("a user name or password in the URL (store it as a Git credential instead)".to_owned());
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err("the URL has no host".to_owned());
    }
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

/// The repository a hosting account's URL really names:
/// git's first request (`info/refs`) is made here without following
/// redirects; a redirect to another `…/info/refs?service=git-upload-pack` of
/// a public http(s) address is followed, at most 5 times. Returns the final
/// repository URL and git's `http.curloptResolve` entry pinning its host to
/// the public address checked now.
///
/// A private repository answers 401/404 until it is
/// signed in to, and only then redirects. `auth` (the saved credential's
/// header) is sent on a hop only when it is the STORED repository's own
/// origin (scheme, host, port) — never to another host. Every hop's address
/// is checked public when it is connected to (the probe client's resolver).
/// When the redirects end on another origin that does not answer without a
/// sign-in, the deploy is refused: the credential would not be sent there.
async fn public_git_target(url: &str, auth: Option<&str>) -> Result<(String, Option<String>), String> {
    const PROBE: &str = "/info/refs?service=git-upload-pack";
    let client = crate::services::net_guard::public_only_probe_client(std::time::Duration::from_secs(20))?;
    // The text that was checked, never the original string.
    let url = hosting_git_url(url)?;
    let url = url.as_str();
    let mut repo = url.to_owned();
    let mut hops = 0;
    let mut last = reqwest::StatusCode::OK;
    loop {
        crate::services::net_guard::check_public_url(&repo).await?;
        let probe = format!("{repo}{PROBE}");
        let mut req = client.get(&probe);
        if let Some(header) = auth.filter(|_| same_git_origin(url, &repo)) {
            req = req.header(reqwest::header::AUTHORIZATION, header);
        }
        let resp = req.send().await.map_err(|e| format!("{repo} could not be reached ({e})"))?;
        last = resp.status();
        if !resp.status().is_redirection() {
            break;
        }
        hops += 1;
        if hops > 5 {
            return Err(format!("{url} redirects more than 5 times"));
        }
        let location = resp.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or("");
        repo = next_git_repo(&probe, location)?;
    }
    if auth.is_some() && !same_git_origin(url, &repo) && !last.is_success() {
        return Err(cross_origin_auth_text(url, &repo));
    }
    let parsed = reqwest::Url::parse(&repo).map_err(|e| format!("invalid URL: {e}"))?;
    // A literal IP (checked public above) needs no pin: no name is resolved,
    // and libcurl 8.5 refuses the entry built for an IPv6 literal.
    if matches!(parsed.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))) {
        return Ok((repo, None));
    }
    let host = parsed.host_str().ok_or("the URL has no host")?.to_owned();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addr = crate::services::net_guard::resolve_public(&host).await?.into_iter().next().ok_or("the host has no address")?;
    let ip = match addr.ip() {
        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        v4 => v4.to_string(),
    };
    Ok((repo, Some(format!("{}:{port}:{ip}", host.trim_start_matches('[').trim_end_matches(']')))))
}

/// Whether `hop` is on the stored repository `url`'s own origin (scheme,
/// host, port): the only place its credential is sent. Pure.
#[must_use]
fn same_git_origin(url: &str, hop: &str) -> bool {
    let origin = |u: &str| reqwest::Url::parse(u).ok().map(|u| u.origin().ascii_serialization());
    origin(url).is_some_and(|o| origin(hop).as_deref() == Some(o.as_str()))
}

/// Why a private repository that moved to another host is refused. Pure.
#[must_use]
fn cross_origin_auth_text(url: &str, repo: &str) -> String {
    format!(
        "{url} redirects to {repo}, on another host that needs a sign-in; the saved Git credential is only ever sent to the host it was saved for. \
         Change the container's repository address to the new one (with a credential for that host) and deploy again."
    )
}

/// The repository a redirect of git's `info/refs` request points to. Pure.
fn next_git_repo(probe: &str, location: &str) -> Result<String, String> {
    const PROBE: &str = "/info/refs?service=git-upload-pack";
    let next = reqwest::Url::parse(probe).and_then(|b| b.join(location)).map_err(|_| format!("a redirect to an invalid address ({location})"))?;
    if !matches!(next.scheme(), "http" | "https") {
        return Err(format!("a redirect to {next}: only http(s) is allowed"));
    }
    next.as_str()
        .strip_suffix(PROBE)
        .map(str::to_owned)
        .ok_or_else(|| format!("a redirect to {next}, which is not a Git repository"))
}

/// Validate a git branch name.
fn validate_git_branch(branch: &str) -> Result<(), AppError> {
    if branch.is_empty() || branch.len() > 100 {
        return Err(AppError::Validation(
            "Branch must be 1-100 characters".to_owned(),
        ));
    }
    if !branch
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
    {
        return Err(AppError::Validation(
            "Branch name may only contain letters, digits, dots, underscores, hyphens, and slashes"
                .to_owned(),
        ));
    }
    if branch.contains("..") {
        return Err(AppError::Validation("Invalid branch name".to_owned()));
    }
    Ok(())
}

/// Create a Dockerfile-based Docker container. Triggers build in background.
pub async fn create_dockerfile_container(
    db: &PgPool,
    account_id: Uuid,
    req: CreateDockerfileContainerRequest,
    encryption_key: &[u8; 32],
    build_semaphore: Arc<Semaphore>,
) -> Result<DockerContainer, AppError> {
    // Validate inputs.
    validate_container_name(&req.name)?;
    check_git_repo_url_for(db, account_id, &req.git_repo_url).await?;
    validate_git_branch(&req.git_branch)?;
    validate_dockerfile_path(&req.dockerfile_path)?;
    validate_dockerfile_path(&req.build_context)?;
    validate_restart_policy(&req.restart_policy)?;
    // The account's build slot, before anything is written (REST and MCP
    // builds of the account share it): 409 when it has a build running.
    let slot = begin_account_build(account_id)?;

    // Check account is active and get system user.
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

    // The plan allows Docker (shared with the MCP tools).
    let plan = docker_plan(db, account.plan_id).await?;

    // Validate credential ownership if provided.
    if let Some(cred_id) = req.credential_id {
        sqlx::query_as::<_, crate::models::git_credential::GitCredential>(
            "SELECT * FROM git_credentials WHERE id = $1 AND account_id = $2",
        )
        .bind(cred_id)
        .bind(account_id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound)?;
    }

    // Resource limits within the plan's maximums (asking for more is refused).
    let memory_limit = within_plan(
        req.memory_limit_mb,
        256,
        plan.docker_memory_limit_mb,
        "memory",
        "MB",
    )?;
    let cpu_limit = within_plan(
        req.cpu_limit_pct,
        25,
        plan.docker_cpu_limit_pct,
        "CPU",
        "% of a core",
    )?;
    let container_port = req.container_port.unwrap_or(80);

    // Validate env vars if provided.
    if let Some(ref ev) = req.env_vars {
        validate_env_vars(ev)?;
    }

    // Persist only the canonicalized mount sources that were validated.
    let validated_volumes = if let Some(ref vols) = req.volumes {
        let scope = volume_scope(db, account_id, system_user).await?;
        Some(validate_volumes(vols, &scope)?)
    } else {
        None
    };

    let mut tx = db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(DOCKER_CREATION_LOCK_ID)
        .execute(&mut *tx)
        .await?;
    enforce_container_limit(&mut tx, account_id, plan.max_docker_containers, &plan.name).await?;
    let port = allocate_port(&mut tx).await?;

    // Generate webhook secret.
    let secret = generate_webhook_secret();

    // Insert DB record.
    let container = sqlx::query_as::<_, DockerContainer>(
        r#"INSERT INTO docker_containers (
            account_id, name, image, tag, port, container_port,
            memory_limit_mb, cpu_limit_pct, env_vars, volumes,
            restart_policy, status, source_type, credential_id,
            git_repo_url, git_branch, dockerfile_path, build_context,
            deploy_on_push, webhook_secret
        ) VALUES ($1, $2, 'dockerfile-build', 'latest', $3, $4, $5, $6, $7, $8, $9, 'building',
                  'dockerfile', $10, $11, $12, $13, $14, $15, $16)
        RETURNING *"#,
    )
    .bind(account_id)
    .bind(&req.name)
    .bind(port)
    .bind(container_port)
    .bind(memory_limit)
    .bind(cpu_limit)
    .bind(req.env_vars.as_ref().unwrap_or(&serde_json::json!({})))
    .bind(
        validated_volumes
            .as_ref()
            .map(|v| serde_json::json!(v))
            .unwrap_or(serde_json::json!([])),
    )
    .bind(&req.restart_policy)
    .bind(req.credential_id)
    .bind(&req.git_repo_url)
    .bind(&req.git_branch)
    .bind(&req.dockerfile_path)
    .bind(&req.build_context)
    .bind(req.deploy_on_push)
    .bind(&secret)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| map_container_insert_error(error, &req.name))?;
    tx.commit().await?;

    // Create initial deploy event and spawn background build task.
    let container_id = container.id;
    let event = sqlx::query_as::<_, DockerDeployEvent>(
        "INSERT INTO docker_deploy_events (container_id, trigger, status) \
         VALUES ($1, 'initial', 'pending') RETURNING *",
    )
    .bind(container_id)
    .fetch_one(db)
    .await?;

    let pool = db.clone();
    let enc_key = *encryption_key;
    let event_id = event.id;
    tokio::spawn(async move {
        build_and_deploy(
            &pool,
            container_id,
            account_id,
            &enc_key,
            event_id,
            build_semaphore,
            slot,
        )
        .await;
    });

    Ok(container)
}

/// Core build-and-deploy pipeline for Dockerfile containers.
///
/// Runs as a background task: clone repo, docker build, stop old, start new.
/// Accepts an existing event_id created by the caller.
/// What a failed build tells its owner:
/// the registry message when the registry could not be reached,
/// else the error lines (and the helper's own), else the last lines. Pure.
pub(crate) fn build_failure_text(stdout: &str, stderr: &str) -> String {
    let lines: Vec<&str> = stdout.lines().chain(stderr.lines()).map(str::trim).filter(|l| !l.is_empty()).collect();
    let own = |l: &str| l.starts_with("amira-docker-guard:") || l.starts_with("amira-compose-up:");
    if let Some(reg) = lines.iter().find(|l| l.contains("could not reach the image registry") || l.contains("did not start within")) {
        let mut out = vec![reg.trim_start_matches("amira: ").to_owned()];
        out.extend(lines.iter().filter(|l| own(l)).map(|l| (*l).to_owned()));
        return out.join("\n");
    }
    let mut key: Vec<&str> = lines.iter().copied().filter(|l| l.contains("ERROR") || l.starts_with("error") || l.starts_with("amira")).collect();
    key.dedup();
    let pick: Vec<&str> = if key.is_empty() { lines.iter().rev().take(10).rev().copied().collect() } else { key.iter().rev().take(8).rev().copied().collect() };
    let mut text = pick.join("\n");
    if text.len() > 2000 {
        let cut = text.char_indices().map(|(i, _)| i).take_while(|i| *i <= 2000).last().unwrap_or(0);
        text.truncate(cut);
    }
    text
}

/// One build in flight per account, so one account cannot hold every
/// server-wide build permit. Held until dropped.
pub struct AccountBuild(Uuid);

static BUILDS_IN_FLIGHT: std::sync::Mutex<std::collections::BTreeSet<Uuid>> = std::sync::Mutex::new(std::collections::BTreeSet::new());

/// What a second build of the same account is told (409).
pub const ACCOUNT_BUILD_BUSY: &str = "Another Docker build of this account is running; try again when it has finished.";

/// The account's build slot, or [`AppError::Busy`] when it has one running.
pub fn begin_account_build(account_id: Uuid) -> Result<AccountBuild, AppError> {
    let mut set = BUILDS_IN_FLIGHT.lock().map_err(|_| AppError::Internal("build registry poisoned".to_owned()))?;
    if !set.insert(account_id) {
        return Err(AppError::Busy(ACCOUNT_BUILD_BUSY));
    }
    Ok(AccountBuild(account_id))
}

impl Drop for AccountBuild {
    fn drop(&mut self) {
        if let Ok(mut set) = BUILDS_IN_FLIGHT.lock() {
            set.remove(&self.0);
        }
    }
}

async fn build_and_deploy(
    db: &PgPool,
    container_id: Uuid,
    account_id: Uuid,
    encryption_key: &[u8; 32],
    event_id: Uuid,
    build_semaphore: Arc<Semaphore>,
    // The account's build slot, taken when the build was accepted.
    _slot: AccountBuild,
) {
    // Acquire global build semaphore.
    let _permit = match build_semaphore.acquire().await {
        Ok(p) => p,
        Err(_) => {
            tracing::error!(container_id = %container_id, "Build semaphore closed");
            return;
        }
    };

    // Update event to 'building'.
    if let Err(e) = sqlx::query("UPDATE docker_deploy_events SET status = 'building' WHERE id = $1")
        .bind(event_id)
        .execute(db)
        .await
    {
        tracing::error!(event_id = %event_id, error = %e, "Failed to update deploy event to building");
    }
    let result =
        execute_build_and_deploy(db, container_id, account_id, encryption_key, event_id).await;

    match result {
        Ok(log) => {
            // Truncate log to 1MB to prevent DB bloat.
            let log = if log.len() > 1_048_576 {
                format!("{}...\n[log truncated at 1MB]", &log[..1_048_576])
            } else {
                log
            };
            if let Err(e) = sqlx::query(
                "UPDATE docker_deploy_events SET status = 'success', log = $2, completed_at = NOW() WHERE id = $1",
            )
            .bind(event_id)
            .bind(&log)
            .execute(db)
            .await
            {
                tracing::error!(event_id = %event_id, error = %e, "Failed to update deploy event to success");
            }

            if let Err(e) = sqlx::query(
                "UPDATE docker_containers SET last_build_log = $2, updated_at = NOW() WHERE id = $1",
            )
            .bind(container_id)
            .bind(&log)
            .execute(db)
            .await
            {
                tracing::error!(container_id = %container_id, error = %e, "Failed to update container build log");
            }

            tracing::info!(event_id = %event_id, container_id = %container_id, "Docker build+deploy succeeded");
        }
        Err(e) => {
            let log = format!("Build/deploy failed: {e}");
            if let Err(db_err) = sqlx::query(
                "UPDATE docker_deploy_events SET status = 'failed', log = $2, completed_at = NOW() WHERE id = $1",
            )
            .bind(event_id)
            .bind(&log)
            .execute(db)
            .await
            {
                tracing::error!(event_id = %event_id, error = %db_err, "Failed to update deploy event to failed");
            }

            if let Err(db_err) = sqlx::query(
                "UPDATE docker_containers SET status = 'error', last_build_log = $2, updated_at = NOW() WHERE id = $1",
            )
            .bind(container_id)
            .bind(&log)
            .execute(db)
            .await
            {
                tracing::error!(container_id = %container_id, error = %db_err, "Failed to update container status to error");
            }

            tracing::error!(event_id = %event_id, container_id = %container_id, error = %e, "Docker build+deploy failed");
        }
    }
}

/// Execute the build-and-deploy pipeline (the actual work).
async fn execute_build_and_deploy(
    db: &PgPool,
    container_id: Uuid,
    account_id: Uuid,
    encryption_key: &[u8; 32],
    event_id: Uuid,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let mut log = String::new();

    // Load container from DB.
    let container = sqlx::query_as::<_, DockerContainer>(
        "SELECT * FROM docker_containers WHERE id = $1 AND account_id = $2 AND status != 'deleted'",
    )
    .bind(container_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or("Container not found")?;

    // A suspended account builds nothing (no clone, no root `docker build`);
    // checked again right before the start below.
    let account_active: bool = sqlx::query_scalar("SELECT status = 'active' FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_optional(db)
        .await?
        .unwrap_or(false);
    if !account_active {
        return Err("the account is suspended: nothing is built".into());
    }

    let git_url = container.git_repo_url.as_deref().ok_or("No git repo URL")?;
    let branch = container.git_branch.as_deref().unwrap_or("main");
    let dockerfile_path = container.dockerfile_path.as_deref().unwrap_or("Dockerfile");
    let build_context = container.build_context.as_deref().unwrap_or(".");

    // Decrypt the credential (if any) into an HTTP Basic header instead of
    // splicing it into the clone URL. A token in the URL is visible in
    // `/proc/<pid>/cmdline` while git runs *and* is written verbatim into
    // `.git/config`, which is inside the image build context.
    let auth_header = if let Some(cred_id) = container.credential_id {
        // Only to the credential's own Git host (bound on first use).
        match crate::services::git_credentials::get_credential_for_repo(
            db,
            cred_id,
            account_id,
            encryption_key,
            git_url,
        )
        .await
        {
            Ok((cred, token)) => {
                let user = cred.username.as_deref().unwrap_or("x-access-token");
                Some(basic_auth_header(user, &token))
            }
            Err(e) => {
                log.push_str(&format!("WARNING: Git credential not used: {e}\n"));
                None
            }
        }
    } else {
        None
    };
    let clone_url = git_url.to_owned();
    // Again right before the clone (the name may point elsewhere by now).
    if let Err(e) = check_git_repo_url_for(db, account_id, &clone_url).await {
        return Err(e.to_string().into());
    }
    let admin = crate::services::load_balancer::account_is_admin(db, account_id).await;
    // A public repository may redirect (a renamed one).
    // For a hosting account the redirects are followed here (at most 5),
    // every hop checked as a public http(s) address, and git clones the
    // final URL with redirects off and its address pinned (where git knows
    // http.curloptResolve); the stored URL is not changed. The administrator
    // keeps git's own behaviour.
    let (clone_url, pin) = if admin {
        (clone_url, None)
    } else {
        match public_git_target(&clone_url, auth_header.as_deref()).await {
            Ok(t) => t,
            Err(e) => return Err(format!("Git repository not allowed: {e}").into()),
        }
    };
    if clone_url != git_url {
        log.push_str(&format!("(the repository redirects to {clone_url})\n"));
    }

    // 1. Clone/fetch repo. Create the directory atomically with a random name
    // and mode 0700 so another local user cannot pre-plant a symlink.
    let build_dir = tempfile::Builder::new()
        .prefix("amira-docker-build-")
        .tempdir()
        .map_err(|e| format!("failed to create secure build directory: {e}"))?;
    let build_dir_path = build_dir.path();

    log.push_str("=== Git clone ===\n");
    let clone_output = tokio::time::timeout(std::time::Duration::from_secs(120), {
        let mut command = tokio::process::Command::new("git");
        command
            // No redirect is followed (a public URL redirecting to an
            // internal one), and only the web protocols (ssh too for the
            // administrator; never file://, ext:: or the like).
            .args(["-c", if admin { "http.followRedirects=initial" } else { "http.followRedirects=false" }])
            .args(pin.iter().flat_map(|p| ["-c".to_owned(), format!("http.curloptResolve={p}")]))
            .args(["clone", "--depth=1", "-b", branch, &clone_url])
            .arg(build_dir_path)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ALLOW_PROTOCOL", if admin { "https:http:ssh" } else { "https:http" })
            .kill_on_drop(true);
        // `GIT_CONFIG_*` is the environment form of `git -c …`: the
        // credential never appears in the argv (and never lands in the
        // clone's `.git/config`). The header is scoped to the repository's
        // own origin (`http.<url>.extraHeader`) and redirects are not
        // followed, so it is never sent to another server.
        if let Some(header) = &auth_header {
            // Scoped to the STORED repository's origin: after a redirect to
            // another host the credential is not sent there.
            for (i, (key, value)) in git_auth_config(git_url, header).into_iter().enumerate() {
                command.env(format!("GIT_CONFIG_KEY_{i}"), key).env(format!("GIT_CONFIG_VALUE_{i}"), value);
            }
            command.env("GIT_CONFIG_COUNT", "2");
        }
        command.output()
    })
    .await
    .map_err(|_| "Git clone timed out (120s)")?
    .map_err(|e| format!("git clone failed to start: {e}"))?;

    // Sanitize all output in case git echoes the header back.
    let sanitize = |text: &str| -> String {
        match &auth_header {
            Some(header) => text.replace(header.as_str(), "[REDACTED]"),
            None => text.to_owned(),
        }
    };

    log.push_str(&sanitize(&String::from_utf8_lossy(&clone_output.stdout)));
    let sanitized_stderr = sanitize(&String::from_utf8_lossy(&clone_output.stderr));
    log.push_str(&sanitized_stderr);

    if !clone_output.status.success() {
        return Err(format!("git clone failed: {sanitized_stderr}").into());
    }

    // 2. Docker build.
    let docker_name = docker_container_name(&container.name, account_id);
    let image_tag = format!("amira_built_{docker_name}:latest");

    log.push_str("\n=== Docker build ===\n");

    // Note: deploy event already updated to 'building' by caller.

    // Canonicalize paths to prevent symlink escape from the build directory.
    let build_dir_canon = tokio::fs::canonicalize(build_dir_path)
        .await
        .map_err(|e| format!("Failed to canonicalize build dir: {e}"))?;
    // Docker itself finds a lowercase `dockerfile` (Easypanel built such repos,
    // e.g. Example-Org/pos-app), so the default name falls back to it.
    let dockerfile_full = match tokio::fs::canonicalize(build_dir_path.join(dockerfile_path)).await {
        Ok(p) => p,
        Err(e) => {
            let lower = std::path::Path::new(dockerfile_path)
                .file_name()
                .filter(|n| *n == "Dockerfile")
                .map(|_| build_dir_path.join(dockerfile_path).with_file_name("dockerfile"));
            match lower {
                Some(alt) => tokio::fs::canonicalize(&alt)
                    .await
                    .map_err(|_| format!("Dockerfile not found at '{dockerfile_path}': {e}"))?,
                None => return Err(format!("Dockerfile not found at '{dockerfile_path}': {e}").into()),
            }
        }
    };
    let context_full = tokio::fs::canonicalize(build_dir_path.join(build_context))
        .await
        .map_err(|e| format!("Build context not found at '{build_context}': {e}"))?;

    if !dockerfile_full.starts_with(&build_dir_canon) {
        return Err("Dockerfile path escapes the repository directory".into());
    }
    // The root build streams the context from a pinned folder
    // (docker-guard.sh), so the Dockerfile travels inside it.
    if !dockerfile_full.starts_with(&context_full) {
        return Err("The Dockerfile must be inside the build context folder".into());
    }
    if !context_full.starts_with(&build_dir_canon) {
        return Err("Build context escapes the repository directory".into());
    }

    // Drop `.git` before the build: even with the credential kept out of the
    // config, the repository metadata has no business inside the image, and a
    // `COPY . .` would bake whatever it holds into a layer.
    let git_meta = build_dir_canon.join(".git");
    if tokio::fs::metadata(&git_meta).await.is_ok() {
        if let Err(e) = tokio::fs::remove_dir_all(&git_meta).await {
            log.push_str(&format!(
                "WARNING: failed to strip .git from the build context: {e}\n"
            ));
        }
    }

    // The app's env vars become the defaults of matching `ARG` lines in the
    // panel's own clone of the Dockerfile (a canonical path inside the 0700
    // build directory checked above), so build-time variables such as
    // NEXT_PUBLIC_* are baked in. Nothing changes on the docker command line.
    let build_env = container
        .env_vars
        .as_ref()
        .and_then(|ev| validate_env_vars(ev).ok())
        .unwrap_or_default();
    if !build_env.is_empty() {
        let original = tokio::fs::read(&dockerfile_full)
            .await
            .map_err(|e| format!("Cannot read Dockerfile '{dockerfile_path}': {e}"))?;
        if let Ok(text) = std::str::from_utf8(&original) {
            let rewritten = with_build_args(text, &build_env);
            if rewritten != text {
                tokio::fs::write(&dockerfile_full, rewritten)
                    .await
                    .map_err(|e| format!("Cannot write Dockerfile '{dockerfile_path}': {e}"))?;
                log.push_str("Build arguments set from the app's environment variables.\n");
            }
        }
    }

    // The app's env vars also go into `.env` in the build context, as on
    // Easypanel (see build_dotenv). Any `.env` in the repository — or a link
    // planted under that name — is removed first so the write cannot follow it.
    if !build_env.is_empty() {
        let dotenv = context_full.join(".env");
        match tokio::fs::remove_file(&dotenv).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Cannot replace .env in the build context: {e}").into()),
        }
        use tokio::io::AsyncWriteExt;
        let mut f = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dotenv)
            .await
            .map_err(|e| format!("Cannot write .env: {e}"))?;
        f.write_all(build_dotenv(&build_env).as_bytes())
            .await
            .map_err(|e| format!("Cannot write .env: {e}"))?;
        log.push_str("Environment variables written to .env for the build.\n");
    }

    // 10 minute build deadline, enforced as root by timeout(1) — the panel has
    // no root `kill` grant, and `sudo`/the docker CLI are root-owned, so
    // dropping the child (kill_on_drop) could never stop the build. The argv
    // `timeout -k 10 600 /usr/bin/docker build ...` is the sudoers rule; the
    // outer tokio deadline only guards against a wedged sudo.
    let build_output = tokio::time::timeout(
        std::time::Duration::from_secs(630),
        {
            let mut command = crate::sudo::Sudo::new();
            command.args([
                "timeout",
                "-k",
                "10",
                "600",
                crate::services::docker::DOCKER_GUARD,
                "build",
                // The account's full id: its own build cache.
                &format!("--account={account_id}"),
                "-t",
                &image_tag,
                "-f",
                &dockerfile_full.to_string_lossy(),
                &context_full.to_string_lossy(),
            ]);
            command.output()
        },
    )
    .await
    .map_err(|_| "Docker build timed out (10 minutes)")?
    .map_err(|e| format!("docker build failed to start: {e}"))?;
    // timeout(1) exits 124 after TERM and 137 when it had to KILL.
    if matches!(build_output.status.code(), Some(124 | 137)) {
        return Err("Docker build timed out (10 minutes)".into());
    }

    log.push_str(&String::from_utf8_lossy(&build_output.stdout));
    log.push_str(&String::from_utf8_lossy(&build_output.stderr));

    if !build_output.status.success() {
        return Err(format!(
            "docker build failed: {}",
            build_failure_text(&String::from_utf8_lossy(&build_output.stdout), &String::from_utf8_lossy(&build_output.stderr))
        )
        .into());
    }

    // 3. Deploy: stop + rm old container, create + start new one.
    log.push_str("\n=== Deploying ===\n");

    // Update event to 'deploying'.
    if let Err(e) =
        sqlx::query("UPDATE docker_deploy_events SET status = 'deploying' WHERE id = $1")
            .bind(event_id)
            .execute(db)
            .await
    {
        tracing::error!(event_id = %event_id, error = %e, "Failed to update deploy event to deploying");
    }

    // Force remove existing container (if any).
    let _ = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "rm", "-f", &docker_name])
        .output()
        .await;

    // Build docker create command with resource limits.
    let (mem_cap, cpu_cap) = plan_caps(db, container.account_id).await?;
    let memory_limit = effective_limit(container.memory_limit_mb, 256, mem_cap);
    let cpu_limit = effective_limit(container.cpu_limit_pct, 25, cpu_cap);
    let container_port = container.container_port.unwrap_or(80);
    let port = container.port.ok_or("Container has no allocated port")?;
    let restart_policy = container
        .restart_policy
        .as_deref()
        .unwrap_or("unless-stopped");

    // The owning tenant, needed both to re-validate the bind mounts below and
    // to tell the spec wrapper whose home those mounts must resolve under.
    let system_user = sqlx::query_scalar::<_, Option<String>>(
        "SELECT system_username FROM accounts WHERE id = $1",
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .flatten()
    .ok_or("Account has no system user")?;

    let mut args = vec![
        "create".to_owned(),
        "--name".to_owned(),
        docker_name.clone(),
        format!("--memory={}m", memory_limit),
        format!("--cpus={}", f64::from(cpu_limit) / 100.0),
        format!("-p=127.0.0.1:{port}:{container_port}"),
        format!("--restart={restart_policy}"),
        // Security hardening. No `--user` here: this container runs an image the
        // tenant built from their own Dockerfile, so its explicit `USER`
        // directive governs the runtime identity.
        "--security-opt=no-new-privileges".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--pids-limit=512".to_owned(),
    ];

    // Add env vars.
    if let Some(ref ev) = container.env_vars {
        if let Ok(pairs) = validate_env_vars(ev) {
            for (key, val) in &pairs {
                args.push("-e".to_owned());
                args.push(format!("{key}={val}"));
            }
        }
    }

    // Add volume mounts. These were accepted, validated and persisted at
    // create time but never emitted, so a Dockerfile container silently ran
    // without the mounts the tenant asked for (data written to a path they
    // believed was bind-mounted vanished with the container). Re-validated
    // here against the owning tenant's home, exactly like the image-based
    // start path does.
    if let Some(ref vols) = container.volumes {
        let scope = volume_scope(db, account_id, &system_user).await?;
        for vol in validate_volumes(vols, &scope)? {
            args.push("-v".to_owned());
            args.push(vol);
        }
    }

    // Most Dockerfiles have no `USER`, so the image runs as root and its
    // entrypoint (nginx, postgres, node images that chown their dirs) needs
    // the minimal startup set back after `--cap-drop=ALL`; without it nginx
    // exits with `chown("/var/cache/nginx/client_temp") failed`. That is only
    // safe with no host bind mount: in-container uid 0 writes as host root
    // through a bind (`--cap-drop=ALL` does not stop uid 0 owning the files),
    // and the Dockerfile's own `USER` may name uid 0 too. So a Dockerfile
    // container with bind mounts is pinned to the tenant's uid:gid, exactly
    // like an image-based one.
    let has_binds = args.iter().any(|a| a == "-v");
    let mode = if has_binds {
        let (uid, gid) = tenant_uid_gid(&system_user)
            .await
            .map_err(|e| format!("cannot resolve the site user: {e}"))?;
        args.push(format!("--user={uid}:{gid}"));
        log.push_str(&format!(
            "Note: this container bind-mounts host folders, so it runs as the site's own user \
             ({uid}:{gid}) with every capability dropped. If the image must start as root \
             (nginx, postgres), use named volumes instead of host folders.\n"
        ));
        SpecMode::Pinned
    } else {
        args.extend(ROOT_CONTAINER_CAPS.iter().map(|cap| format!("--cap-add={cap}")));
        SpecMode::Root
    };

    // Image (the one we just built).
    args.push(image_tag);

    let create_output = run_container_spec(mode, &system_user, &args)
        .await
        .map_err(|e| format!("docker create failed: {e}"))?;

    log.push_str(&String::from_utf8_lossy(&create_output.stdout));
    log.push_str(&String::from_utf8_lossy(&create_output.stderr));

    if !create_output.status.success() {
        return Err(format!(
            "docker create failed: {}",
            String::from_utf8_lossy(&create_output.stderr)
        )
        .into());
    }

    let cid = String::from_utf8_lossy(&create_output.stdout)
        .trim()
        .to_owned();

    // Update container record with new container_id.
    if let Err(e) = sqlx::query(
        "UPDATE docker_containers SET container_id = $2, updated_at = NOW() WHERE id = $1",
    )
    .bind(container_id)
    .bind(&cid)
    .execute(db)
    .await
    {
        tracing::error!(container_id = %container_id, error = %e, "Failed to update container_id in DB");
    }

    // `docker create` recorded the bind sources as strings; the kernel
    // resolves them again at start. Re-check them right before it, as every
    // other start path does, so a folder swapped for a symlink is refused.
    revalidate_mounts(&container, &system_user)
        .map_err(|e| format!("refusing to start the container: {e}"))?;

    // The account may have been suspended while the build ran (it can take
    // minutes): a suspended account's container is not started. It is marked
    // so that unsuspending starts it, like the ones suspension stopped.
    let active: bool = sqlx::query_scalar("SELECT status = 'active' FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_optional(db)
        .await?
        .unwrap_or(false);
    if !active {
        sqlx::query(
            "UPDATE docker_containers SET status = 'stopped', stopped_by_suspension = TRUE, updated_at = NOW() WHERE id = $1",
        )
        .bind(container_id)
        .execute(db)
        .await?;
        log.push_str("Build finished, but the account is suspended: the container was not started\n");
        return Ok(log);
    }

    // Start the container.
    let start_output = crate::sudo::Sudo::new()
        .args([crate::services::docker::DOCKER_GUARD, "start", &docker_name])
        .output()
        .await
        .map_err(|e| format!("docker start failed: {e}"))?;

    if start_output.status.success() {
        if let Err(e) = sqlx::query(
            "UPDATE docker_containers SET status = 'running', updated_at = NOW() WHERE id = $1",
        )
        .bind(container_id)
        .execute(db)
        .await
        {
            tracing::error!(container_id = %container_id, error = %e, "Failed to update container status to running");
        }
        log.push_str("Container started successfully\n");
    } else {
        if let Err(e) = sqlx::query(
            "UPDATE docker_containers SET status = 'error', updated_at = NOW() WHERE id = $1",
        )
        .bind(container_id)
        .execute(db)
        .await
        {
            tracing::error!(container_id = %container_id, error = %e, "Failed to update container status to error");
        }
        log.push_str(&format!(
            "WARNING: docker start failed: {}\n",
            String::from_utf8_lossy(&start_output.stderr)
        ));
    }

    log.push_str("\n=== Build+deploy complete ===\n");
    Ok(log)
}

/// Trigger a Docker deploy for a Dockerfile container.
pub async fn trigger_docker_deploy(
    db: &PgPool,
    container_id: Uuid,
    account_id: Uuid,
    trigger: &str,
    commit_hash: Option<&str>,
    commit_message: Option<&str>,
    encryption_key: &[u8; 32],
    build_semaphore: Arc<Semaphore>,
) -> Result<DockerDeployEvent, AppError> {
    let container = get_container(db, container_id, account_id).await?;
    // The account's build slot: 409 when it has a build running.
    let slot = begin_account_build(account_id)?;

    if container.source_type.as_deref() != Some("dockerfile") {
        return Err(AppError::BadRequest(
            "This container is not Dockerfile-based".to_owned(),
        ));
    }

    // Atomically check for concurrent builds and create event in one query.
    // This prevents the TOCTOU race where two concurrent requests both pass the check.
    let event = sqlx::query_as::<_, DockerDeployEvent>(
        r#"INSERT INTO docker_deploy_events (container_id, trigger, commit_hash, commit_message, status)
           SELECT $1, $2, $3, $4, 'pending'
           WHERE NOT EXISTS (
               SELECT 1 FROM docker_deploy_events
               WHERE container_id = $1 AND status IN ('pending', 'building', 'deploying')
           )
           RETURNING *"#,
    )
    .bind(container_id)
    .bind(trigger)
    .bind(commit_hash)
    .bind(commit_message)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| {
        AppError::Conflict("A build is already in progress for this container".to_owned())
    })?;

    // Update container status.
    if let Err(e) = sqlx::query(
        "UPDATE docker_containers SET status = 'building', updated_at = NOW() WHERE id = $1",
    )
    .bind(container_id)
    .execute(db)
    .await
    {
        tracing::error!(container_id = %container_id, error = %e, "Failed to update container status to building");
    }

    // Spawn background build task.
    let pool = db.clone();
    let enc_key = *encryption_key;
    let event_id = event.id;

    tokio::spawn(async move {
        build_and_deploy(
            &pool,
            container_id,
            account_id,
            &enc_key,
            event_id,
            build_semaphore,
            slot,
        )
        .await;
    });

    Ok(event)
}

/// List deploy events for a Dockerfile container (most recent first, max 50).
/// Also prunes completed events older than 30 days.
pub async fn list_docker_deploy_events(
    db: &PgPool,
    container_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<DockerDeployEvent>, AppError> {
    // Verify ownership.
    get_container(db, container_id, account_id).await?;

    // Prune completed events older than 30 days (best-effort).
    let _ = sqlx::query(
        "DELETE FROM docker_deploy_events WHERE container_id = $1 AND completed_at < NOW() - INTERVAL '30 days'",
    )
    .bind(container_id)
    .execute(db)
    .await;

    let events = sqlx::query_as::<_, DockerDeployEvent>(
        "SELECT * FROM docker_deploy_events WHERE container_id = $1 ORDER BY started_at DESC LIMIT 50",
    )
    .bind(container_id)
    .fetch_all(db)
    .await?;

    Ok(events)
}

/// Get a single deploy event, scoped to a specific container.
pub async fn get_docker_deploy_event(
    db: &PgPool,
    container_id: Uuid,
    event_id: Uuid,
) -> Result<DockerDeployEvent, AppError> {
    sqlx::query_as::<_, DockerDeployEvent>(
        "SELECT * FROM docker_deploy_events WHERE id = $1 AND container_id = $2",
    )
    .bind(event_id)
    .bind(container_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Get webhook info for a Dockerfile container.
pub async fn get_docker_webhook_info(
    db: &PgPool,
    container_id: Uuid,
    account_id: Uuid,
) -> Result<Option<DockerWebhookInfo>, AppError> {
    let container = get_container(db, container_id, account_id).await?;

    if container.source_type.as_deref() != Some("dockerfile") {
        return Err(AppError::BadRequest(
            "This container is not Dockerfile-based".to_owned(),
        ));
    }

    let Some(git_repo_url) = container.git_repo_url else {
        return Ok(None);
    };

    let secret = container.webhook_secret.unwrap_or_default();

    Ok(Some(DockerWebhookInfo {
        webhook_url: format!("/api/v1/webhooks/docker-deploy/{container_id}"),
        legacy_webhook_url: format!("/api/v1/webhooks/docker-deploy/{container_id}/{secret}"),
        webhook_instructions: crate::services::git_deploy::webhook_instructions(),
        webhook_secret: secret,
        git_repo_url,
        git_branch: container.git_branch.unwrap_or_else(|| "main".to_owned()),
        deploy_on_push: container.deploy_on_push.unwrap_or(false),
    }))
}

/// Toggle deploy-on-push for a Dockerfile container.
pub async fn setup_docker_git_deploy(
    db: &PgPool,
    container_id: Uuid,
    account_id: Uuid,
    req: SetupDockerGitDeployRequest,
) -> Result<DockerWebhookInfo, AppError> {
    let container = get_container(db, container_id, account_id).await?;

    if container.source_type.as_deref() != Some("dockerfile") {
        return Err(AppError::BadRequest(
            "This container is not Dockerfile-based".to_owned(),
        ));
    }

    sqlx::query(
        "UPDATE docker_containers SET deploy_on_push = $2, updated_at = NOW() WHERE id = $1",
    )
    .bind(container_id)
    .bind(req.deploy_on_push)
    .execute(db)
    .await?;

    let secret = container.webhook_secret.unwrap_or_default();
    let git_repo_url = container.git_repo_url.unwrap_or_default();
    let git_branch = container.git_branch.unwrap_or_else(|| "main".to_owned());

    Ok(DockerWebhookInfo {
        webhook_url: format!("/api/v1/webhooks/docker-deploy/{container_id}"),
        legacy_webhook_url: format!("/api/v1/webhooks/docker-deploy/{container_id}/{secret}"),
        webhook_instructions: crate::services::git_deploy::webhook_instructions(),
        webhook_secret: secret,
        git_repo_url,
        git_branch,
        deploy_on_push: req.deploy_on_push,
    })
}

// ── Helpers ─────────────────────────────────────────────────────────

/// `git -c` settings that send `header` only to the origin of `repo_url`
/// (scheme://host[:port]/) and never across a redirect.
fn git_auth_config(repo_url: &str, header: &str) -> [(String, String); 2] {
    let origin = reqwest::Url::parse(repo_url)
        .ok()
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_default();
    [
        (format!("http.{origin}/.extraHeader"), header.to_owned()),
        ("http.followRedirects".to_owned(), "false".to_owned()),
    ]
}

/// docker-guard.sh refuses to start a
/// container whose host folders were not pinned (created before this
/// release): what to tell the owner. `None` for any other failure. Pure.
pub fn unpinned_text(stderr: &str) -> Option<String> {
    stderr.contains("amira-docker-guard: unpinned:").then(|| LEGACY_REBUILD_TEXT.to_owned())
}

/// The owner's message for a container created before pinning that the
/// panel could not convert itself.
pub const LEGACY_REBUILD_TEXT: &str = "This container was created before Amira Solo pinned the host folders it mounts, and it is not started that way any more: \
     rebuild it (Rebuild keeps its image, settings and folders) and it starts as before.";

/// Generate the Docker container name: `amira_{name}_{account_id_prefix}`.
/// Message for a failed `docker start`.
///
/// The overwhelmingly common cause for a tenant-pinned container is an image
/// whose entrypoint needs root, so point at the opt-in escape hatch.
fn start_failure_message(run_as_root: bool, stderr: &str) -> String {
    if let Some(m) = unpinned_text(stderr) {
        return m;
    }
    if run_as_root {
        format!("Failed to start container: {stderr}")
    } else {
        format!(
            "Failed to start container: {stderr} \
             (if this image requires root, recreate it with run_as_root=true \
             (named volumes only))"
        )
    }
}

pub(crate) fn docker_container_name(name: &str, account_id: Uuid) -> String {
    let prefix = &account_id.to_string()[..8];
    format!("amira_{name}_{prefix}")
}

/// Parse docker stats JSON output into our stats struct.
fn parse_docker_stats(raw: &str) -> Result<DockerContainerStats, AppError> {
    // Docker stats --format json produces one JSON object per line.
    let line = raw.trim().lines().next().unwrap_or("");
    let parsed: serde_json::Value = serde_json::from_str(line)
        .map_err(|e| AppError::Internal(format!("Failed to parse docker stats JSON: {e}")))?;

    // Parse CPU percentage (e.g., "0.12%").
    let cpu_pct = parsed
        .get("CPUPerc")
        .and_then(|v| v.as_str())
        .map(|s| s.trim_end_matches('%').parse::<f64>().unwrap_or(0.0))
        .unwrap_or(0.0);

    // Parse memory usage (e.g., "32.5MiB / 256MiB").
    let (mem_usage, mem_limit) = parsed
        .get("MemUsage")
        .and_then(|v| v.as_str())
        .map(|s| {
            let parts: Vec<&str> = s.split('/').collect();
            let usage = parse_size_to_mb(parts.first().unwrap_or(&"0"));
            let limit = parse_size_to_mb(parts.get(1).unwrap_or(&"0"));
            (usage, limit)
        })
        .unwrap_or((0.0, 0.0));

    // Parse network I/O (e.g., "1.5kB / 2.3kB").
    let (net_rx, net_tx) = parsed
        .get("NetIO")
        .and_then(|v| v.as_str())
        .map(|s| {
            let parts: Vec<&str> = s.split('/').collect();
            let rx = parse_size_to_bytes(parts.first().unwrap_or(&"0"));
            let tx = parse_size_to_bytes(parts.get(1).unwrap_or(&"0"));
            (rx, tx)
        })
        .unwrap_or((0, 0));

    Ok(DockerContainerStats {
        cpu_pct,
        memory_usage_mb: mem_usage,
        memory_limit_mb: mem_limit,
        network_rx_bytes: net_rx,
        network_tx_bytes: net_tx,
    })
}

/// Parse a human-readable size string to MB (e.g., "32.5MiB" -> 32.5).
fn parse_size_to_mb(s: &str) -> f64 {
    let s = s.trim();
    if let Some(val) = s.strip_suffix("GiB") {
        val.trim().parse::<f64>().unwrap_or(0.0) * 1024.0
    } else if let Some(val) = s.strip_suffix("MiB") {
        val.trim().parse::<f64>().unwrap_or(0.0)
    } else if let Some(val) = s.strip_suffix("KiB") {
        val.trim().parse::<f64>().unwrap_or(0.0) / 1024.0
    } else if let Some(val) = s.strip_suffix("GB") {
        val.trim().parse::<f64>().unwrap_or(0.0) * 1000.0
    } else if let Some(val) = s.strip_suffix("MB") {
        val.trim().parse::<f64>().unwrap_or(0.0)
    } else if let Some(val) = s.strip_suffix("kB") {
        val.trim().parse::<f64>().unwrap_or(0.0) / 1000.0
    } else if let Some(val) = s.strip_suffix('B') {
        val.trim().parse::<f64>().unwrap_or(0.0) / 1_000_000.0
    } else {
        s.parse::<f64>().unwrap_or(0.0)
    }
}

/// Parse a human-readable size string to bytes (e.g., "1.5kB" -> 1500).
fn parse_size_to_bytes(s: &str) -> i64 {
    let s = s.trim();
    if let Some(val) = s.strip_suffix("GB") {
        (val.trim().parse::<f64>().unwrap_or(0.0) * 1_000_000_000.0) as i64
    } else if let Some(val) = s.strip_suffix("MB") {
        (val.trim().parse::<f64>().unwrap_or(0.0) * 1_000_000.0) as i64
    } else if let Some(val) = s.strip_suffix("kB") {
        (val.trim().parse::<f64>().unwrap_or(0.0) * 1_000.0) as i64
    } else if let Some(val) = s.strip_suffix('B') {
        val.trim().parse::<f64>().unwrap_or(0.0) as i64
    } else {
        s.parse::<i64>().unwrap_or(0)
    }
}

#[cfg(test)]
mod build_text_tests {
    use super::build_failure_text;

    /// The reason, not "docker build failed:" alone or the raw output.
    #[test]
    fn a_failed_build_says_why() {
        let out = "#0 building with \"amira-bld-x\"\n#5 [1/2] FROM docker.io/library/nope\n#5 ERROR: pull access denied\n------\nERROR: failed to build: failed to solve: pull access denied\n";
        let t = build_failure_text(out, "amira-docker-guard: nothing\n");
        assert!(t.contains("ERROR: failed to build") && !t.contains("#0 building"), "{t}");
        let t = build_failure_text("#1 ERROR: failed to do request: Head https://registry-1.docker.io", "amira: the build could not reach the image registry: builds by hosting accounts fetch ...\namira-compose-up: the image of web could not be built\n");
        assert!(t.starts_with("the build could not reach the image registry") && t.contains("could not be built") && !t.contains("Head https"), "{t}");
        let t = build_failure_text("step 1\nstep 2\n", "");
        assert_eq!(t, "step 1\nstep 2");
        assert!(build_failure_text(&"x ERROR y\n".repeat(2000), "").len() <= 2000);
    }
}

#[cfg(test)]
mod tests {
    /// Which old users get their files handed over, how the helper's
    /// answer is read, and what the administrator is told.
    #[test]
    fn a_converted_container_hands_its_files_to_the_account() {
        use super::{handover_alert, parse_handover, ran_as_account};
        assert!(ran_as_account("5001", 5001) && ran_as_account("5001:5002", 5001) && ran_as_account("5001:0", 5001));
        for other in ["", "0", "root", "0:0", "1000:1000", "50011", "app"] {
            assert!(!ran_as_account(other, 5001), "{other:?} is not the account");
        }
        let out = "folder\tdone changed=7 entries=9 hardlinks=1 otherfs=0 other=1\t/home/usr_a/app/data\n\
                   folder\tincomplete-cap changed=3 entries=100001 hardlinks=0 otherfs=1 other=0\t/home/usr_a/app/my files\n\
                   record\t/var/lib/amira-solo/handover/amira_app_0a1b2c3d-20261128T120000Z-1.tsv\n";
        let (folders, record) = parse_handover(out);
        assert_eq!(folders.len(), 2);
        assert!(folders[0].done() && !folders[1].done());
        assert_eq!((folders[0].count("changed"), folders[0].count("hardlinks"), folders[1].count("otherfs")), (7, 1, 1));
        assert_eq!(folders[1].source, "/home/usr_a/app/my files");
        assert_eq!(record.as_deref(), Some("/var/lib/amira-solo/handover/amira_app_0a1b2c3d-20261128T120000Z-1.tsv"));
        let done = handover_alert("app", "amira_app_0a1b2c3d", Some(""), &folders[..1], record.as_deref(), true);
        assert!(done.contains("Container app ") && done.contains("the image's own user") && done.contains("7 file(s)") && done.contains("/home/usr_a/app/data"), "{done}");
        assert!(done.contains("1 hard-linked file(s)") && done.contains("readable by root only") && !done.contains("sudo "), "{done}");
        let partial = handover_alert("app", "amira_app_0a1b2c3d", Some("0"), &folders, record.as_deref(), false);
        assert!(partial.contains("sudo /usr/local/lib/amira-solo/docker-guard.sh handover amira_app_0a1b2c3d --all") && partial.contains("incomplete-cap"), "{partial}");
        assert!(partial.contains("user 0") && partial.contains("then restart the container"), "{partial}");
        let unknown = handover_alert("app", "amira_app_0a1b2c3d", None, &[], None, false);
        assert!(unknown.contains("could not read which user") && unknown.contains("--all"), "{unknown}");
        // The conversion asks the old user before removing it, and hands
        // over between create and start.
        let src = include_str!("docker.rs");
        let conv = &src[src.find("pub async fn convert_legacy_container(").unwrap()..];
        assert!(conv.find("config_user(").unwrap() < conv.find("recreate(").unwrap());
        let body = &src[src.find("async fn recreate(db: &PgPool").unwrap()..];
        let hand = body.find("hand_over_host_folders(db, container").unwrap();
        assert!(body.find("run_container_spec(").unwrap() < hand && hand < body.find("\"start\", &docker_name").unwrap());
    }

    /// The panel waits longer for the handover than the helper's own
    /// deadline for the whole call plus its last folder's backstop, so the
    /// helper's real result always arrives.
    #[test]
    fn the_panel_outwaits_the_handover_helper() {
        let helper = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../installer/solo/lib/sudoers.sh")).unwrap();
        let secs: u64 = helper.lines().find_map(|l| l.strip_prefix("HANDOVER_SECS=")).unwrap().trim().parse().unwrap();
        let body = &helper[helper.find("handover_container() {").unwrap()..];
        assert!(body.contains("timeout -k 5 $(( left + 10 ))"), "the per-folder backstop");
        assert!(secs + 10 + 5 + 30 <= super::HANDOVER_WAIT_SECS, "helper {secs} s, panel {} s", super::HANDOVER_WAIT_SECS);
    }

    /// The counts of what was left are named; a missing answer is never
    /// reported as "nothing changed".
    #[test]
    fn the_handover_alert_names_what_was_left_and_a_missing_answer() {
        use super::{handover_alert, parse_handover, HandedFolder};
        let out = "folder\tincomplete-deadline changed=40 entries=41 hardlinks=0 otherfs=0 other=2 deep=1 failed=3\t/home/usr_a/app/data\n\
                   folder\tincomplete-deadline not started\t/home/usr_a/app/logs\n";
        let (folders, record) = parse_handover(out);
        assert_eq!(folders.len(), 2);
        assert!(record.is_none() && !folders[0].done() && !folders[1].done());
        let msg = handover_alert("app", "amira_app_0a1b2c3d", Some("0"), &folders, None, false);
        assert!(msg.contains("2 link(s) or special file(s)") && msg.contains("1 entr(ies) nested too deep") && msg.contains("3 entr(ies) whose owner could not be changed"), "{msg}");
        assert!(msg.contains("/home/usr_a/app/logs: incomplete-deadline not started"), "{msg}");
        let none = HandedFolder { result: "no answer within 300 s; the helper may still have changed owners: see the records in /var/lib/amira-solo/handover/".to_owned(), source: "its host folders".to_owned() };
        let msg = handover_alert("app", "amira_app_0a1b2c3d", Some("0"), &[none], None, false);
        assert!(msg.contains("may still have changed owners") && !msg.contains("nothing was changed"), "{msg}");
    }

    /// The helper's refusal of an unpinned
    /// container becomes what to do; other failures are left alone.
    #[test]
    fn an_unpinned_container_is_told_to_rebuild() {
        let m = super::unpinned_text("amira-docker-guard: unpinned: the container amira_x_1 was created before its host folders were pinned (/home/u/d); rebuild it").unwrap();
        assert!(m.contains("rebuild it"));
        assert!(super::start_failure_message(false, "amira-docker-guard: unpinned: x").contains("rebuild it"));
        assert_eq!(super::unpinned_text("Error response from daemon: no such container"), None);
    }
    /// A redirect of git's info/refs request names the
    /// next repository; anything else is refused.
    #[test]
    fn hosting_git_urls_are_what_git_will_read() {
        // Texts git and the `url` crate would read differently.
        for bad in [
            "http://public.invalid\\@127.0.0.1:3080/x",
            "https://example.com\\@169.254.169.254/latest",
            "http://example.com\\\\@127.0.0.1/x",
            "http://example.com\t@127.0.0.1/x",
            "http://example.com @127.0.0.1/x",
            "http://example.com%5c@127.0.0.1/x",
            "http://user@example.com/x.git",
            "https://user:pw@example.com/x.git",
            "ftp://example.com/x.git",
        ] {
            assert!(hosting_git_url(bad).is_err(), "{bad}");
        }
        assert_eq!(hosting_git_url("https://example.com/team/a@b/x.git/").unwrap(), "https://example.com/team/a@b/x.git");
        assert_eq!(hosting_git_url("HTTPS://Example.COM/x.git").unwrap(), "https://example.com/x.git");
    }

    #[test]
    fn git_credentials_go_to_the_stored_origin_only() {
        let url = "https://git.example.com/team/app.git";
        assert!(same_git_origin(url, "https://git.example.com/team/renamed.git"));
        assert!(same_git_origin(url, "https://git.example.com:443/other/app.git"));
        for other in ["http://git.example.com/team/app.git", "https://git.example.com:8443/team/app.git", "https://evil.example/team/app.git", "https://git.example.com.evil/x.git", "not a url"] {
            assert!(!same_git_origin(url, other), "{other}");
        }
        let t = cross_origin_auth_text(url, "https://other.example/app.git");
        assert!(t.contains("another host that needs a sign-in") && t.contains("only ever sent to the host it was saved for"), "{t}");
    }

    #[test]
    fn git_redirects_are_followed_only_to_repositories() {
        let probe = "https://git.example.com/old/repo.git/info/refs?service=git-upload-pack";
        assert_eq!(super::next_git_repo(probe, "https://git.example.com/new/repo.git/info/refs?service=git-upload-pack").unwrap(), "https://git.example.com/new/repo.git");
        assert_eq!(super::next_git_repo(probe, "/new/repo.git/info/refs?service=git-upload-pack").unwrap(), "https://git.example.com/new/repo.git");
        assert!(super::next_git_repo(probe, "https://git.example.com/login").is_err());
        assert!(super::next_git_repo(probe, "file:///etc/info/refs?service=git-upload-pack").is_err());
        assert!(super::next_git_repo(probe, "ssh://git.example.com/x/info/refs?service=git-upload-pack").is_err());
    }
    use super::*;
    use std::os::unix::fs::symlink;

    /// A one-shot HTTP server on 127.0.0.1: answers every request with
    /// `reply` and returns the raw requests it saw.
    fn http_recorder(reply: String) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = std::sync::Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming().take(4) {
                let Ok(mut s) = stream else { continue };
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut buf = [0_u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                log.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = s.write_all(reply.as_bytes());
            }
        });
        (port, seen)
    }

    /// The real `git` with the clone's credential settings sends
    /// the header to the repository's own origin and does not follow a
    /// redirect to another server.
    #[test]
    fn real_git_sends_the_token_only_to_the_repository_origin() {
        if std::process::Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let (other, other_seen) = http_recorder(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
        );
        let (origin, origin_seen) = http_recorder(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other}/stolen/info/refs?service=git-upload-pack\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ));
        let repo = format!("http://127.0.0.1:{origin}/repo.git");
        let header = basic_auth_header("x-access-token", "s3cret-token");
        let mut cmd = std::process::Command::new("git");
        cmd.args(["ls-remote", &repo])
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", "/nonexistent")
            .env("GIT_CONFIG_COUNT", "2");
        for (i, (k, v)) in git_auth_config(&repo, &header).into_iter().enumerate() {
            cmd.env(format!("GIT_CONFIG_KEY_{i}"), k).env(format!("GIT_CONFIG_VALUE_{i}"), v);
        }
        let out = cmd.output().unwrap();
        assert!(!out.status.success());
        std::thread::sleep(std::time::Duration::from_millis(200));
        let origin_seen = origin_seen.lock().unwrap();
        assert!(
            origin_seen.iter().any(|r| r.contains("czNjcmV0LXRva2Vu") || r.to_ascii_lowercase().contains("authorization: basic")),
            "the repository's origin gets the header: {origin_seen:?}"
        );
        assert!(other_seen.lock().unwrap().is_empty(), "nothing reaches the redirect target");
        // Another origin never matches the scoped key.
        let cfg = git_auth_config("https://github.com/you/site.git", &header);
        assert_eq!(cfg[0].0, "http.https://github.com/.extraHeader");
    }

    /// A canonical stand-in for a tenant home directory.
    fn home() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).expect("canonicalize tempdir");
        (dir, canon)
    }

    // ── Named volumes are removed with their container ─────────────────

    #[test]
    fn named_volumes_are_extracted_and_bind_mounts_are_not() {
        let volumes = serde_json::json!([
            "amira_usr_alice_db:/var/lib/mysql",
            "/home/usr_alice/data:/data",
            "amira_usr_alice_cache:/cache",
        ]);
        assert_eq!(
            named_volumes_of(Some(&volumes)),
            vec!["amira_usr_alice_db", "amira_usr_alice_cache"]
        );
    }

    #[test]
    fn a_container_with_no_volumes_has_nothing_to_reclaim() {
        assert!(named_volumes_of(None).is_empty());
        assert!(named_volumes_of(Some(&serde_json::json!([]))).is_empty());
        // Only bind mounts: nothing is a named volume, so nothing is removable.
        assert!(named_volumes_of(Some(&serde_json::json!([
            "/home/usr_alice/data:/data"
        ])))
        .is_empty());
        // Relative and ~ sources are bind mounts to Docker too.
        assert!(named_volumes_of(Some(&serde_json::json!([
            "./rel:/a",
            "~/home:/b"
        ])))
        .is_empty());
    }

    #[test]
    fn spec_body_is_line_delimited_and_preserves_spaces() {
        let argv = vec![
            "create".to_owned(),
            "--name".to_owned(),
            "amira_web_0a1b2c3d".to_owned(),
            "-e".to_owned(),
            "MOTD=hello world".to_owned(),
            "nginx:latest".to_owned(),
        ];
        let body = build_spec_body(SpecMode::Pinned, "usr_alice", &argv).unwrap();
        assert_eq!(
            body,
            "amira-docker-spec 1\nmode=pinned\ntenant=usr_alice\nargv\n\
             create\n--name\namira_web_0a1b2c3d\n-e\nMOTD=hello world\nnginx:latest\n"
        );
    }

    #[test]
    fn spec_body_records_the_runtime_mode() {
        let argv = vec!["create".to_owned(), "nginx".to_owned()];
        for (mode, expected) in [
            (SpecMode::Pinned, "mode=pinned"),
            (SpecMode::Dockerfile, "mode=dockerfile"),
            (SpecMode::Root, "mode=root"),
        ] {
            let body = build_spec_body(mode, "usr_alice", &argv).unwrap();
            assert!(body.lines().any(|l| l == expected), "{body}");
        }
    }

    #[test]
    fn spec_body_refuses_an_argument_containing_a_line_break() {
        // A newline would forge extra argv entries in the line-delimited spec.
        for smuggled in ["A=1\n--privileged", "A=1\r--privileged"] {
            let argv = vec![
                "create".to_owned(),
                "-e".to_owned(),
                smuggled.to_owned(),
                "nginx".to_owned(),
            ];
            assert!(build_spec_body(SpecMode::Pinned, "usr_alice", &argv).is_err());
        }
    }

    #[test]
    fn spec_body_refuses_an_invalid_tenant() {
        let argv = vec!["create".to_owned(), "nginx".to_owned()];
        for bad in ["", "root ; id", "../etc", "Alice"] {
            assert!(build_spec_body(SpecMode::Pinned, bad, &argv).is_err(), "{bad}");
        }
    }

    #[test]
    fn resolve_mount_source_accepts_real_directory_under_home() {
        let (_guard, home) = home();
        let data = home.join("data");
        std::fs::create_dir(&data).unwrap();

        let resolved = resolve_mount_source(&data, &home, false).expect("accepted");
        assert_eq!(resolved, data);
    }

    #[test]
    fn resolve_mount_source_rejects_symlinked_leaf() {
        let (_guard, home) = home();
        let real = home.join("real");
        std::fs::create_dir(&real).unwrap();
        let link = home.join("data");
        symlink("/", &link).unwrap();

        let err = resolve_mount_source(&link, &home, false).expect_err("symlink must be refused");
        assert!(
            format!("{err:?}").contains("symlink"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn resolve_mount_source_rejects_symlinked_parent_component() {
        let (_guard, home) = home();
        let real = home.join("real");
        std::fs::create_dir_all(real.join("inner")).unwrap();
        let link = home.join("link");
        symlink(&real, &link).unwrap();

        let err = resolve_mount_source(&link.join("inner"), &home, false)
            .expect_err("symlinked parent must be refused");
        assert!(
            format!("{err:?}").contains("symlink"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn resolve_mount_source_rejects_path_outside_home() {
        let (_guard, home) = home();
        let err = resolve_mount_source(Path::new("/etc"), &home, false)
            .expect_err("outside-home path must be refused");
        assert!(
            format!("{err:?}").contains("must be under"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn resolve_mount_source_rejects_parent_dir_components() {
        let (_guard, home) = home();
        let escaping = home.join("..").join("etc");
        let err = resolve_mount_source(&escaping, &home, false)
            .expect_err("'..' traversal must be refused");
        assert!(
            format!("{err:?}").contains(".."),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn resolve_mount_source_rejects_missing_path_by_default() {
        let (_guard, home) = home();
        assert!(resolve_mount_source(&home.join("nope"), &home, false).is_err());
    }

    #[test]
    fn resolve_mount_source_allows_missing_tail_when_permitted() {
        let (_guard, home) = home();
        let target = home.join("created").join("by").join("compose");
        let resolved = resolve_mount_source(&target, &home, true).expect("accepted");
        assert_eq!(resolved, target);
    }

    #[test]
    fn resolve_mount_source_rejects_symlink_even_when_missing_allowed() {
        let (_guard, home) = home();
        let link = home.join("link");
        symlink("/", &link).unwrap();
        assert!(resolve_mount_source(&link.join("etc"), &home, true).is_err());
    }

    #[test]
    fn check_stored_mount_accepts_unchanged_source() {
        let (_guard, home) = home();
        let data = home.join("data");
        std::fs::create_dir(&data).unwrap();
        let mount = format!("{}:/data", data.display());

        check_stored_mount(&mount, &home, "web").expect("unchanged mount is accepted");
    }

    #[test]
    fn check_stored_mount_rejects_source_swapped_for_symlink() {
        let (_guard, home) = home();
        let data = home.join("data");
        std::fs::create_dir(&data).unwrap();
        let mount = format!("{}:/data", data.display());
        check_stored_mount(&mount, &home, "web").expect("baseline");

        // The validated directory is replaced by a symlink to the host root.
        std::fs::remove_dir(&data).unwrap();
        symlink("/", &data).unwrap();

        let err = check_stored_mount(&mount, &home, "web").expect_err("swap must be refused");
        assert!(
            format!("{err:?}").contains("symlink"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn check_stored_mount_rejects_non_canonical_stored_source() {
        let (_guard, home) = home();
        let data = home.join("data");
        std::fs::create_dir(&data).unwrap();
        // A stored source that does not equal its own resolution is refused.
        let mount = format!("{}//data:/data", home.display());

        let err =
            check_stored_mount(&mount, &home, "web").expect_err("non-canonical must be refused");
        assert!(
            format!("{err:?}").contains("no longer resolves"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn check_stored_mount_requires_host_and_container_path() {
        let (_guard, home) = home();
        assert!(check_stored_mount("/no-colon", &home, "web").is_err());
    }

    // ── run_as_root ────────────────────────────────────────────────

    fn vols(items: &[&str]) -> serde_json::Value {
        serde_json::json!(items)
    }

    #[test]
    fn run_as_root_refuses_a_bind_mount() {
        let volumes = vols(&["/home/usr_admin/data:/var/lib/mysql"]);
        let err = enforce_run_as_root_no_binds(true, Some(&volumes))
            .expect_err("run_as_root + bind mount must be refused");
        assert!(
            format!("{err:?}").contains("cannot bind-mount host paths"),
            "{err:?}"
        );
    }

    #[test]
    fn run_as_root_refuses_a_bind_mount_hidden_among_named_volumes() {
        let volumes = vols(&["mydata:/var/lib/mysql", "./site:/app", "cache:/cache"]);
        assert!(enforce_run_as_root_no_binds(true, Some(&volumes)).is_err());
    }

    #[test]
    fn run_as_root_allows_named_volumes_and_no_volumes() {
        let volumes = vols(&["mydata:/var/lib/mysql", "cache:/var/cache"]);
        assert!(enforce_run_as_root_no_binds(true, Some(&volumes)).is_ok());
        assert!(enforce_run_as_root_no_binds(true, Some(&vols(&[]))).is_ok());
        assert!(enforce_run_as_root_no_binds(true, None).is_ok());
    }

    #[test]
    fn tenant_pinned_containers_may_bind_mount() {
        let volumes = vols(&["/home/usr_admin/data:/data"]);
        assert!(enforce_run_as_root_no_binds(false, Some(&volumes)).is_ok());
    }

    #[test]
    fn run_as_root_emits_minimal_caps_and_no_user_flag() {
        let mut args = Vec::new();
        push_runtime_hardening(&mut args, None);

        assert!(
            !args.iter().any(|a| a.starts_with("--user=")),
            "run_as_root must not pin a uid: {args:?}"
        );
        assert!(args.contains(&"--cap-drop=ALL".to_owned()), "{args:?}");
        assert!(
            args.contains(&"--security-opt=no-new-privileges".to_owned()),
            "{args:?}"
        );
        assert!(args.contains(&"--pids-limit=512".to_owned()), "{args:?}");
        for cap in ROOT_CONTAINER_CAPS {
            assert!(
                args.contains(&format!("--cap-add={cap}")),
                "{cap} in {args:?}"
            );
        }
        // Nothing beyond the documented minimal set.
        let added: Vec<&String> = args
            .iter()
            .filter(|a| a.starts_with("--cap-add="))
            .collect();
        assert_eq!(added.len(), ROOT_CONTAINER_CAPS.len(), "{args:?}");
        assert!(
            !args
                .iter()
                .any(|a| a.contains("SYS_ADMIN") || a.contains("NET_RAW")),
            "{args:?}"
        );
    }

    #[test]
    fn tenant_pinned_containers_get_user_and_no_cap_add() {
        let mut args = Vec::new();
        push_runtime_hardening(&mut args, Some((1001, 1002)));

        assert!(args.contains(&"--user=1001:1002".to_owned()), "{args:?}");
        assert!(args.contains(&"--cap-drop=ALL".to_owned()), "{args:?}");
        assert!(
            !args.iter().any(|a| a.starts_with("--cap-add=")),
            "tenant-pinned containers get no capabilities back: {args:?}"
        );
    }

    #[test]
    fn start_failure_hints_at_run_as_root_only_for_pinned_containers() {
        let pinned = start_failure_message(false, "oci runtime error");
        assert!(pinned.contains("run_as_root=true"), "{pinned}");
        assert!(pinned.contains("named volumes only"), "{pinned}");

        let rooted = start_failure_message(true, "oci runtime error");
        assert!(!rooted.contains("run_as_root=true"), "{rooted}");
    }

    #[test]
    fn named_volumes_are_not_bind_mounts() {
        assert!(!is_bind_mount_source("mydata"));
        assert!(is_bind_mount_source("/home/usr_admin/data"));
        assert!(is_bind_mount_source("./data"));
        assert!(is_bind_mount_source("~/data"));
        assert!(validate_named_volume("my-data_1.0").is_ok());
        assert!(validate_named_volume("../etc").is_err());
        assert!(validate_named_volume("").is_err());
    }

    fn scope(user: &str, users: &[&str], legacy: &[&str]) -> VolumeScope {
        VolumeScope {
            system_user: user.to_owned(),
            all_users: Owners { users: users.iter().map(|u| (*u).to_owned()).collect(), projects: Vec::new(), container_refs: Vec::new() },
            legacy_existing: legacy.iter().map(|v| (*v).to_owned()).collect(),
        }
    }

    #[test]
    fn named_volumes_are_namespaced_per_account_and_idempotently() {
        let s = scope("usr_admin", &["usr_admin", "usr_bob"], &[]);
        let once = s.resolve("dbdata").unwrap();
        assert_eq!(once, "amira-vol-usr_admin-dbdata");
        // Re-validating a stored mount on rebuild must not stack prefixes.
        assert_eq!(s.resolve(&once).unwrap(), once);
        // A name shaped like another tenant's prefix still lands in our own.
        assert_eq!(
            s.resolve("amira-vol-usr_bob-dbdata").unwrap(),
            "amira-vol-usr_admin-amira-vol-usr_bob-dbdata"
        );
        assert!(validate_named_volume(&once).is_ok());
    }

    #[test]
    fn underscore_prefixed_accounts_cannot_reach_each_others_volumes() {
        // usr_alice asking for `bob_pgdata` must not get usr_alice_bob's `pgdata`.
        let users = ["usr_alice", "usr_alice_bob"];
        let all: Vec<String> = users.iter().map(|u| (*u).to_owned()).collect();
        let alice = scope("usr_alice", &users, &["amira_usr_alice_bob_pgdata"]);
        assert_eq!(alice.resolve("bob_pgdata").unwrap(), "amira-vol-usr_alice-bob_pgdata");
        assert!(alice.resolve("amira_usr_alice_bob_pgdata").is_err());
        assert_eq!(volume_owner("amira_usr_alice_bob_pgdata", &all), Some("usr_alice_bob"));
        // New-style names are unambiguous whatever the lengths.
        assert_eq!(volume_owner("amira-vol-usr_alice-bob_pgdata", &all), Some("usr_alice"));
        assert_eq!(volume_owner("amira-vol-usr_alice_bob-pgdata", &all), Some("usr_alice_bob"));
        // The longer account keeps its own old volume.
        let bob = scope("usr_alice_bob", &users, &["amira_usr_alice_bob_pgdata"]);
        assert_eq!(bob.resolve("pgdata").unwrap(), "amira_usr_alice_bob_pgdata");
        assert_eq!(bob.resolve("amira_usr_alice_bob_pgdata").unwrap(), "amira_usr_alice_bob_pgdata");
        // The start-time check refuses a stored row naming the other account's volume.
        assert!(check_named_volume_owner(
            &["amira_usr_alice_bob_pgdata".to_owned()],
            "usr_alice",
            &Owners { users: all.clone(), projects: Vec::new(), container_refs: Vec::new() },
            "reader"
        )
        .is_err());
    }

    /// `usr_alice` deploys a Compose stack on `bob.example.test`
    /// (volume `amira_usr_alice_bob-example-test_data`); `usr_alice_bob`
    /// must neither resolve, list, mount nor delete it.
    /// A Compose stack's volume is reported in use (and its
    /// refused removal is a 409, recognised from Docker's message).
    #[test]
    fn compose_volumes_are_in_use_while_their_stack_is_recorded() {
        let owners = Owners {
            users: vec!["usr_a".into()],
            projects: vec![("amira_usr_a_shop_example_com".into(), "usr_a".into())],
            container_refs: Vec::new(),
        };
        assert_eq!(owners.project_of("amira_usr_a_shop_example_com_data"), Some("amira_usr_a_shop_example_com"));
        assert_eq!(owners.project_of("amira-vol-usr_a-data"), None);
        assert_eq!(owners.project_of("amira_usr_a_other"), None);
        assert!(volume_rm_refused_in_use(
            "Failed to remove volume x: Error response from daemon: remove x: volume is in use - [abc123]"
        ));
        assert!(!volume_rm_refused_in_use("Error: No such volume: x"));
    }

    #[test]
    fn compose_volumes_never_meet_standalone_ones() {
        let users = ["usr_alice", "usr_alice_bob"];
        let compose_vol = "amira_usr_alice_bob-example-test_data";
        let mut bob = scope("usr_alice_bob", &users, &[compose_vol]);
        bob.all_users.projects = vec![("amira_usr_alice_bob-example-test".into(), "usr_alice".into())];
        // Bob's short name lands in the disjoint namespace.
        assert_eq!(bob.resolve("example-test_data").unwrap(), "amira-vol-usr_alice_bob-example-test_data");
        assert!(bob.resolve(compose_vol).is_err());
        assert_eq!(bob.all_users.owner(compose_vol), Some("usr_alice"));
        // Even with the stack gone (record deleted), the name is not Bob's:
        // the pre-release `amira_<user>-` form counts only with Bob's own record.
        let gone = Owners { users: users.iter().map(|u| (*u).to_owned()).collect(), projects: Vec::new(), container_refs: Vec::new() };
        assert_ne!(gone.owner(compose_vol), Some("usr_alice_bob"));
        let with_record = Owners {
            users: users.iter().map(|u| (*u).to_owned()).collect(),
            projects: Vec::new(),
            container_refs: vec![("amira_usr_alice_bob-db".into(), "usr_alice_bob".into())],
        };
        assert_eq!(with_record.owner("amira_usr_alice_bob-db"), Some("usr_alice_bob"));
        // Compose names start `amira_`, standalone ones `amira-vol-`: disjoint.
        for v in ["amira-vol-usr_alice-x", "amira-vol-usr_alice_bob-x"] {
            assert!(!v.starts_with("amira_"));
        }
    }

    /// Compose volumes (`<project>_<vol>`, underscore form) belong to
    /// the account of the recorded stack, whatever the prefixes say.
    #[test]
    fn compose_volumes_belong_to_the_recorded_stack() {
        let owners = Owners {
            users: vec!["usr_alice".into(), "usr_alice_x".into()],
            projects: vec![
                ("amira_usr_alice_x-com".into(), "usr_alice".into()),
                ("amira_usr_alice_x_d-com".into(), "usr_alice_x".into()),
            ],
            container_refs: Vec::new(),
        };
        assert_eq!(owners.owner("amira_usr_alice_x-com_db"), Some("usr_alice"));
        assert_eq!(owners.owner("amira_usr_alice_x_d-com_db"), Some("usr_alice_x"));
        // Not a recorded project: prefix rule (longest user).
        assert_eq!(owners.owner("amira_usr_alice_x_other"), Some("usr_alice_x"));
        assert_eq!(owners.owner("amira-vol-usr_alice-data"), Some("usr_alice"));
    }

    #[test]
    fn old_style_volumes_keep_working_but_are_never_created() {
        let s = scope("usr_admin", &["usr_admin"], &["amira_usr_admin_dbdata"]);
        // An existing old-style volume keeps its data under the same short name.
        assert_eq!(s.resolve("dbdata").unwrap(), "amira_usr_admin_dbdata");
        assert_eq!(s.resolve("amira_usr_admin_dbdata").unwrap(), "amira_usr_admin_dbdata");
        // A new old-style name cannot be minted by typing it in full.
        assert!(s.resolve("amira_usr_admin_other").is_err());
        assert!(s.resolve("amira_usr_admin-other").is_err());
        assert_eq!(s.resolve("other").unwrap(), "amira-vol-usr_admin-other");
    }

    #[test]
    fn check_stored_mount_passes_named_volumes_through() {
        let (_guard, home) = home();
        assert!(check_stored_mount("mydata:/var/lib/mysql", &home, "web").is_ok());
        assert!(check_stored_mount("../escape:/data", &home, "web").is_err());
    }

    #[test]
    fn parse_passwd_ids_extracts_uid_and_gid() {
        assert_eq!(
            parse_passwd_ids("usr_demo:x:1004:1005::/home/usr_demo:/bin/bash"),
            Some((1004, 1005))
        );
        assert_eq!(parse_passwd_ids("truncated:x"), None);
        assert_eq!(parse_passwd_ids("bad:x:notanumber:1000::/home:/bin/sh"), None);
    }

    #[test]
    fn env_vars_become_a_dotenv_file() {
        let env = vec![
            ("NUXT_GRAPHQL_API".to_owned(), "https://h.example.la/v1/graphql".to_owned()),
            ("EMPTY".to_owned(), String::new()),
            ("PEM".to_owned(), "a\"b\\c\nd #x".to_owned()),
            ("bad-name".to_owned(), "x".to_owned()),
        ];
        assert_eq!(
            build_dotenv(&env),
            "# Written by Amira Panel from the app's environment variables\nNUXT_GRAPHQL_API=https://h.example.la/v1/graphql\nEMPTY=\nPEM=\"a\\\"b\\\\c\\nd #x\"\n"
        );
    }

    #[test]
    fn env_vars_fill_declared_build_args() {
        let env = vec![
            ("NEXT_PUBLIC_API_URL".to_owned(), "https://api.example.la".to_owned()),
            ("TRICKY".to_owned(), r#"a"b$c\\d"#.to_owned()),
            ("UNUSED".to_owned(), "x".to_owned()),
        ];
        let df = "FROM node:20\nARG NEXT_PUBLIC_API_URL\n  arg TRICKY=old\r\nARG OTHER\nENV A=$NEXT_PUBLIC_API_URL\n";
        assert_eq!(
            with_build_args(df, &env),
            "FROM node:20\nARG NEXT_PUBLIC_API_URL=\"https://api.example.la\"\n  ARG TRICKY=\"a\\\"b\\$c\\\\\\\\d\"\r\nARG OTHER\nENV A=$NEXT_PUBLIC_API_URL\n"
        );
        assert_eq!(with_build_args("FROM x\nARGUMENT Y\n", &env), "FROM x\nARGUMENT Y\n");
    }

    #[test]
    fn limits_above_the_plan_are_refused_not_lowered() {
        assert_eq!(within_plan(None, 256, 512, "memory", "MB").ok(), Some(256));
        assert_eq!(within_plan(None, 256, 128, "memory", "MB").ok(), Some(128));
        assert_eq!(within_plan(Some(512), 256, 512, "memory", "MB").ok(), Some(512));
        assert!(within_plan(Some(0), 256, 512, "memory", "MB").is_err(), "0 is no limit: refused");
        // Stored values on recreation.
        assert_eq!(effective_limit(Some(0), 256, Some(512)), 512, "a stored 0 gets the cap");
        assert_eq!(effective_limit(Some(2048), 256, Some(512)), 512, "above the cap: the cap");
        assert_eq!(effective_limit(Some(300), 256, Some(512)), 300);
        assert_eq!(effective_limit(None, 256, Some(512)), 256);
        assert_eq!(effective_limit(Some(0), 256, Some(0)), 0, "the plan's own 0: kept");
        assert_eq!(effective_limit(Some(0), 256, None), 0, "no plan: kept");
        let err = within_plan(Some(1024), 256, 512, "memory", "MB").unwrap_err();
        assert!(matches!(err, AppError::Validation(ref m) if m.contains("512 MB") && m.contains("1024")));
    }
}

/// Builds run inside the panel process: a restart (an upgrade, a crash, a
/// reboot) kills them and leaves their deploy event `pending` / `building` /
/// `deploying` forever. That event then blocks every new deploy of the
/// container ("A build is already in progress"), so webhooks and Redeploy
/// silently stop working. Called once at start-up, before any new build can
/// begin: every unfinished event is an orphan. Marks it failed with a note,
/// and gives a container stuck in `building` back its previous state (its
/// old container keeps running during a build).
pub async fn fail_interrupted_builds(db: &PgPool) {
    let failed = sqlx::query(
        "UPDATE docker_deploy_events SET status = 'failed', completed_at = NOW(), \
         log = COALESCE(log, '') || E'\\n=== Interrupted ===\\nThe panel restarted while this build ran (upgrade or restart). Deploy again.' \
         WHERE status IN ('pending', 'building', 'deploying')",
    )
    .execute(db)
    .await;
    let reset = sqlx::query(
        "UPDATE docker_containers SET status = CASE WHEN container_id IS NOT NULL THEN 'running' ELSE 'error' END, \
         updated_at = NOW() WHERE status = 'building'",
    )
    .execute(db)
    .await;
    // A suspended account's container a restart just set back to 'running'
    // (its old instance kept running during the build) is stopped again.
    let suspended: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT c.account_id FROM docker_containers c JOIN accounts a ON a.id = c.account_id \
          WHERE a.status = 'suspended' AND c.status NOT IN ('stopped', 'deleted')",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for account_id in suspended {
        stop_for_suspension(db, account_id).await;
    }
    match (failed, reset) {
        (Ok(f), Ok(r)) if f.rows_affected() + r.rows_affected() > 0 => tracing::warn!(
            events = f.rows_affected(),
            containers = r.rows_affected(),
            "Docker builds interrupted by a panel restart marked failed"
        ),
        (Err(e), _) | (_, Err(e)) => tracing::error!(error = %e, "Could not clear interrupted Docker builds"),
        _ => {}
    }
}
