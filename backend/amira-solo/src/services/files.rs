//! File manager operations (security-critical).
//!
//! All operations are scoped via [`resolve_safe_path_existing`] /
//! [`resolve_safe_path_new`], which reject path traversal and symlink escapes.
//!
//! **Every** filesystem touch here — including the safety check itself — goes
//! through `sudo`. The panel runs as `amira`, which cannot traverse a
//! `0750 usr_x:usr_x` tenant home, so an in-process `canonicalize()`/`exists()`
//! fails with `EACCES` for anything below `/home/<user>`.
//!
//! Anything that **mutates** a path inside a tenant home runs **as that
//! tenant** ([`mutate_entry`] / [`write_entry`] / [`mutate_inode`]), for two
//! reasons: the write has the tenant's own access wherever the path leads,
//! and the result is owned by the account rather than `root:root` — root-owned
//! entries in a tenant tree are unusable by PHP-FPM, SFTP and git deploy, and
//! by the panel's own tenant-mode upload. Reads of panel-managed trees
//! stay privileged; the resolver has already proven the path is in-bounds.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use tokio::io::AsyncWriteExt;

use crate::error::AppError;
use crate::models::file::FileEntry;

// ---------------------------------------------------------------------------
// Sudo helpers
// ---------------------------------------------------------------------------

/// Run a `sudo` command and return its output, failing on non-zero exit.
async fn sudo_cmd(args: &[&str]) -> Result<std::process::Output, AppError> {
    // Root `cat`/`rm -rf` go through the rootfs helper (crate::sudo).
    let output = crate::sudo::Sudo::new()
        .args(args)
        .output()
        .await
        .map_err(|e| AppError::Io(format!("command failed: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(refusal_or_io(output.status.code(), stderr.trim()));
    }
    Ok(output)
}

/// A refusal of the root helper (exit 64, `amira-rootfs: refused …`: a home
/// folder, a link, a path outside the trees) is a 4xx with its reason; any
/// other failure stays an I/O error.
fn refusal_or_io(code: Option<i32>, stderr: &str) -> AppError {
    if code == Some(64) {
        if let Some(why) = stderr.strip_prefix("amira-rootfs: ") {
            let why = why.lines().next().unwrap_or(why);
            return AppError::Validation(format!("Not allowed: {why}"));
        }
    }
    AppError::Io(format!("command error: {stderr}"))
}

/// Write `content` to `path` via `sudo tee`, piping data through stdin.
async fn sudo_write(path: &str, content: &[u8]) -> Result<(), AppError> {
    let mut child = crate::sudo::Sudo::new()
        .args(["tee", "--", path])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|e| AppError::Io(format!("failed to spawn tee: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(content)
            .await
            .map_err(|e| AppError::Io(format!("failed to write: {e}")))?;
    }
    let status = child
        .wait()
        .await
        .map_err(|e| AppError::Io(format!("tee failed: {e}")))?;
    if !status.success() {
        return Err(AppError::Io("failed to write file".to_owned()));
    }
    Ok(())
}

/// The tenant that owns the *directory entry* at `path`.
///
/// Creating, deleting, renaming and `tee`-truncating an entry all write to the
/// **parent** directory, so the actor is chosen from the parent: a path
/// directly under `/home` (a tenant home itself, or an admin-managed entry) is
/// nobody's tenant tree and stays privileged, while everything below a home
/// belongs to that account.
fn tenant_for_entry(path: &str) -> Option<String> {
    let parent = Path::new(path).parent()?;
    tenant_for_path(&parent.to_string_lossy())
}

/// Run a directory-entry-mutating command, **as the owning tenant** when the
/// target is inside a tenant home and as root otherwise.
///
/// A root `mkdir`/`touch`/`mv`/`rm` would leave `root:root` files inside
/// `/home/<user>/…` that the tenant (PHP-FPM, SFTP, git deploy) cannot
/// touch, and that the panel's own tenant-mode upload cannot write into.
async fn mutate_entry(target: &str, args: &[&str]) -> Result<(), AppError> {
    match tenant_for_entry(target) {
        Some(user) => crate::services::system_user::run_as_user(&user, args).await,
        None => sudo_cmd(args).await.map(|_| ()),
    }
}

/// Run an inode-mutating command (`chmod`) as the owning tenant when the target
/// lives in a tenant home. Unlike [`mutate_entry`] this looks at the target
/// itself: a tenant may chmod their own home, they just may not unlink it.
async fn mutate_inode(target: &str, args: &[&str]) -> Result<(), AppError> {
    match tenant_for_path(target) {
        Some(user) => crate::services::system_user::run_as_user(&user, args).await,
        None => sudo_cmd(args).await.map(|_| ()),
    }
}

/// Run a read-only command (`cat`, `stat`, `find`) on `target`: as the owning
/// tenant when it is inside a tenant home, as root only for panel-managed
/// trees. As the tenant, the read has the tenant's own access whatever the
/// path resolves to when it is opened.
async fn read_cmd(target: &str, args: &[&str]) -> Result<std::process::Output, AppError> {
    match tenant_for_path(target) {
        Some(user) => {
            let out = tenant_command(&user, args).await?;
            if out.status.success() {
                Ok(out)
            } else {
                Err(AppError::Io(format!(
                    "{} failed: {}",
                    args.first().copied().unwrap_or("command"),
                    String::from_utf8_lossy(&out.stderr).trim()
                )))
            }
        }
        None => sudo_cmd(args).await,
    }
}

/// Write `content` to `path`, as the owning tenant inside a tenant home.
async fn write_entry(path: &str, content: &[u8]) -> Result<(), AppError> {
    match tenant_for_entry(path) {
        Some(user) => crate::services::system_user::write_file_as_user(&user, path, content).await,
        None => sudo_write(path, content).await,
    }
}

/// `mkdir -p` a parent directory that may already exist.
///
/// Only creates what is missing: an unconditional `mkdir -p` on an existing
/// directory is a privileged no-op, and for the admin base (`/home` itself) it
/// is not an authorised sudoers shape.
async fn ensure_dir(path: &str) -> Result<(), AppError> {
    if sudo_is_dir(path).await {
        return Ok(());
    }
    mutate_entry(path, &["mkdir", "-p", "--", path]).await
}

/// `mkdir -p` the parent of `path` when it is missing.
async fn ensure_parent_dir(path: &Path) -> Result<(), AppError> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    ensure_dir(&parent.to_string_lossy()).await
}

/// Check whether a path exists via `sudo test -e`.
async fn sudo_exists(path: &str) -> bool {
    crate::sudo::Sudo::new()
        .args(["test", "-e", path])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Check whether a path is a directory via `sudo test -d`.
async fn sudo_is_dir(path: &str) -> bool {
    crate::sudo::Sudo::new()
        .args(["test", "-d", path])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Check whether a path is a regular file via `sudo test -f`.
async fn sudo_is_file(path: &str) -> bool {
    crate::sudo::Sudo::new()
        .args(["test", "-f", path])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Path safety
// ---------------------------------------------------------------------------

/// Build the textual path from `base_dir` + `relative_path` **without touching
/// the filesystem**. Rejects NUL bytes, `..` components and an unconfined `/`
/// base, and re-checks the textual prefix.
fn build_safe_path(base_dir: &str, relative_path: &str) -> Result<PathBuf, AppError> {
    // Reject null bytes.
    if relative_path.contains('\0') {
        return Err(AppError::Validation(
            "Path contains invalid characters".to_owned(),
        ));
    }

    // Reject explicit .. components as defense-in-depth.
    for component in relative_path.split('/') {
        if component == ".." {
            return Err(AppError::Validation(
                "Path traversal is not allowed".to_owned(),
            ));
        }
    }

    // Never operate with an unconfined root base — that would let the file
    // routes read/write anywhere as root. Callers must pass a scoped base dir.
    if base_dir == "/" || base_dir.is_empty() {
        return Err(AppError::Forbidden);
    }

    let base = Path::new(base_dir);
    let full_path = base.join(relative_path.trim_start_matches('/'));

    if !full_path.starts_with(base) {
        return Err(AppError::Forbidden);
    }

    Ok(full_path)
}

/// Canonicalize `path` with `sudo realpath`.
///
/// The panel runs as `amira`, which cannot traverse a `0750
/// usr_x:usr_x` tenant home, so an in-process `Path::canonicalize()` fails
/// with `EACCES` for everything below `/home/<user>`. Every other step in
/// this module goes through `sudo`; the safety check does as well.
///
/// * `allow_missing == false` → `realpath -e` (the path must exist).
/// * `allow_missing == true`  → `realpath -m` (resolves symlinks in the
///   longest existing ancestor and appends the missing tail literally).
async fn sudo_realpath(path: &Path, allow_missing: bool) -> Result<PathBuf, AppError> {
    let flag = if allow_missing { "-m" } else { "-e" };
    let output = crate::sudo::Sudo::new()
        .arg("realpath")
        .arg(flag)
        .arg("--")
        .arg(path)
        .output()
        .await
        .map_err(|e| {
            AppError::Io(format!(
                "failed to resolve path {}: {e}",
                path.display()
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(AppError::Io(format!(
            "failed to resolve path {}: {stderr}",
            path.display()
        )));
    }

    let resolved = String::from_utf8(output.stdout)
        .map_err(|_| AppError::Io("realpath returned a non-UTF-8 path".to_owned()))?;
    let resolved = resolved.trim_end_matches(['\r', '\n']);
    if resolved.is_empty() {
        return Err(AppError::Io("realpath returned an empty path".to_owned()));
    }
    Ok(PathBuf::from(resolved))
}

/// Resolve a path that **must already exist**, rejecting traversal and
/// symlink escapes.
///
/// Returns the *canonical* path so callers operate on the same path that was
/// validated.
pub async fn resolve_safe_path_existing(
    base_dir: &str,
    relative_path: &str,
) -> Result<PathBuf, AppError> {
    let full_path = build_safe_path(base_dir, relative_path)?;
    let canonical_base = sudo_realpath(Path::new(base_dir), false).await?;
    let canonical = sudo_realpath(&full_path, false).await.map_err(|e| {
        tracing::warn!(
            path = %full_path.display(),
            base_dir = %base_dir,
            error = %e,
            "file manager could not resolve an existing path"
        );
        AppError::NotFound
    })?;

    if !canonical.starts_with(&canonical_base) {
        tracing::warn!(
            path = %full_path.display(),
            resolved = %canonical.display(),
            base_dir = %canonical_base.display(),
            "symlink escape blocked"
        );
        return Err(AppError::Forbidden);
    }

    Ok(canonical)
}

/// Resolve a path for a create operation (the leaf may not exist yet).
///
/// `realpath -m` canonicalizes the longest existing ancestor — so a symlinked
/// parent is still resolved and caught — and appends the missing components
/// literally.
pub async fn resolve_safe_path_new(
    base_dir: &str,
    relative_path: &str,
) -> Result<PathBuf, AppError> {
    let full_path = build_safe_path(base_dir, relative_path)?;
    let canonical_base = sudo_realpath(Path::new(base_dir), false).await?;
    let canonical = sudo_realpath(&full_path, true).await?;

    if !canonical.starts_with(&canonical_base) {
        tracing::warn!(
            path = %full_path.display(),
            resolved = %canonical.display(),
            base_dir = %canonical_base.display(),
            "symlink escape blocked (create)"
        );
        return Err(AppError::Forbidden);
    }

    Ok(canonical)
}

/// Textual-only resolution, for callers that hand the path straight to a
/// command running **as the tenant** (which enforces its own permissions) and
/// therefore need no privileged canonicalization.
///
/// Filesystem operations must use [`resolve_safe_path_existing`] or
/// [`resolve_safe_path_new`]: those resolve symlinks, this does not.
pub fn resolve_safe_path(base_dir: &str, relative_path: &str) -> Result<PathBuf, AppError> {
    build_safe_path(base_dir, relative_path)
}

/// Format Unix permissions as rwxrwxrwx string.
fn format_permissions(mode: u32) -> String {
    let mut result = String::with_capacity(9);
    let flags = ['r', 'w', 'x'];
    for shift in (0..3).rev() {
        let bits = (mode >> (shift * 3)) & 0o7;
        for (i, &flag) in flags.iter().enumerate() {
            if bits & (4 >> i) != 0 {
                result.push(flag);
            } else {
                result.push('-');
            }
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Public file operations
// ---------------------------------------------------------------------------

/// List the contents of a directory.
pub async fn list_directory(
    base_dir: &str,
    relative_path: &str,
) -> Result<Vec<FileEntry>, AppError> {
    let path = resolve_safe_path_existing(base_dir, relative_path).await?;
    let path_str = path.to_string_lossy();

    if !sudo_is_dir(&path_str).await {
        return Err(AppError::Validation("Not a directory".to_owned()));
    }

    // `find` for listing with structured output, as the tenant inside a home.
    // Format: type \t size \t mode(octal) \t mtime(unix timestamp) \t filename
    let output = read_cmd(
        &path_str,
        &[
            "find",
            &path_str,
            "-maxdepth",
            "1",
            "-mindepth",
            "1",
            "-printf",
            "%y\t%s\t%m\t%T@\t%f\n",
        ],
    )
    .await
    .map_err(|e| AppError::Io(format!("failed to list directory {path_str}: {e}")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut entries = Vec::new();

    for line in stdout.lines() {
        if line.is_empty() {
            continue;
        }

        let parts: Vec<&str> = line.splitn(5, '\t').collect();
        if parts.len() < 5 {
            continue;
        }

        let file_type = parts[0];
        let size: u64 = parts[1].parse().unwrap_or(0);
        let mode: u32 = u32::from_str_radix(parts[2], 8).unwrap_or(0o644);
        let mtime_str = parts[3];
        let name = parts[4].to_owned();

        let is_dir = file_type == "d";

        // Parse mtime (unix timestamp with fractional seconds).
        let modified = mtime_str
            .split('.')
            .next()
            .and_then(|s| s.parse::<i64>().ok())
            .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
            .map(|dt| dt.to_rfc3339());

        let permissions = format_permissions(mode);

        // Build relative path from base_dir.
        let entry_full = path.join(&name);
        let rel = entry_full
            .strip_prefix(base_dir)
            .unwrap_or(&entry_full)
            .to_string_lossy()
            .to_string();

        entries.push(FileEntry {
            name,
            path: format!("/{rel}"),
            is_dir,
            size,
            permissions,
            modified,
        });
    }

    // Sort: directories first, then alphabetically.
    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));

    Ok(entries)
}

/// Create a file or directory.
pub async fn create_file_or_dir(
    base_dir: &str,
    relative_path: &str,
    is_dir: bool,
    content: Option<&str>,
) -> Result<(), AppError> {
    let path = resolve_safe_path_new(base_dir, relative_path).await?;
    let path_str = path.to_string_lossy().to_string();

    if sudo_exists(&path_str).await {
        return Err(AppError::Conflict("Path already exists".to_owned()));
    }

    if is_dir {
        mutate_entry(&path_str, &["mkdir", "-p", "--", &path_str]).await?;
    } else {
        ensure_parent_dir(&path).await?;
        if let Some(c) = content {
            write_entry(&path_str, c.as_bytes()).await?;
        } else {
            mutate_entry(&path_str, &["touch", "--", &path_str]).await?;
        }
    }

    Ok(())
}

/// Rename / move a file or directory.
pub async fn rename(base_dir: &str, old_path: &str, new_path: &str) -> Result<(), AppError> {
    let old = resolve_safe_path_existing(base_dir, old_path).await?;
    let new = resolve_safe_path_new(base_dir, new_path).await?;

    let old_str = old.to_string_lossy().to_string();
    let new_str = new.to_string_lossy().to_string();

    if !sudo_exists(&old_str).await {
        return Err(AppError::NotFound);
    }

    // A move writes to BOTH parent directories, so it only runs unprivileged
    // when they belong to the same tenant. Across two homes (possible from the
    // admin base dir `/home`) one tenant has no write access to the other
    // parent, so that case stays privileged.
    match (tenant_for_entry(&old_str), tenant_for_entry(&new_str)) {
        (Some(from), Some(to)) if from == to => {
            crate::services::system_user::run_as_user(&from, &["mv", "--", &old_str, &new_str])
                .await?;
        }
        _ => {
            sudo_cmd(&["mv", "--", &old_str, &new_str]).await?;
        }
    }

    Ok(())
}

/// Delete a file or directory.
pub async fn delete(base_dir: &str, relative_path: &str) -> Result<(), AppError> {
    let path = resolve_safe_path_existing(base_dir, relative_path).await?;
    let path_str = path.to_string_lossy().to_string();

    if !sudo_exists(&path_str).await {
        return Err(AppError::NotFound);
    }

    mutate_entry(&path_str, &["rm", "-rf", "--", &path_str]).await?;

    Ok(())
}

/// Read file content as a string.
pub async fn read_content(base_dir: &str, relative_path: &str) -> Result<String, AppError> {
    let path = resolve_safe_path_existing(base_dir, relative_path).await?;
    let path_str = path.to_string_lossy().to_string();

    if !sudo_is_file(&path_str).await {
        return Err(AppError::Validation("Not a file".to_owned()));
    }

    // Check file size via sudo stat (limit to 10MB for text reading).
    let stat_output = read_cmd(&path_str, &["stat", "-c", "%s", "--", &path_str]).await?;
    let size_str = String::from_utf8_lossy(&stat_output.stdout);
    let size: u64 = size_str
        .trim()
        .parse()
        .map_err(|_| AppError::Io("failed to parse file size".to_owned()))?;

    if size > 10 * 1024 * 1024 {
        return Err(AppError::Validation(
            "File is too large to read as text (max 10MB)".to_owned(),
        ));
    }

    let output = read_cmd(&path_str, &["cat", "--", &path_str]).await?;
    String::from_utf8(output.stdout)
        .map_err(|e| AppError::Io(format!("file is not valid UTF-8: {e}")))
}

/// Write content to a file.
pub async fn write_content(
    base_dir: &str,
    relative_path: &str,
    content: &str,
) -> Result<(), AppError> {
    let path = resolve_safe_path_new(base_dir, relative_path).await?;
    let path_str = path.to_string_lossy().to_string();

    write_entry(&path_str, content.as_bytes()).await
}

/// Write raw bytes to a (possibly new) path, creating the parent directory.
///
/// Used by the multipart upload routes. Inside a tenant home the write runs
/// **as the tenant** so the resulting file has the right owner and the kernel —
/// not a root `tee` — enforces permissions; outside one it falls back to the
/// privileged path.
pub async fn write_bytes(
    base_dir: &str,
    relative_path: &str,
    data: &[u8],
) -> Result<(), AppError> {
    let path = resolve_safe_path_new(base_dir, relative_path).await?;
    let path_str = path.to_string_lossy().to_string();

    ensure_parent_dir(&path).await?;
    write_entry(&path_str, data).await
}

/// Whether a path inside `base_dir` exists (any type).
pub async fn exists(base_dir: &str, relative_path: &str) -> bool {
    match resolve_safe_path_new(base_dir, relative_path).await {
        Ok(p) => sudo_exists(&p.to_string_lossy()).await,
        Err(_) => false,
    }
}

/// Stream a panel-private staged file into a tenant's site, written by the
/// tenant (`tee` as the owning hosting user, like [`write_bytes`]) without
/// loading it into memory — agent uploads can be many gigabytes.
pub async fn write_from_staged(base_dir: &str, relative_path: &str, staged: &Path) -> Result<(), AppError> {
    use tokio::io::AsyncWriteExt;
    let path = resolve_safe_path_new(base_dir, relative_path).await?;
    let path_str = path.to_string_lossy().to_string();
    let user = tenant_for_entry(&path_str)
        .ok_or_else(|| AppError::Validation("uploads can only go into a hosting account's files".to_owned()))?;
    ensure_parent_dir(&path).await?;
    let mut src = tokio::fs::File::open(staged)
        .await
        .map_err(|e| AppError::Io(format!("staged upload: {e}")))?;
    let mut child = crate::sudo::Sudo::new()
        .args(["--non-interactive", "-u", &user, "tee", "--", &path_str])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::SystemCommand(format!("spawn tee as {user}: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        tokio::io::copy(&mut src, &mut stdin)
            .await
            .map_err(|e| AppError::SystemCommand(format!("write {path_str}: {e}")))?;
        stdin.shutdown().await.ok();
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("tee {path_str}: {e}")))?;
    if !out.status.success() {
        return Err(AppError::SystemCommand(format!(
            "writing {path_str} as {user} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Read a file's raw bytes, refusing anything larger than `max_bytes`.
///
/// `sudo cat` rather than `tokio::fs::read`: `amira` cannot traverse a 0750
/// tenant home, so the in-process read fails with `EACCES` for every real
/// download.
pub async fn read_bytes(
    base_dir: &str,
    relative_path: &str,
    max_bytes: u64,
) -> Result<(String, Vec<u8>), AppError> {
    let path = resolve_safe_path_existing(base_dir, relative_path).await?;
    let path_str = path.to_string_lossy().to_string();

    if !sudo_is_file(&path_str).await {
        return Err(AppError::NotFound);
    }

    let filename = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    let stat_output = read_cmd(&path_str, &["stat", "-c", "%s", "--", &path_str]).await?;
    let size: u64 = String::from_utf8_lossy(&stat_output.stdout)
        .trim()
        .parse()
        .map_err(|_| AppError::Io(format!("failed to parse size of {path_str}")))?;
    if size > max_bytes {
        return Err(AppError::Validation(format!(
            "File too large for download (max {} MB)",
            max_bytes / (1024 * 1024)
        )));
    }

    let output = read_cmd(&path_str, &["cat", "--", &path_str]).await?;
    Ok((filename, output.stdout))
}

/// Change file permissions.
///
/// Only standard permission bits (0o000-0o777) are allowed.
/// SUID (4xxx), SGID (2xxx), and sticky (1xxx) bits are rejected.
pub async fn chmod(base_dir: &str, relative_path: &str, mode_str: &str) -> Result<(), AppError> {
    let path = resolve_safe_path_existing(base_dir, relative_path).await?;
    let path_str = path.to_string_lossy().to_string();

    if !sudo_exists(&path_str).await {
        return Err(AppError::NotFound);
    }

    let mode = u32::from_str_radix(mode_str, 8).map_err(|_| {
        AppError::Validation("Invalid permission mode (use octal, e.g. '755')".to_owned())
    })?;

    // Reject SUID (4xxx), SGID (2xxx), and sticky (1xxx) bits.
    if mode > 0o777 {
        return Err(AppError::Validation(
            "Permission mode must be 000-777. SUID, SGID, and sticky bits are not allowed."
                .to_owned(),
        ));
    }

    // Use the validated numeric value, not the raw user input.
    let safe_mode = format!("{:o}", mode);
    mutate_inode(&path_str, &["chmod", &safe_mode, "--", &path_str]).await?;

    Ok(())
}

/// Create an archive from a list of paths.
/// Where to run `zip`/`tar` and what to name the members, for paths
/// relative to the base dir. The archive is made from the folder that
/// holds the selected items, so zipping `public_html/backup` stores
/// `backup/...` and extracting it gives just that folder — not
/// `public_html/backup/...` (user report 2026-11-05). Several items from
/// different folders: their nearest common folder. Returns the common
/// folder (relative, "" = the base dir) and the member names.
fn archive_members(rels: &[String]) -> (String, Vec<String>) {
    let parent = |r: &str| -> Vec<String> {
        let parts: Vec<String> = r.split('/').filter(|p| !p.is_empty() && *p != ".").map(str::to_owned).collect();
        parts[..parts.len().saturating_sub(1)].to_vec()
    };
    let mut common: Option<Vec<String>> = None;
    for r in rels {
        if r.starts_with('/') || r.is_empty() || r == "." {
            // Outside the base or the base itself: keep paths from the base.
            return (String::new(), rels.iter().map(|r| if r.is_empty() { ".".to_owned() } else { r.clone() }).collect());
        }
        let p = parent(r);
        common = Some(match common {
            None => p,
            Some(c) => c.iter().zip(p.iter()).take_while(|(a, b)| a == b).map(|(a, _)| a.clone()).collect(),
        });
    }
    let common = common.unwrap_or_default();
    let prefix = common.join("/");
    let members = rels
        .iter()
        .map(|r| {
            let parts: Vec<&str> = r.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
            let m = parts[common.len()..].join("/");
            if m.starts_with('-') { format!("./{m}") } else { m }
        })
        .collect();
    (prefix, members)
}

/// The `zip`/`tar` command that writes `dest` (absolute); the members are
/// appended by the caller. zip refuses `--` BEFORE the archive name ("can't
/// use -- before archive name": every zip failed), so it comes after it.
/// `-y` stores symlinks AS links (like tar does), never the content of what
/// they point to.
fn archive_command<'a>(format: &str, dest: &'a str) -> Result<(&'static str, Vec<&'a str>), AppError> {
    match format {
        "zip" => Ok(("zip", vec!["zip", "-r", "-q", "-y", dest, "--"])),
        "tar.gz" => Ok(("tar", vec!["tar", "-c", "-z", "-f", dest, "--"])),
        _ => Err(AppError::Validation("Unsupported format, use 'zip' or 'tar.gz'".to_owned())),
    }
}

pub async fn create_archive(
    base_dir: &str,
    paths: &[String],
    destination: &str,
    format: &str,
) -> Result<(), AppError> {
    let dest = resolve_safe_path_new(base_dir, destination).await?;
    let dest_str = dest.to_string_lossy().to_string();
    // Written under a temporary name and renamed into place on success, so a
    // failed run never leaves a partial archive (or half-updates an existing
    // one: zip -r would otherwise ADD to an archive already at `dest`).
    let tmp_str = format!("{dest_str}.amira-part-{}", uuid::Uuid::new_v4().simple());

    // The archive is written into the tenant's own tree, so it is created
    // BY the tenant: the file is the account's own (it can overwrite and
    // delete it) and every source is read with the account's own access.
    // It therefore runs ONLY as the account that owns the
    // destination and every source; across accounts or directly in `/home`
    // (possible from the admin base dir) it is refused, never run as root.
    let mut archive_tenant = tenant_for_entry(&dest_str);

    let mut source_names = Vec::new();
    for p in paths {
        let resolved = resolve_safe_path_existing(base_dir, p).await?;
        let resolved_str = resolved.to_string_lossy().to_string();
        if !sudo_exists(&resolved_str).await {
            return Err(AppError::NotFound);
        }
        if archive_tenant.is_some() && tenant_for_path(&resolved_str) != archive_tenant {
            archive_tenant = None;
        }
        // Get relative name from base_dir for archive entry paths.
        let rel = resolved
            .strip_prefix(base_dir)
            .unwrap_or(&resolved)
            .to_string_lossy()
            .to_string();
        source_names.push(rel);
    }

    let (label, mut args) = archive_command(format, &tmp_str)?;
    // Members relative to the folder that holds them (not the base dir).
    let plain: Vec<String> = source_names.iter().map(|r| r.trim_start_matches('/').to_owned()).collect();
    let (common, members) = archive_members(&plain);
    let work_dir = if common.is_empty() { base_dir.to_owned() } else { format!("{}/{common}", base_dir.trim_end_matches('/')) };
    args.extend(members.iter().map(String::as_str));

    let Some(user) = archive_tenant else {
        return Err(AppError::Validation(
            "An archive can only be made inside one account's home folder, from that account's files".to_owned(),
        ));
    };
    crate::services::system_user::validate_username(&user)?;

    // Run from the common folder so relative paths are correct inside the archive.
    let output = crate::sudo::Sudo::new()
        .args(["--non-interactive", "-u", &user, "--"])
        .args(&args)
        .current_dir(&work_dir)
        .output()
        .await
        .map_err(|e| AppError::Io(format!("failed to create {label} {dest_str}: {e}")))?;

    if !output.status.success() {
        let _ = tenant_command(&user, &["rm", "-f", "--", &tmp_str]).await;
        return Err(archive_create_error(label, output.status.code(), &String::from_utf8_lossy(&output.stderr)));
    }
    let moved = tenant_command(&user, &["mv", "-f", "-T", "--", &tmp_str, &dest_str]).await?;
    if !moved.status.success() {
        let _ = tenant_command(&user, &["rm", "-f", "--", &tmp_str]).await;
        return Err(AppError::Io(format!(
            "could not save the archive as {dest_str}: {}",
            String::from_utf8_lossy(&moved.stderr).trim()
        )));
    }

    Ok(())
}

/// A clear error for a failed `zip`/`tar` run (the partial archive is
/// already gone).
fn archive_create_error(label: &str, code: Option<i32>, stderr: &str) -> AppError {
    let detail = stderr.trim();
    if label == "zip" && code == Some(18) {
        return AppError::Validation(format!(
            "Some of the selected files could not be read, so no archive was made ({detail})"
        ));
    }
    AppError::Io(format!("{label} failed, no archive was made: {detail}"))
}

/// Derive the owning hosting user from an absolute path under `/home/<user>/…`.
///
/// Returns `None` for anything that is not inside a managed tenant home, so
/// callers can fall back to the privileged path for panel-owned trees.
pub(crate) fn tenant_for_path(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/home/")?;
    let user = rest.split('/').next()?;
    crate::services::system_user::validate_username(user).ok()?;
    Some(user.to_owned())
}

/// Private, panel-owned staging area for an archive that is about to be
/// validated and extracted.
///
/// The archive itself lives in the tenant's tree, where it can change between
/// the listing and the extraction. Copying it into a
/// directory only `amira` can write to makes the two steps read the same
/// bytes: the bytes that were validated are the bytes that get extracted.
struct ArchiveStaging {
    dir: std::path::PathBuf,
    file: String,
}

impl ArchiveStaging {
    /// Copy `src` (a tenant-owned file, readable only via sudo) into a fresh
    /// 0711 directory owned by the panel user.
    async fn stage(src: &str) -> Result<Self, AppError> {
        let dir = std::env::temp_dir().join(format!(
            "amira-extract-{}",
            uuid::Uuid::new_v4().simple()
        ));
        tokio::fs::create_dir(&dir)
            .await
            .map_err(|e| AppError::Io(format!("failed to create staging dir: {e}")))?;
        let file = dir.join("archive").to_string_lossy().to_string();
        // From here on the folder goes on every error (and on a cancelled
        // request: Drop).
        let staging = Self { dir, file };
        staging.fill(src).await?;
        Ok(staging)
    }

    async fn fill(&self, src: &str) -> Result<(), AppError> {
        use tokio::io::AsyncReadExt;
        // 0711: only `amira` may create/replace/remove entries here, so the
        // copy stays what was validated; `--x` lets the tenant traverse to the
        // copy so extraction can run unprivileged.
        tokio::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o711))
            .await
            .map_err(|e| AppError::Io(format!("failed to secure staging dir: {e}")))?;

        // `sudo cat` because the archive may be mode 0600 in another tenant's
        // tree; the destination is inside our own private directory. Streamed
        // rather than buffered, and at most MAX_STAGED_ARCHIVE_BYTES: a sparse
        // "archive" of the tenant's would otherwise become real blocks here,
        // outside the account's quota.
        let mut source = crate::sudo::Sudo::new()
            .args(["cat", "--", src])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| AppError::Io(format!("failed to read archive: {e}")))?;
        let reader = source
            .stdout
            .take()
            .ok_or_else(|| AppError::Io("failed to read archive".to_owned()))?;

        let mut writer = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&self.file)
            .await
            .map_err(|e| AppError::Io(format!("failed to stage archive: {e}")))?;
        let mut limited = reader.take(MAX_STAGED_ARCHIVE_BYTES + 1);
        let copied = tokio::io::copy(&mut limited, &mut writer).await;
        drop(writer);
        // Close our end before waiting: on a copy error (disk full) `cat`
        // would otherwise block on a full pipe forever.
        drop(limited);
        let too_big = copied.as_ref().is_ok_and(|n| *n > MAX_STAGED_ARCHIVE_BYTES);
        if too_big || copied.is_err() {
            let _ = source.kill().await;
        }
        let finished = source
            .wait_with_output()
            .await
            .map_err(|e| AppError::Io(format!("failed to read archive: {e}")))?;
        if too_big {
            return Err(AppError::Validation(format!(
                "The archive is larger than {} GB; extract it over SSH",
                MAX_STAGED_ARCHIVE_BYTES >> 30
            )));
        }
        copied.map_err(|e| AppError::Io(format!("failed to stage archive: {e}")))?;
        if !finished.status.success() {
            return Err(AppError::Io(format!(
                "failed to read archive: {}",
                String::from_utf8_lossy(&finished.stderr).trim()
            )));
        }
        Ok(())
    }

    /// Hand read access to the tenant that will run the extraction. A
    /// root `chown` is right here: the parent directory is writable by
    /// `amira` alone, so the path is the staged copy and nothing else.
    async fn grant_to(&self, tenant: &str) -> Result<(), AppError> {
        sudo_cmd(&["chown", tenant, "--", &self.file]).await?;
        sudo_cmd(&["chmod", "0400", "--", &self.file]).await?;
        Ok(())
    }

    async fn cleanup(self) {
        let _ = tokio::fs::remove_file(&self.file).await;
        let _ = tokio::fs::remove_dir_all(&self.dir).await;
    }
}

impl Drop for ArchiveStaging {
    /// Every path out (an error, a cancelled request) removes the copy; the
    /// folder is the panel's own, so no privilege is needed.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Largest archive the File Manager stages for extraction.
const MAX_STAGED_ARCHIVE_BYTES: u64 = 10 << 30;

/// Largest total size an archive may extract to, from its listing (the
/// staging cap above only bounds the archive file: a 300 MB zip of zeros
/// extracted to many GB).
const MAX_EXTRACTED_BYTES: u64 = 10 << 30;

/// Space always left free on /home after an extraction.
const EXTRACT_FREE_MARGIN_BYTES: u64 = 1 << 30;

/// Total uncompressed size from `unzip -Z` (zipinfo) output: its summary
/// line (`N files, X bytes uncompressed, …`), else the sum of the members'
/// size column.
fn zip_listing_total(listing: &str) -> u64 {
    for line in listing.lines().rev() {
        let Some((head, _)) = line.split_once(" bytes uncompressed") else { continue };
        if let Some(n) = head.rsplit(", ").next().and_then(|t| t.trim().parse::<u64>().ok()) {
            return n;
        }
    }
    listing
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 9 && f[1].contains('.')).then(|| f[3].parse::<u64>().ok()).flatten()
        })
        .fold(0u64, u64::saturating_add)
}

/// Total size from `tar -tv` output (third column of each member line).
fn tar_listing_total(listing: &str) -> u64 {
    listing
        .lines()
        .filter_map(|l| l.split_whitespace().nth(2).and_then(|n| n.parse::<u64>().ok()))
        .fold(0u64, u64::saturating_add)
}

/// Free bytes on the filesystem that holds the site users' homes.
fn home_free_bytes() -> Option<u64> {
    let path = std::ffi::CString::new("/home").ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid NUL-terminated string and `st` a properly
    // sized, writable statvfs that the call fills in.
    let rc = unsafe { libc::statvfs(path.as_ptr(), &mut st) };
    (rc == 0).then(|| u64::from(st.f_bavail).saturating_mul(u64::from(st.f_frsize)))
}

/// Refuse an archive whose members add up to more than
/// [`MAX_EXTRACTED_BYTES`], or more than the free space on /home (less a
/// margin). Quota, where set, still applies on top (extraction runs as the
/// site user).
fn check_extracted_size(total: u64, free: Option<u64>) -> Result<(), AppError> {
    if total > MAX_EXTRACTED_BYTES {
        return Err(AppError::Validation(format!(
            "The archive would extract to {} MB; the limit is {} GB",
            total >> 20,
            MAX_EXTRACTED_BYTES >> 30
        )));
    }
    if free.is_some_and(|free| total > free.saturating_sub(EXTRACT_FREE_MARGIN_BYTES)) {
        let free = free.unwrap_or_default();
        return Err(AppError::Validation(format!(
            "The archive would extract to {} MB but only {} MB are free on the server",
            total >> 20,
            free >> 20
        )));
    }
    Ok(())
}
/// Longest an archive listing may take.
const LISTING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Extract an archive to a destination directory.
///
/// The archive is first copied into a panel-private staging directory; the
/// copy is what gets validated (no symlink/traversal members) and what gets
/// extracted, so both steps see the same file.
/// Extraction runs as the owning hosting user whenever the destination is
/// inside `/home/<user>` — the destination is theirs, so root is not needed.
pub async fn extract_archive(
    base_dir: &str,
    archive_path: &str,
    destination: &str,
) -> Result<(), AppError> {
    let src = resolve_safe_path_existing(base_dir, archive_path).await?;
    let dest = resolve_safe_path_new(base_dir, destination).await?;

    let src_str = src.to_string_lossy().to_string();
    let dest_str = dest.to_string_lossy().to_string();

    if !sudo_is_file(&src_str).await {
        return Err(AppError::NotFound);
    }

    // Extraction always runs AS the site user who owns the destination, so
    // every member is written with that user's own access. Outside a site
    // user's home there is no such
    // user, so there is nothing to extract into.
    let Some(tenant) = tenant_for_path(&dest_str) else {
        return Err(AppError::Validation(
            "Archives can only be extracted inside a site user's home folder (/home/<user>/...)".to_owned(),
        ));
    };

    // Ensure destination directory exists (as the tenant when it is theirs).
    // A folder
    // made here is removed again when nothing could be extracted into it.
    let created_dest = !sudo_is_dir(&dest_str).await;
    ensure_dir(&dest_str).await?;

    let staging = ArchiveStaging::stage(&src_str).await?;
    let mut result = staging.grant_to(&tenant).await;
    if result.is_ok() {
        result = extract_staged(&staging.file, &dest_str, &ArchiveRunner::Tenant(&tenant), &src_str).await;
    }
    staging.cleanup().await;
    if result.is_err() && created_dest {
        // rmdir: only an EMPTY folder goes (anything partly extracted stays).
        let _ = mutate_entry(&dest_str, &["rmdir", "--", &dest_str]).await;
    }
    result
}

/// Who runs the listing and the extraction of a staged archive. Both run as
/// the SAME identity: the staged copy is handed to the site user (0400), so
/// only that user can read it.
pub(crate) enum ArchiveRunner<'a> {
    /// `sudo -u <site user>` — the only runner the panel uses.
    Tenant(&'a str),
    /// The current process user, for tests on real archives.
    #[cfg(test)]
    Current,
}

/// Largest archive listing read into memory (a zip with millions of tiny
/// members lists as hundreds of MB).
const MAX_LISTING_BYTES: usize = 32 * 1024 * 1024;

impl ArchiveRunner<'_> {
    fn command(&self, args: &[&str]) -> Result<tokio::process::Command, AppError> {
        match self {
            Self::Tenant(user) => {
                crate::services::system_user::validate_username(user)?;
                let mut c = crate::sudo::Sudo::new();
                c.args(["--non-interactive", "-u", user, "--"]).args(args);
                Ok(c.into_command())
            }
            #[cfg(test)]
            Self::Current => {
                let mut c = tokio::process::Command::new(args[0]);
                c.args(&args[1..]);
                Ok(c)
            }
        }
    }

    /// Run a listing command, refusing (and killing it) once its output
    /// passes [`MAX_LISTING_BYTES`].
    async fn run_capped(&self, args: &[&str]) -> Result<std::process::Output, AppError> {
        use tokio::io::AsyncReadExt;
        let mut child = self
            .command(args)?
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            // Not read while the listing streams (a full stderr pipe would
            // stall it, and nothing bounds it).
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| AppError::Io(format!("failed to run {}: {e}", args[0])))?;
        let stdout = child.stdout.take().ok_or_else(|| AppError::Io("no listing output".to_owned()))?;
        let mut buf = Vec::new();
        let mut limited = stdout.take(MAX_LISTING_BYTES as u64 + 1);
        let read = limited.read_to_end(&mut buf);
        match tokio::time::timeout(LISTING_TIMEOUT, read).await {
            Err(_) => {
                let _ = child.kill().await;
                return Err(AppError::Validation(
                    "Listing the archive took too long; extract it over SSH".to_owned(),
                ));
            }
            Ok(r) => {
                r.map_err(|e| AppError::Io(format!("failed to read the archive listing: {e}")))?;
            }
        }
        if buf.len() > MAX_LISTING_BYTES {
            let _ = child.kill().await;
            return Err(AppError::Validation(
                "The archive has too many entries to extract here".to_owned(),
            ));
        }
        let status = match tokio::time::timeout(LISTING_TIMEOUT, child.wait()).await {
            Ok(s) => s.map_err(|e| AppError::Io(format!("failed to run {}: {e}", args[0])))?,
            Err(_) => {
                let _ = child.kill().await;
                return Err(AppError::Validation("Listing the archive took too long".to_owned()));
            }
        };
        Ok(std::process::Output { status, stdout: buf, stderr: Vec::new() })
    }

    async fn run(&self, args: &[&str]) -> Result<std::process::Output, AppError> {
        match self {
            Self::Tenant(user) => tenant_command(user, args).await,
            #[cfg(test)]
            Self::Current => tokio::process::Command::new(args[0])
                .args(&args[1..])
                .output()
                .await
                .map_err(|e| AppError::Io(format!("failed to run {}: {e}", args[0]))),
        }
    }
}

/// Check a zip's members before anything is extracted.
///
/// `names` is `unzip -Z1` (one member name per line, nothing else), so every
/// name is checked whatever its type bits (members listed as
/// `?rw-------`, without file-type bits, included).
/// `verbose` is `unzip -Z`, used only for the type column: any line whose
/// mode starts with `l` is a symlink member.
fn check_zip_listing(verbose: &str, names: &str) -> Result<(), AppError> {
    for line in verbose.lines() {
        if line.starts_with('l') {
            return Err(AppError::Validation(
                "Archive contains symlinks (zip-slip rejected for security)".to_owned(),
            ));
        }
    }
    for name in names.lines() {
        if name.is_empty() {
            continue;
        }
        let absolute = name.starts_with('/')
            || name.starts_with('\\')
            || name.as_bytes().get(1) == Some(&b':');
        if absolute || name.split(['/', '\\']).any(|c| c == "..") {
            return Err(AppError::Validation(
                "Archive contains path traversal (zip-slip rejected)".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Check a `tar -tv` listing: only files and folders, relative names, no `..`.
fn check_tar_listing(listing: &str) -> Result<(), AppError> {
    for line in listing.lines() {
        let entry = line.trim();
        if entry.is_empty() {
            continue;
        }
        // Verbose tar listing: first char 'l' = symlink, 'h' = hard link.
        if entry.starts_with('l') || entry.starts_with('h') {
            return Err(AppError::Validation(
                "Archive contains symlinks (tar-slip rejected for security)".to_owned(),
            ));
        }
        // perms owner/group size date time name...
        let name = entry.split_whitespace().skip(5).collect::<Vec<_>>().join(" ");
        if name.starts_with('/') {
            return Err(AppError::Validation(
                "Archive contains absolute path (tar-slip rejected)".to_owned(),
            ));
        }
        if name.split('/').any(|c| c == "..") {
            return Err(AppError::Validation(
                "Archive contains path traversal (tar-slip rejected)".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validate and extract the staged copy. `original` is only used to pick the
/// archive format from the user-visible filename. Listing and extraction run
/// as `runner` (the site user), who can read the staged copy.
async fn extract_staged(
    staged: &str,
    dest_str: &str,
    runner: &ArchiveRunner<'_>,
    original: &str,
) -> Result<(), AppError> {
    let is_zip = original.ends_with(".zip");
    if is_zip {
        let list_output = runner.run_capped(&["unzip", "-Z", "--", staged]).await?;
        // An unreadable listing must not pass as "no symlinks found".
        if !list_output.status.success() {
            return Err(AppError::Validation("The archive could not be read as a zip file".to_owned()));
        }
        let names = runner.run_capped(&["unzip", "-Z1", "--", staged]).await?;
        if !names.status.success() {
            return Err(AppError::Validation("The archive could not be read as a zip file".to_owned()));
        }
        let listing = String::from_utf8_lossy(&list_output.stdout);
        check_zip_listing(&listing, &String::from_utf8_lossy(&names.stdout))?;
        check_extracted_size(zip_listing_total(&listing), home_free_bytes())?;
    } else if original.ends_with(".tar.gz") || original.ends_with(".tgz") {
        // Options spelled separately so `-f` takes the staged file;
        // a failed listing is refused.
        let list_output = runner.run_capped(&["tar", "-t", "-v", "-z", "-f", staged]).await?;
        if !list_output.status.success() {
            return Err(AppError::Validation(format!(
                "The archive could not be read as a .tar.gz file ({})",
                String::from_utf8_lossy(&list_output.stderr).trim()
            )));
        }
        let listing = String::from_utf8_lossy(&list_output.stdout);
        check_tar_listing(&listing)?;
        check_extracted_size(tar_listing_total(&listing), home_free_bytes())?;
    } else {
        return Err(AppError::Validation(
            "Unsupported archive format. Supported: .zip, .tar.gz, .tgz".to_owned(),
        ));
    }

    // Extract into a fresh folder inside the destination, then merge it in.
    // Any failure (unzip also exits non-zero on warnings) removes that folder,
    // so nothing half-extracted is left behind and existing files are only
    // replaced once the whole archive came out cleanly.
    let unpack = format!("{}/.amira-unpack-{}", dest_str.trim_end_matches('/'), uuid::Uuid::new_v4().simple());
    let made = runner.run(&["mkdir", "-m", "0700", "--", &unpack]).await?;
    if !made.status.success() {
        return Err(AppError::Io(format!(
            "could not prepare the extraction: {}",
            String::from_utf8_lossy(&made.stderr).trim()
        )));
    }
    let output = if is_zip {
        runner.run(&["unzip", "-o", "-q", "--", staged, "-d", &unpack]).await?
    } else {
        runner
            .run(&["tar", "-x", "-z", "-f", staged, "--no-same-owner", "--no-same-permissions", "-C", &unpack])
            .await?
    };
    let result = if output.status.success() {
        merge_extracted(runner, &unpack, dest_str, true).await
    } else {
        let label = if is_zip { "unzip" } else { "tar" };
        Err(AppError::Io(format!(
            "{label} failed, nothing was extracted: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    };
    let _ = runner.run(&["rm", "-rf", "--", &unpack]).await;
    result
}

/// The `cp` that merges an unpack folder into the destination.
///
/// Only the CONTENTS are merged, and no attribute is preserved: `cp -a`
/// copied the 0700 mode of the unpack folder onto the destination itself
/// (and an archive folder's mode onto an existing folder of the same name),
/// so extracting into a site folder made the site answer 403. Existing
/// folders keep their mode, owner and times; new ones get the archive's mode
/// within the umask. `hardlink`: link the files instead of copying them (no
/// second copy of the data; needs the same filesystem).
fn merge_args(unpack: &str, dest: &str, hardlink: bool) -> Vec<String> {
    let mut args = vec!["cp".to_owned(), "-R".to_owned(), "-P".to_owned()];
    if hardlink {
        args.push("-l".to_owned());
    }
    args.extend([
        "--remove-destination".to_owned(),
        "--".to_owned(),
        format!("{}/.", unpack.trim_end_matches('/')),
        format!("{}/", dest.trim_end_matches('/')),
    ]);
    args
}

/// Merge the extracted files into `dest`: hard links first, a normal copy
/// when linking is not possible (another filesystem).
async fn merge_extracted(runner: &ArchiveRunner<'_>, unpack: &str, dest: &str, try_hardlinks: bool) -> Result<(), AppError> {
    if try_hardlinks {
        let args = merge_args(unpack, dest, true);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        if runner.run(&refs).await?.status.success() {
            return Ok(());
        }
        tracing::info!(dest, "hard-link merge failed, copying the extracted files instead");
    }
    let args = merge_args(unpack, dest, false);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let merged = runner.run(&refs).await?;
    if merged.status.success() {
        Ok(())
    } else {
        Err(AppError::Io(format!(
            "could not move the extracted files into place: {}",
            String::from_utf8_lossy(&merged.stderr).trim()
        )))
    }
}

/// `sudo --non-interactive -u <tenant> -- <args…>`, returning the raw output.
async fn tenant_command(tenant: &str, args: &[&str]) -> Result<std::process::Output, AppError> {
    crate::services::system_user::validate_username(tenant)?;
    crate::sudo::Sudo::new()
        .args(["--non-interactive", "-u", tenant, "--"])
        .args(args)
        .output()
        .await
        .map_err(|e| AppError::Io(format!("failed to run as {tenant}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::{build_safe_path, tenant_for_entry, tenant_for_path};
    use crate::error::AppError;

    // ── Path resolution ────────────────────────────────────────────────
    //
    // The symlink/permission halves of resolution run through
    // `sudo realpath` and cannot be unit-tested without root; what CAN be
    // tested is the textual gate every resolution still passes through first.

    #[test]
    fn textual_gate_rejects_traversal_nul_and_an_unconfined_base() {
        assert!(matches!(
            build_safe_path("/home/usr_alice", "../usr_bob/x"),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            build_safe_path("/home/usr_alice", "a/../../etc/shadow"),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            build_safe_path("/home/usr_alice", "a\0b"),
            Err(AppError::Validation(_))
        ));
        // An unconfined base would make every file route a root file manager.
        assert!(matches!(
            build_safe_path("/", "etc/shadow"),
            Err(AppError::Forbidden)
        ));
        assert!(matches!(
            build_safe_path("", "etc/shadow"),
            Err(AppError::Forbidden)
        ));
    }

    #[test]
    fn textual_gate_joins_under_the_base() {
        assert_eq!(
            build_safe_path("/home/usr_alice", "/public_html/index.php").unwrap(),
            std::path::Path::new("/home/usr_alice/public_html/index.php")
        );
        // An absolute-looking relative path is still confined.
        assert_eq!(
            build_safe_path("/home/usr_alice", "/etc/shadow").unwrap(),
            std::path::Path::new("/home/usr_alice/etc/shadow")
        );
        // The admin base dir is /home itself.
        assert_eq!(
            build_safe_path("/home", "/usr_alice").unwrap(),
            std::path::Path::new("/home/usr_alice")
        );
    }

    #[test]
    fn tenant_derived_from_home_path() {
        assert_eq!(
            tenant_for_path("/home/usr_alice/public_html"),
            Some("usr_alice".to_owned())
        );
        assert_eq!(
            tenant_for_path("/home/usr_alice"),
            Some("usr_alice".to_owned())
        );
    }

    #[test]
    fn non_tenant_paths_have_no_owner() {
        // Panel-owned or system trees must fall back to the privileged path.
        assert_eq!(tenant_for_path("/opt/amira-solo/backups"), None);
        assert_eq!(tenant_for_path("/home"), None);
        assert_eq!(tenant_for_path("/etc/nginx"), None);
    }

    // ── Who performs the write ─────────────────────────────────────────
    //
    // create/touch/tee/mv/rm all modify the PARENT directory, so the actor is
    // derived from the parent, and entries inside `/home/<user>/…` are the
    // account's own.

    #[test]
    fn entries_below_a_home_are_written_by_that_tenant() {
        assert_eq!(
            tenant_for_entry("/home/usr_alice/public_html/site/index.php"),
            Some("usr_alice".to_owned())
        );
        assert_eq!(
            tenant_for_entry("/home/usr_alice/newdir"),
            Some("usr_alice".to_owned())
        );
    }

    #[test]
    fn entries_directly_under_home_stay_privileged() {
        // The tenant home itself: only root may create/unlink it, and the
        // admin base dir (`/home`) is nobody's tree.
        assert_eq!(tenant_for_entry("/home/usr_alice"), None);
        assert_eq!(tenant_for_entry("/home"), None);
        assert_eq!(tenant_for_entry("/opt/amira-solo/backups/x.tar.gz"), None);
    }

    #[test]
    fn reserved_and_malformed_names_are_rejected() {
        // `root`, `www-data`, … are on the denylist; uppercase / traversal
        // segments fail the username regex, so no `sudo -u` is attempted.
        assert_eq!(tenant_for_path("/home/root/x"), None);
        assert_eq!(tenant_for_path("/home/www-data/x"), None);
        assert_eq!(tenant_for_path("/home/../etc/x"), None);
        assert_eq!(tenant_for_path("/home/Usr_Alice/x"), None);
    }
}

#[cfg(test)]
mod archive_member_tests {
    use super::archive_members;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn one_folder_is_archived_from_its_parent() {
        assert_eq!(archive_members(&s(&["public_html/backup"])), ("public_html".to_owned(), s(&["backup"])));
    }

    #[test]
    fn several_items_of_one_folder() {
        assert_eq!(archive_members(&s(&["public_html/a.php", "public_html/wp-content"])), ("public_html".to_owned(), s(&["a.php", "wp-content"])));
    }

    #[test]
    fn items_of_different_folders_use_the_common_folder() {
        assert_eq!(archive_members(&s(&["public_html/x/a", "public_html/y/b"])), ("public_html".to_owned(), s(&["x/a", "y/b"])));
        assert_eq!(archive_members(&s(&["logs/a.log", "public_html/b"])), (String::new(), s(&["logs/a.log", "public_html/b"])));
    }

    #[test]
    fn top_level_item_and_base_dir() {
        assert_eq!(archive_members(&s(&["public_html"])), (String::new(), s(&["public_html"])));
        assert_eq!(archive_members(&s(&[""])), (String::new(), s(&["."])));
    }

    #[test]
    fn dash_names_stay_anchored() {
        assert_eq!(archive_members(&s(&["public_html/-x"])), ("public_html".to_owned(), s(&["./-x"])));
    }
}

#[cfg(test)]
mod extract_listing_tests {
    use super::{extract_staged, ArchiveRunner};

    /// A staging folder is removed on every path out (an error
    /// return or a cancelled request drops it).
    /// The extracted size (from the listing) is capped, not
    /// only the staged archive.
    #[test]
    fn extracted_size_is_capped_from_the_listing() {
        let zipinfo = "Archive:  x.zip\nZip file size: 305460 bytes, number of entries: 1\n\
                       -rw-r--r--  3.0 unx 314572800 bx defN 26-Nov-20 10:00 zeros.bin\n\
                       1 file, 314572800 bytes uncompressed, 305460 bytes compressed:  99.9%\n";
        assert_eq!(super::zip_listing_total(zipinfo), 314_572_800);
        let no_summary = "-rw-r--r--  3.0 unx      100 tx defN 26-Nov-20 10:00 a\n\
                          -rw-r--r--  3.0 unx      200 tx defN 26-Nov-20 10:00 b\n";
        assert_eq!(super::zip_listing_total(no_summary), 300);
        let tar = "-rw-r--r-- u/u 1000 2026-11-20 10:00 a\ndrwxr-xr-x u/u 0 2026-11-20 10:00 d/\n-rw-r--r-- u/u 24 2026-11-20 10:00 d/b\n";
        assert_eq!(super::tar_listing_total(tar), 1024);
        assert!(super::check_extracted_size(314_572_800, Some(100 << 30)).is_ok());
        assert!(super::check_extracted_size(super::MAX_EXTRACTED_BYTES + 1, None).is_err());
        assert!(super::check_extracted_size(2 << 30, Some(2 << 30)).is_err(), "the free-space margin applies");
        assert!(super::home_free_bytes().is_some());
    }

    /// Deleting a home folder through the file manager is a
    /// 4xx with the helper's reason, not a 500.
    #[test]
    fn helper_refusals_are_client_errors() {
        let e = super::refusal_or_io(Some(64), "amira-rootfs: refused: /home/usr_a is a home folder");
        assert!(matches!(&e, crate::error::AppError::Validation(m) if m.contains("home folder")), "{e:?}");
        assert!(matches!(super::refusal_or_io(Some(1), "rm: cannot remove"), crate::error::AppError::Io(_)));
    }

    #[test]
    fn staging_folder_goes_when_dropped() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("amira-extract-test");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("archive"), b"partial").unwrap();
        let staging = super::ArchiveStaging { dir: dir.clone(), file: dir.join("archive").to_string_lossy().into_owned() };
        drop(staging);
        assert!(!dir.exists());
    }

    fn mode(p: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    /// Extracting into an EXISTING site folder must not
    /// change the mode of that folder
    /// nor of an existing subfolder the archive also contains. Real
    /// zip/unzip and tar, both merge paths (hard links and plain copy).
    #[tokio::test]
    async fn real_extract_into_existing_folders_keeps_their_modes() {
        use std::os::unix::fs::PermissionsExt;
        let set = |p: &std::path::Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        // The archive: a.txt, sub/b.txt (sub is 0700 in the archive), new/c.txt.
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::create_dir_all(src.join("new")).unwrap();
        std::fs::write(src.join("a.txt"), b"a").unwrap();
        std::fs::write(src.join("sub/b.txt"), b"b").unwrap();
        std::fs::write(src.join("new/c.txt"), b"c").unwrap();
        set(&src.join("sub"), 0o700);
        set(&src.join("new"), 0o755);
        for f in ["a.txt", "sub/b.txt", "new/c.txt"] {
            set(&src.join(f), 0o644);
        }
        let zip = dir.path().join("site.zip");
        let zipped = std::process::Command::new("zip").args(["-r", "-q", zip.to_str().unwrap(), "."]).current_dir(&src).status();
        let tgz = dir.path().join("site.tar.gz");
        assert!(std::process::Command::new("tar")
            .args(["-czf", tgz.to_str().unwrap(), "-C", src.to_str().unwrap(), "."])
            .status()
            .unwrap()
            .success());
        let mut cases = vec![(tgz.clone(), "site.tar.gz")];
        if zipped.is_ok_and(|s| s.success()) {
            cases.push((zip.clone(), "site.zip"));
        }
        for (archive, name) in cases {
            for hardlinks in [true, false] {
                // The destination: an existing 0775 site folder with an
                // existing 0755 `sub` holding a file of its own.
                let dest = dir.path().join(format!("dest-{name}-{hardlinks}"));
                std::fs::create_dir_all(dest.join("sub")).unwrap();
                std::fs::write(dest.join("sub/old.txt"), b"old").unwrap();
                set(&dest, 0o775);
                set(&dest.join("sub"), 0o755);
                if hardlinks {
                    extract_staged(archive.to_str().unwrap(), dest.to_str().unwrap(), &ArchiveRunner::Current, name)
                        .await
                        .unwrap_or_else(|e| panic!("{name}: {e:?}"));
                } else {
                    // The plain-copy fallback (another filesystem).
                    let unpack = dest.join(".amira-unpack-test");
                    std::fs::create_dir(&unpack).unwrap();
                    set(&unpack, 0o700);
                    let x = std::process::Command::new("tar")
                        .args(["-xzf", tgz.to_str().unwrap(), "-C", unpack.to_str().unwrap()])
                        .status()
                        .unwrap();
                    assert!(x.success());
                    super::merge_extracted(&ArchiveRunner::Current, unpack.to_str().unwrap(), dest.to_str().unwrap(), false)
                        .await
                        .unwrap();
                    std::fs::remove_dir_all(&unpack).unwrap();
                }
                assert_eq!(mode(&dest), 0o775, "{name}/{hardlinks}: destination mode kept");
                assert_eq!(mode(&dest.join("sub")), 0o755, "{name}/{hardlinks}: existing subfolder mode kept");
                assert_eq!(std::fs::read(dest.join("sub/old.txt")).unwrap(), b"old");
                assert_eq!(std::fs::read(dest.join("sub/b.txt")).unwrap(), b"b");
                assert_eq!(std::fs::read(dest.join("a.txt")).unwrap(), b"a");
                assert_eq!(std::fs::read(dest.join("new/c.txt")).unwrap(), b"c");
                // Another user (the web server) can still traverse and read.
                assert_eq!(mode(&dest.join("new")) & 0o005, 0o005, "{name}/{hardlinks}: new folder o+rx");
                assert_eq!(mode(&dest.join("a.txt")) & 0o004, 0o004, "{name}/{hardlinks}: file o+r");
                let left: Vec<_> = std::fs::read_dir(&dest)
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_name().to_string_lossy().starts_with(".amira-unpack"))
                    .collect();
                assert!(left.is_empty(), "no unpack folder left");
            }
        }
    }

    fn tgz_with_symlink(dir: &std::path::Path) -> String {
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", src.join("link")).unwrap();
        let out = dir.join("evil.tar.gz");
        let st = std::process::Command::new("tar")
            .args(["-czf", out.to_str().unwrap(), "-C", src.to_str().unwrap(), "link"])
            .status()
            .unwrap();
        assert!(st.success());
        out.to_string_lossy().into_owned()
    }

    #[tokio::test]
    async fn tar_symlinks_are_found_by_the_listing() {
        let dir = tempfile::tempdir().unwrap();
        let staged = tgz_with_symlink(dir.path());
        // Refused before any extraction (and so before any sudo).
        let err = extract_staged(&staged, "/home/usr_x/public_html", &ArchiveRunner::Current, "evil.tar.gz")
            .await
            .expect_err("symlink member must be refused");
        assert!(format!("{err:?}").contains("symlinks"), "{err:?}");
    }

    #[tokio::test]
    async fn unreadable_archives_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let bogus = dir.path().join("x.tar.gz");
        std::fs::write(&bogus, b"not a tarball").unwrap();
        let err = extract_staged(bogus.to_str().unwrap(), "/home/usr_x/public_html", &ArchiveRunner::Current, "x.tar.gz")
            .await
            .expect_err("bogus archive must be refused");
        assert!(format!("{err:?}").contains("could not be read"), "{err:?}");
        let bogus_zip = dir.path().join("x.zip");
        std::fs::write(&bogus_zip, b"not a zip").unwrap();
        assert!(extract_staged(bogus_zip.to_str().unwrap(), "/home/usr_x/public_html", &ArchiveRunner::Current, "x.zip")
            .await
            .is_err());
    }

    /// The staged copy is 0400 and readable only by the
    /// identity that extracts it; listing AND extraction must both run as
    /// that identity. Real .tar.gz and .zip archives, staged 0400 like the
    /// panel does, extract completely.
    #[tokio::test]
    async fn real_archives_staged_0400_list_and_extract_as_one_identity() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("sub dir")).unwrap();
        std::fs::write(src.join("index.html"), b"hello").unwrap();
        std::fs::write(src.join("sub dir/a b.txt"), b"x").unwrap();
        let tgz = dir.path().join("site.tar.gz");
        assert!(std::process::Command::new("tar")
            .args(["-czf", tgz.to_str().unwrap(), "-C", src.to_str().unwrap(), "."])
            .status()
            .unwrap()
            .success());
        let zip = dir.path().join("site.zip");
        let zipped = std::process::Command::new("zip")
            .args(["-r", "-q", zip.to_str().unwrap(), "."])
            .current_dir(&src)
            .status();
        for (archive, name) in [(tgz.clone(), "site.tar.gz"), (zip.clone(), "site.zip")] {
            if name.ends_with(".zip") && !zipped.as_ref().is_ok_and(|s| s.success()) {
                continue; // no zip binary on this machine
            }
            std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o400)).unwrap();
            let dest = dir.path().join(format!("out-{name}"));
            std::fs::create_dir(&dest).unwrap();
            extract_staged(archive.to_str().unwrap(), dest.to_str().unwrap(), &ArchiveRunner::Current, name)
                .await
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(std::fs::read(dest.join("index.html")).unwrap(), b"hello", "{name}");
            assert_eq!(std::fs::read(dest.join("sub dir/a b.txt")).unwrap(), b"x", "{name}");
        }
    }

    /// The real zip and tar binaries accept the
    /// commands create_archive builds (members starting with "-" included),
    /// and the archives they write extract back.
    #[tokio::test]
    async fn real_zip_and_tar_accept_the_create_command() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("w");
        std::fs::create_dir_all(work.join("-dash")).unwrap();
        std::fs::create_dir_all(work.join("dir")).unwrap();
        std::fs::write(work.join("dir/f.txt"), b"f").unwrap();
        std::fs::write(work.join("-dash/g.txt"), b"g").unwrap();
        let (_, members) = super::archive_members(&["dir".to_owned(), "-dash".to_owned()]);
        for (format, name) in [("zip", "out.zip"), ("tar.gz", "out.tar.gz")] {
            let dest = dir.path().join(name).to_string_lossy().into_owned();
            let (_, mut args) = super::archive_command(format, &dest).unwrap();
            args.extend(members.iter().map(String::as_str));
            let out = std::process::Command::new(args[0]).args(&args[1..]).current_dir(&work).output().unwrap();
            assert!(out.status.success(), "{format}: {}", String::from_utf8_lossy(&out.stderr));
            let back = dir.path().join(format!("back-{format}"));
            std::fs::create_dir(&back).unwrap();
            extract_staged(&dest, back.to_str().unwrap(), &ArchiveRunner::Current, name).await.unwrap();
            assert_eq!(std::fs::read(back.join("dir/f.txt")).unwrap(), b"f");
            assert_eq!(std::fs::read(back.join("-dash/g.txt")).unwrap(), b"g");
        }
    }

    #[test]
    fn listings_with_traversal_are_refused() {
        use super::{check_tar_listing, check_zip_listing};
        assert!(check_tar_listing("-rw-r--r-- u/g 5 2026-11-19 10:00 ./index.html\n").is_ok());
        assert!(check_tar_listing("-rw-r--r-- u/g 5 2026-11-19 10:00 ../x\n").is_err());
        assert!(check_tar_listing("-rw-r--r-- u/g 5 2026-11-19 10:00 /etc/x\n").is_err());
        assert!(check_tar_listing("lrwxrwxrwx u/g 0 2026-11-19 10:00 l -> /etc\n").is_err());
        assert!(check_zip_listing("", "a/../../x\n").is_err());
        assert!(check_zip_listing("lrwxrwxrwx  3.0 unx 5 tx stor 25-Nov-19 10:00 l\n", "l\n").is_err());
        assert!(check_zip_listing("-rw-r--r--  3.0 unx 5 tx stor 25-Nov-19 10:00 a/b c.txt\n", "a/b c.txt\n").is_ok());
        // Members without file-type bits list as `?rw-------`: still checked.
        assert!(check_zip_listing("?rw-------  2.0 unx 1 b- stor 80-Jan-01 00:00 ../evil.txt\n", "../evil.txt\n").is_err());
        assert!(check_zip_listing("", "/abs.txt\n").is_err());
        assert!(check_zip_listing("", "..\\\\win.txt\n").is_err());
    }

    /// Writes a zip with a `..` member and an absolute member whose entries
    /// carry no file-type bits (`?rw-------`), as Python's zipfile does.
    fn zip_without_type_bits(path: &std::path::Path, names: &[&str]) {
        // Minimal stored zip, built by hand so the test needs no extra crate.
        let mut out = Vec::new();
        let mut central = Vec::new();
        for name in names {
            let data = b"x";
            let crc = crc32(data);
            let offset = out.len() as u32;
            let n = name.as_bytes();
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]);
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&(n.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(n);
            out.extend_from_slice(data);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            // made by: Unix (3), version 2.0
            central.extend_from_slice(&[20, 3, 20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]);
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&1u32.to_le_bytes());
            central.extend_from_slice(&1u32.to_le_bytes());
            central.extend_from_slice(&(n.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
            // external attributes: mode 0600, no S_IFMT bits
            central.extend_from_slice(&(0o600u32 << 16).to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(n);
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(names.len() as u16).to_le_bytes());
        out.extend_from_slice(&(names.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        std::fs::write(path, out).unwrap();
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 == 1 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
            }
        }
        !crc
    }

    fn have(bin: &str) -> bool {
        std::process::Command::new(bin).arg("-h").output().is_ok()
    }

    /// Real unzip, entries without type bits. `..` and
    /// absolute members are refused before anything is extracted.
    #[tokio::test]
    async fn real_unzip_untyped_traversal_members_are_refused_up_front() {
        if !have("unzip") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        for evil in ["../evil.txt", "/abs.txt", "ok/../../evil.txt"] {
            let zip = dir.path().join("t.zip");
            zip_without_type_bits(&zip, &["fine.txt", evil]);
            let listing = std::process::Command::new("unzip").args(["-Z", zip.to_str().unwrap()]).output().unwrap();
            assert!(String::from_utf8_lossy(&listing.stdout).contains('?'), "fixture has no type bits");
            let dest = dir.path().join("dest");
            std::fs::create_dir_all(&dest).unwrap();
            let err = extract_staged(zip.to_str().unwrap(), dest.to_str().unwrap(), &ArchiveRunner::Current, "t.zip")
                .await
                .expect_err(evil);
            assert!(format!("{err:?}").contains("traversal"), "{evil}: {err:?}");
            assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0, "{evil}: nothing extracted");
        }
    }

    /// A zip that unzip only partly extracts (bad CRC on
    /// the second member) leaves nothing behind and does not touch existing
    /// files in the destination.
    #[tokio::test]
    async fn real_unzip_failure_leaves_nothing_extracted() {
        if !have("unzip") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let zip = dir.path().join("t.zip");
        zip_without_type_bits(&zip, &["a.txt", "b.txt"]);
        // Corrupt the data byte of the second member ("x" -> "y"): CRC error.
        let mut bytes = std::fs::read(&zip).unwrap();
        // The local header (name, then data) comes before the central directory.
        let second = bytes.windows(5).position(|w| w == b"b.txt").unwrap() + 5;
        bytes[second] = b'y';
        std::fs::write(&zip, bytes).unwrap();
        let dest = dir.path().join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("a.txt"), b"keep").unwrap();
        let err = extract_staged(zip.to_str().unwrap(), dest.to_str().unwrap(), &ArchiveRunner::Current, "t.zip")
            .await
            .expect_err("a damaged archive must fail");
        assert!(format!("{err:?}").contains("nothing was extracted"), "{err:?}");
        let left: Vec<_> = std::fs::read_dir(&dest).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, vec![std::ffi::OsString::from("a.txt")]);
        assert_eq!(std::fs::read(dest.join("a.txt")).unwrap(), b"keep");
    }

    /// Real zip with the create command stores a symlink
    /// to an unreadable or foreign file AS a link (no content, no exit 18).
    #[tokio::test]
    async fn real_zip_stores_links_as_links() {
        if !have("zip") || !have("unzip") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("w");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(work.join("f.txt"), b"f").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", work.join("pw")).unwrap();
        // Root-only on every Linux; as root (CI in a container) it is readable,
        // which the -y assertion below covers anyway.
        std::os::unix::fs::symlink("/etc/shadow", work.join("sh")).unwrap();
        let dest = dir.path().join("out.zip").to_string_lossy().into_owned();
        let (_, mut args) = super::archive_command("zip", &dest).unwrap();
        args.extend(["f.txt", "pw", "sh"]);
        let out = std::process::Command::new(args[0]).args(&args[1..]).current_dir(&work).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let listing = std::process::Command::new("unzip").args(["-Z", &dest]).output().unwrap();
        let listing = String::from_utf8_lossy(&listing.stdout);
        assert!(listing.lines().any(|l| l.starts_with('l') && l.ends_with(" pw")), "{listing}");
        assert!(listing.lines().any(|l| l.starts_with('l') && l.ends_with(" sh")), "{listing}");
        // The panel then refuses to extract it (symlink members).
        let back = dir.path().join("back");
        std::fs::create_dir(&back).unwrap();
        assert!(extract_staged(&dest, back.to_str().unwrap(), &ArchiveRunner::Current, "out.zip").await.is_err());
    }
}
