//! Enhanced ClamAV scanner service with database history, quarantine
//! management, and scan scheduling.
//!
//! Builds on the basic `clamav` service by persisting scan results in the
//! `virus_scans` table, moving infected files to a quarantine directory, and
//! supporting scheduled scan definitions.  All system commands use argument
//! arrays (never shell strings) to prevent injection.

use std::time::{Duration, Instant};

use chrono::Utc;
use sqlx::PgPool;
use tokio::process::Command;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::security::{
    EnhancedScanRequest, QuarantinedFile, ScanHistoryQuery, ScanHistoryResponse, ScanSchedule,
    ScanScheduleRequest, VirusScan,
};

/// Maximum characters retained from scan output.
const MAX_OUTPUT_CHARS: usize = 10_000;

/// Maximum file size ClamAV will inspect.
const MAX_FILESIZE: &str = "50M";

/// Maximum cumulative scan data size.
const MAX_SCANSIZE: &str = "500M";

/// Default scan timeout in seconds.
const DEFAULT_TIMEOUT_SECS: u64 = 600;

/// Characters forbidden in file paths (shell metacharacters).
const FORBIDDEN_CHARS: &[char] = &[
    ';', '|', '&', '$', '`', '(', ')', '{', '}', '<', '>', '!', '~', '*', '?', '[', ']', '\'', '"',
    '\\', '\n', '\r',
];

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Validate that a scan path is safe: starts with `/home/`, no traversal,
/// no null bytes, no shell metacharacters.
fn validate_scan_path(path: &str) -> Result<(), AppError> {
    if path.is_empty() {
        return Err(AppError::Validation("scan path cannot be empty".into()));
    }
    if !path.starts_with("/home/") {
        return Err(AppError::Validation(
            "scan path must be under /home/".into(),
        ));
    }
    if path.contains('\0') {
        return Err(AppError::Validation("scan path contains null bytes".into()));
    }
    if path.contains("..") {
        return Err(AppError::Validation(
            "scan path must not contain '..' (path traversal not allowed)".into(),
        ));
    }
    if path.contains(FORBIDDEN_CHARS) {
        return Err(AppError::Validation(
            "scan path contains forbidden characters".into(),
        ));
    }
    Ok(())
}

/// Validate that a quarantine directory path is safe.
fn validate_quarantine_dir(dir: &str) -> Result<(), AppError> {
    if dir.is_empty() {
        return Err(AppError::Validation(
            "quarantine directory cannot be empty".into(),
        ));
    }
    if dir.contains('\0') || dir.contains("..") || dir.contains(FORBIDDEN_CHARS) {
        return Err(AppError::Validation(
            "quarantine directory contains invalid characters".into(),
        ));
    }
    Ok(())
}

/// Validate scan frequency string.
fn validate_frequency(freq: &str) -> Result<(), AppError> {
    match freq {
        "daily" | "weekly" | "monthly" => Ok(()),
        _ => Err(AppError::Validation(
            "frequency must be 'daily', 'weekly', or 'monthly'".into(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

/// Parse infected file lines from clamscan output.
///
/// Each infected line ends with " FOUND" and has the format:
/// `/path/to/file: ThreatName FOUND`
pub fn parse_infected_files(output: &str) -> Vec<(String, String)> {
    let mut results = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.ends_with("FOUND") {
            // Format: /path/to/file: ThreatName FOUND
            // The file name may itself contain ": "; the threat name never
            // does, so split on the last one.
            if let Some((path_part, rest)) = trimmed.rsplit_once(": ") {
                let threat = rest.trim_end_matches(" FOUND").trim().to_owned();
                results.push((path_part.to_owned(), threat));
            }
        }
    }
    results
}

/// `scan_type` as the request gives it: one of [`SCAN_TYPES`] or a 422.
pub fn validate_scan_type(scan_type: &str) -> Result<(), AppError> {
    if SCAN_TYPES.contains(&scan_type) {
        Ok(())
    } else {
        Err(AppError::Validation(format!("scan_type must be one of: {}", SCAN_TYPES.join(", "))))
    }
}

#[cfg(test)]
mod scan_type_tests {
    #[test]
    fn unknown_scan_types_are_a_validation_error() {
        assert!(super::validate_scan_type("manual").is_ok());
        assert!(matches!(super::validate_scan_type("full"), Err(crate::error::AppError::Validation(_))));
    }
}

/// Cap output to approximately `MAX_OUTPUT_CHARS` characters.
///
/// Uses `char_indices()` to find a safe UTF-8 boundary instead of byte slicing,
/// which would panic on multi-byte character boundaries.
fn cap_output(output: &str) -> String {
    if output.chars().count() > MAX_OUTPUT_CHARS {
        let byte_end = output
            .char_indices()
            .nth(MAX_OUTPUT_CHARS)
            .map_or(output.len(), |(idx, _)| idx);
        let mut truncated = output[..byte_end].to_owned();
        truncated.push_str("\n... [output truncated]");
        truncated
    } else {
        output.to_owned()
    }
}

// ---------------------------------------------------------------------------
// Public API -- scanning
// ---------------------------------------------------------------------------

/// The scan types `virus_scans.scan_type` accepts (its CHECK constraint).
pub const SCAN_TYPES: &[&str] = &["manual", "scheduled", "upload"];

/// Validate a scan request and record it as `running` (the route answers
/// with it at once and runs [`execute_scan`] in the background).
pub async fn create_scan(
    db: &PgPool,
    req: &EnhancedScanRequest,
    quarantine_dir: &str,
    initiated_by: Option<Uuid>,
) -> Result<VirusScan, AppError> {
    validate_scan_path(&req.path)?;
    // An unknown type is refused here, not by the column's CHECK constraint (a 500).
    validate_scan_type(&req.scan_type)?;
    if req.quarantine {
        validate_quarantine_dir(quarantine_dir)?;
    }
    let scan = sqlx::query_as::<_, VirusScan>(
        r#"
        INSERT INTO virus_scans (account_id, scan_type, scan_path, status, scanned_files,
                                 infected_files, quarantined_files, started_at)
        VALUES ($1, $2, $3, 'running', 0, 0, 0, $4)
        RETURNING *
        "#,
    )
    .bind(initiated_by)
    .bind(&req.scan_type)
    .bind(&req.path)
    .bind(Utc::now())
    .fetch_one(db)
    .await?;
    Ok(scan)
}

/// One scan by id (the page polls it while it runs).
pub async fn get_scan(db: &PgPool, id: i64) -> Result<VirusScan, AppError> {
    sqlx::query_as::<_, VirusScan>("SELECT * FROM virus_scans WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// Start an enhanced ClamAV scan and wait for it (schedules, MCP, AI
/// assistant): [`create_scan`] then [`execute_scan`].
///
/// 1. Inserts a `virus_scans` record with status `running`.
/// 2. Runs `sudo clamscan -r -i` with size limits and a timeout.
/// 3. Parses output for infected files.
/// 4. If `quarantine` is requested, moves each infected file to the
///    quarantine directory and records it in `quarantined_files`.
/// 5. Updates the scan record with final counts and status.
pub async fn start_scan(
    db: &PgPool,
    clamscan_path: &str,
    req: &EnhancedScanRequest,
    quarantine_dir: &str,
    initiated_by: Option<Uuid>,
) -> Result<VirusScan, AppError> {
    let scan = create_scan(db, req, quarantine_dir, initiated_by).await?;
    execute_scan(db, clamscan_path, &scan, req.quarantine, quarantine_dir, initiated_by).await
}

/// Run clamscan for a scan recorded by [`create_scan`] and record the
/// outcome. The row always leaves the `running` state.
pub async fn execute_scan(
    db: &PgPool,
    clamscan_path: &str,
    scan: &VirusScan,
    quarantine: bool,
    quarantine_dir: &str,
    initiated_by: Option<Uuid>,
) -> Result<VirusScan, AppError> {
    let result = execute_scan_inner(
        db,
        clamscan_path,
        scan.id,
        &scan.scan_path,
        quarantine,
        quarantine_dir,
        initiated_by,
    )
    .await;
    if let Err(e) = &result {
        let _ = sqlx::query(
            "UPDATE virus_scans SET status = 'failed', output = $2, completed_at = NOW() \
             WHERE id = $1 AND status = 'running'",
        )
        .bind(scan.id)
        .bind(format!("Scan failed: {e}"))
        .execute(db)
        .await;
    }
    result
}

async fn execute_scan_inner(
    db: &PgPool,
    clamscan_path: &str,
    scan_id: i64,
    scan_path: &str,
    quarantine: bool,
    quarantine_dir: &str,
    initiated_by: Option<Uuid>,
) -> Result<VirusScan, AppError> {
    let timer = Instant::now();

    // Execute clamscan.
    let result = tokio::time::timeout(
        Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        crate::sudo::Sudo::new()
            .arg(clamscan_path)
            .arg("-r")
            .arg("--no-summary")
            .arg("-i")
            .arg(format!("--max-filesize={MAX_FILESIZE}"))
            .arg(format!("--max-scansize={MAX_SCANSIZE}"))
            .arg(scan_path)
            .kill_on_drop(true)
            .output(),
    )
    .await;

    // Run clamscan without --no-summary to get the "Scanned files:" count.
    let (status, stdout, infected_count, scanned_count) = match result {
        Ok(Ok(output)) => {
            let exit_code = output.status.code().unwrap_or(2);
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();

            // Parse scanned file count from clamscan output lines.
            // With -i flag, only infected lines appear in detail, but we can
            // count total lines as a proxy for output lines.  For accurate
            // scanned count, we parse the "-i" output which only shows infected
            // files — the actual scanned count is best obtained by running a
            // second pass or counting output lines.  Since we use -i (infected
            // only), fall back to counting non-empty non-infected output lines.
            let line_count = stdout.lines().filter(|l| !l.trim().is_empty()).count() as i32;

            match exit_code {
                0 => ("completed".to_owned(), stdout, 0i32, line_count.max(0)),
                1 => {
                    // clamscan prints file names raw: a name with a newline
                    // in it fakes a second "<path>: <threat> FOUND" line for
                    // ANY file (another account's index.php), which then got
                    // quarantined and reported. Every reported path is
                    // scanned again on its own; only lines that hold up
                    // stay, and the stored output is rebuilt from them.
                    let infected = confirm_infected(clamscan_path, parse_infected_files(&stdout)).await;
                    let count = infected.len() as i32;
                    let clean: String = infected.iter().map(|(p, t)| format!("{p}: {t} FOUND\n")).collect();
                    ("completed".to_owned(), clean, count, line_count.max(0))
                }
                _ => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    let msg = format!("clamscan error (exit {exit_code}): {stderr}");
                    ("failed".to_owned(), msg, 0i32, 0i32)
                }
            }
        }
        Ok(Err(e)) => {
            let msg = format!("failed to execute clamscan: {e}");
            ("failed".to_owned(), msg, 0i32, 0i32)
        }
        Err(_) => {
            let msg = format!("clamscan timed out after {DEFAULT_TIMEOUT_SECS}s");
            ("failed".to_owned(), msg, 0i32, 0i32)
        }
    };

    // Quarantine infected files if requested.
    let mut quarantined_count: i32 = 0;
    if quarantine && infected_count > 0 && status == "completed" {
        let infected_files = parse_infected_files(&stdout);
        for (path, threat) in &infected_files {
            match quarantine_file(quarantine_dir, path, threat, scan_id, initiated_by, db).await {
                Ok(_) => quarantined_count += 1,
                Err(e) => {
                    tracing::warn!(
                        path = path,
                        error = %e,
                        "failed to quarantine infected file"
                    );
                }
            }
        }
    }

    let elapsed = timer.elapsed().as_secs() as i32;
    let capped = cap_output(&stdout);

    // Update scan record with results.
    let updated = sqlx::query_as::<_, VirusScan>(
        r#"
        UPDATE virus_scans
        SET status = $1, scanned_files = $2, infected_files = $3,
            quarantined_files = $4, output = $5, completed_at = NOW(),
            duration_secs = $6
        WHERE id = $7
        RETURNING *
        "#,
    )
    .bind(&status)
    .bind(scanned_count)
    .bind(infected_count)
    .bind(quarantined_count)
    .bind(&capped)
    .bind(elapsed)
    .bind(scan_id)
    .fetch_one(db)
    .await?;

    Ok(updated)
}

/// Keep only the reported infections that a scan of that one file confirms
/// (same path, plain path without control characters). See the caller.
async fn confirm_infected(clamscan_path: &str, reported: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut confirmed = Vec::new();
    for (path, _) in reported {
        if !path.starts_with('/') || path.chars().any(char::is_control) || confirmed.iter().any(|(p, _)| p == &path) {
            continue;
        }
        let out = tokio::time::timeout(
            Duration::from_secs(120),
            crate::sudo::Sudo::new()
                .arg(clamscan_path)
                .arg("-r")
                .arg("--no-summary")
                .arg("-i")
                .arg(format!("--max-filesize={MAX_FILESIZE}"))
                .arg(format!("--max-scansize={MAX_SCANSIZE}"))
                .arg(&path)
                .kill_on_drop(true)
                .output(),
        )
        .await;
        let Ok(Ok(out)) = out else { continue };
        if out.status.code() != Some(1) {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(threat) = single_confirmation(&text, &path) {
            confirmed.push((path, threat));
        } else {
            tracing::warn!(path = %path, "clamscan line not confirmed by a single-file scan; ignored (crafted file name?)");
        }
    }
    confirmed
}

/// The threat of a single-file rescan when its output is exactly one
/// infected line for `path`.
fn single_confirmation(output: &str, path: &str) -> Option<String> {
    let lines: Vec<&str> = output.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() != 1 {
        return None;
    }
    match parse_infected_files(lines[0]).as_slice() {
        [(p, t)] if p == path => Some(t.clone()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Public API -- quarantine
// ---------------------------------------------------------------------------

/// Move an infected file to the quarantine directory and record it in the
/// database.
///
/// The file is renamed to its SHA-256 hash inside the quarantine directory.
/// Uses `sudo mv` to handle files owned by other users.
pub async fn quarantine_file(
    quarantine_dir: &str,
    original_path: &str,
    threat_name: &str,
    scan_id: i64,
    account_id: Option<Uuid>,
    db: &PgPool,
) -> Result<QuarantinedFile, AppError> {
    // Only files in a site user's home are quarantined, and everything that
    // touches the original path runs AS that user: the scanner output is
    // parsed text (a file name may contain a newline and look like a second
    // "<path>: <threat> FOUND" line), and root never runs mv/stat/sha256sum
    // on a path in the tenant's tree.
    if original_path.chars().any(char::is_control)
        || original_path.split('/').any(|c| c == ".." || c == ".")
    {
        return Err(AppError::Validation(format!("refusing to quarantine {original_path:?}: unsafe path")));
    }
    let tenant = crate::services::files::tenant_for_path(original_path).ok_or_else(|| {
        AppError::Validation(format!("refusing to quarantine {original_path}: not inside a site user's home"))
    })?;
    let as_tenant = |args: Vec<String>| {
        let tenant = tenant.clone();
        async move {
            crate::sudo::Sudo::new()
                .args(["--non-interactive", "-u", tenant.as_str(), "--"])
                .args(&args)
                .output()
                .await
                .map_err(|e| AppError::SystemCommand(format!("{}: {e}", args[0])))
        }
    };
    let plain = as_tenant(vec![
        "test".into(), "-f".into(), original_path.into(), "-a".into(), "!".into(), "-L".into(), original_path.into(),
    ])
    .await?;
    if !plain.status.success() {
        return Err(AppError::Validation(format!(
            "refusing to quarantine {original_path}: not a regular file of {tenant}"
        )));
    }

    // Compute SHA-256 hash of the file (as the tenant).
    let hash_output = as_tenant(vec!["sha256sum".into(), "--".into(), original_path.into()]).await?;
    let file_hash = if hash_output.status.success() {
        let out = String::from_utf8_lossy(&hash_output.stdout);
        out.split_whitespace()
            .next()
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or("unknown")
            .to_owned()
    } else {
        "unknown".to_owned()
    };
    let file_hash = if file_hash == "unknown" {
        // Fallback name from scan_id and timestamp.
        format!("nohash_{scan_id}_{}", Utc::now().timestamp())
    } else {
        file_hash
    };
    // One store entry per quarantined file, named for its account: the same
    // malware in two accounts never shares `<store>/<hash>`, so a restore or
    // delete of one row acts on that account's copy only.
    let quarantine_path = format!(
        "{}/{tenant}-{file_hash}-{}",
        quarantine_dir.trim_end_matches('/'),
        &Uuid::new_v4().simple().to_string()[..12]
    );

    // Capture size *and* mode/owner before moving (as the tenant; `stat`
    // without -L reports the entry itself): the file is about to be
    // chmod 000'd, and without the original mode a later restore puts back
    // an unreadable file.
    let stat_output = as_tenant(vec![
        "stat".into(), "-c".into(), "%s %a %u %g".into(), "--".into(), original_path.into(),
    ])
    .await
    .ok();

    let stat_fields: Vec<String> = stat_output
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let file_size: Option<i64> = stat_fields.first().and_then(|v| v.parse().ok());
    let original_mode: Option<String> = stat_fields.get(1).cloned();
    let original_uid: Option<i32> = stat_fields.get(2).and_then(|v| v.parse().ok());
    let original_gid: Option<i32> = stat_fields.get(3).and_then(|v| v.parse().ok());

    // Step 1, as the tenant: into their own staging folder.
    let staging = format!("/home/{tenant}/.amira-quarantine");
    let staged = format!("{staging}/scan-{}", Uuid::new_v4().simple());
    let _ = as_tenant(vec!["mkdir".into(), "-p".into(), "--".into(), staging.clone()]).await?;
    let _ = as_tenant(vec!["chmod".into(), "700".into(), "--".into(), staging.clone()]).await;
    let mv_output = as_tenant(vec![
        "mv".into(), "-T".into(), "--".into(), original_path.into(), staged.clone(),
    ])
    .await?;
    if !mv_output.status.success() {
        let stderr = String::from_utf8_lossy(&mv_output.stderr);
        return Err(AppError::SystemCommand(format!("mv to quarantine failed: {stderr}")));
    }

    // Step 2, as root: the staged entry into the root-only store, then make
    // sure what arrived is a regular file (the staging folder is the site
    // user's own).
    prepare_store(quarantine_dir).await?;
    let root_mv = crate::sudo::Sudo::new()
        .args(["mv", "--", staged.as_str(), quarantine_path.as_str()])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to quarantine file: {e}")))?;
    if !root_mv.status.success() {
        let stderr = String::from_utf8_lossy(&root_mv.stderr);
        return Err(AppError::SystemCommand(format!(
            "the file is in {staged} but could not be moved into the quarantine: {stderr}"
        )));
    }
    if is_plain_store_file(&quarantine_path) != Some(true) {
        let _ = crate::sudo::Sudo::new().args(["rm", "-rf", "--", quarantine_path.as_str()]).output().await;
        return Err(AppError::Validation(format!(
            "{original_path} was replaced by a link or folder (or could not be checked) while it was being quarantined; it was removed"
        )));
    }

    // Remove all permissions from the quarantined file. A failure leaves the
    // malware readable in the store: logged loudly (the row is still
    // written, the file is out of the site either way).
    if let Err(e) = lock_store_entry(&quarantine_path).await {
        tracing::error!(path = %quarantine_path, error = %e, "could not lock the quarantined file");
    }

    // The row belongs to the file's owner (the account of this site user),
    // not to whoever started the scan (that is on the scan row): the owner
    // sees and restores it in their own list.
    let owner_account: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM accounts WHERE system_username = $1")
            .bind(&tenant)
            .fetch_optional(db)
            .await?;
    let account_id = owner_account.or(account_id);

    // Insert quarantine record.
    let record = sqlx::query_as::<_, QuarantinedFile>(
        r#"
        INSERT INTO quarantined_files
            (scan_id, account_id, original_path, quarantine_path, threat_name,
             file_size, file_hash, status, quarantined_at,
             original_mode, original_uid, original_gid)
        VALUES ($1, $2, $3, $4, $5, $6, $7, 'quarantined', NOW(), $8, $9, $10)
        RETURNING *
        "#,
    )
    .bind(scan_id)
    .bind(account_id)
    .bind(original_path)
    .bind(&quarantine_path)
    .bind(threat_name)
    .bind(file_size)
    .bind(&file_hash)
    .bind(&original_mode)
    .bind(original_uid)
    .bind(original_gid)
    .fetch_one(db)
    .await?;

    Ok(record)
}

/// Split an absolute path into `(parent, file name)`.
fn split_parent(path: &str) -> Option<(&str, &str)> {
    let idx = path.rfind('/')?;
    let (parent, name) = path.split_at(idx);
    let name = &name[1..];
    if parent.is_empty() || name.is_empty() || name == "." || name == ".." {
        return None;
    }
    Some((parent, name))
}

/// Validate that a quarantined file's original location is still a real
/// directory inside a hosting account's home, with no symlinked component:
/// the canonical path must equal the literal one.
fn quarantine_restore_target(original_path: &str, canonical_parent: &str) -> Result<String, AppError> {
    let (parent, _name) = split_parent(original_path)
        .ok_or_else(|| AppError::BadRequest("original path is not a restorable file".to_owned()))?;

    if canonical_parent != parent {
        return Err(AppError::BadRequest(format!(
            "refusing to restore: {parent} resolves to {canonical_parent} (symlinked component)"
        )));
    }

    let tenant = crate::services::files::tenant_for_path(canonical_parent).ok_or_else(|| {
        AppError::BadRequest(
            "refusing to restore outside a hosting account home directory".to_owned(),
        )
    })?;
    if !tenant.starts_with("usr_") {
        return Err(AppError::BadRequest(
            "refusing to restore outside a hosting account home directory".to_owned(),
        ));
    }
    Ok(tenant)
}

/// Create the root-owned quarantine store if needed and keep it `0711`:
/// the panel still `lstat`s an entry it knows the name of
/// ([`is_plain_store_file`]), but nobody can list what is in it.
pub(crate) async fn prepare_store(quarantine_dir: &str) -> Result<(), AppError> {
    for args in [["mkdir", "-p", "--", quarantine_dir], ["chmod", "711", "--", quarantine_dir]] {
        let out = crate::sudo::Sudo::new()
            .args(args)
            .output()
            .await
            .map_err(|e| AppError::SystemCommand(format!("{} {quarantine_dir}: {e}", args[0])))?;
        if !out.status.success() {
            return Err(AppError::SystemCommand(format!(
                "{} {quarantine_dir} failed: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
    }
    Ok(())
}

/// `chmod 000` an entry of the store, after [`is_plain_store_file`] said it
/// is a regular file (chmod follows links). A failure is an error: the
/// quarantined malware would stay readable.
pub(crate) async fn lock_store_entry(path: &str) -> Result<(), AppError> {
    let out = crate::sudo::Sudo::new()
        .args(["chmod", "000", "--", path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("chmod 000 {path}: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(AppError::SystemCommand(format!(
            "chmod 000 {path} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Whether a path in the root-owned quarantine store is a regular file (not a
/// symlink, folder or anything else). The store is world-traversable, so the
/// panel can `lstat` it without sudo. `None` when it cannot be inspected.
pub(crate) fn is_plain_store_file(path: &str) -> Option<bool> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| m.file_type().is_file())
}

/// Stream the quarantined copy back into the tenant's tree as the tenant.
///
/// The quarantine directory is root-owned, so the bytes are read with `sudo
/// cat` and piped into `sudo -u <tenant> tee` — the write itself is subject to
/// the tenant's own permissions, which is what makes it symlink-safe. Landing
/// on a temp name first keeps a failed restore from leaving a truncated file.
async fn restore_as_tenant(
    record: &QuarantinedFile,
    tenant: &str,
    original_mode: Option<&str>,
) -> Result<(), AppError> {
    use std::process::Stdio;

    let (parent, _) = split_parent(&record.original_path)
        .ok_or_else(|| AppError::BadRequest("original path is not a restorable file".to_owned()))?;
    let temp_path = format!("{parent}/.amira-restore-{}.tmp", Uuid::new_v4().simple());

    // Root never reads through a link: a quarantine entry is either in
    // the root-owned store (it must be a regular file there), or, when
    // the root move failed, still in the tenant's own staging folder (read as
    // the tenant then, with the tenant's own permissions).
    let in_tenant_tree = record.quarantine_path.starts_with(&format!("/home/{tenant}/"));
    if !in_tenant_tree {
        match std::fs::symlink_metadata(&record.quarantine_path) {
            Ok(meta) if meta.file_type().is_file() => {}
            Ok(_) => {
                return Err(AppError::BadRequest(
                    "refusing to restore: the quarantined entry is not a regular file (a link or folder was quarantined)".to_owned(),
                ));
            }
            Err(e) => {
                return Err(AppError::Io(format!(
                    "cannot inspect the quarantined file {}: {e}",
                    record.quarantine_path
                )));
            }
        }
    }
    let reader_args: Vec<&str> = if in_tenant_tree {
        vec!["--non-interactive", "-u", tenant, "--", "timeout", "30", "head", "-c", "268435456", "--", &record.quarantine_path]
    } else {
        vec!["cat", "--", &record.quarantine_path]
    };

    let result = async {
        let mut source = crate::sudo::Sudo::new()
            .args(&reader_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| AppError::SystemCommand(format!("failed to read quarantine: {e}")))?;
        let mut sink = crate::sudo::Sudo::new()
            .args(["--non-interactive", "-u", tenant, "--", "tee", "--", &temp_path])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AppError::SystemCommand(format!("failed to restore file: {e}")))?;

        let mut reader = source
            .stdout
            .take()
            .ok_or_else(|| AppError::SystemCommand("quarantine reader unavailable".to_owned()))?;
        let mut writer = sink
            .stdin
            .take()
            .ok_or_else(|| AppError::SystemCommand("restore writer unavailable".to_owned()))?;
        let copied = tokio::io::copy(&mut reader, &mut writer).await;
        drop(writer);

        let sink_out = sink
            .wait_with_output()
            .await
            .map_err(|e| AppError::SystemCommand(format!("restore write failed: {e}")))?;
        let source_status = source
            .wait()
            .await
            .map_err(|e| AppError::SystemCommand(format!("quarantine read failed: {e}")))?;
        copied.map_err(|e| AppError::SystemCommand(format!("restore copy failed: {e}")))?;
        if !source_status.success() {
            return Err(AppError::SystemCommand(
                "failed to read the quarantined file".to_owned(),
            ));
        }
        if !sink_out.status.success() {
            return Err(AppError::SystemCommand(format!(
                "failed to write into {parent}: {}",
                String::from_utf8_lossy(&sink_out.stderr).trim()
            )));
        }

        // Reapply the mode recorded at quarantine time (the quarantined copy
        // is 000). Older rows predate that column — 0644 is the safe default.
        let mode = original_mode.filter(|m| m.chars().all(|c| c.is_ascii_digit()) && m.len() <= 4);
        crate::services::system_user::run_as_user(
            tenant,
            &["chmod", mode.unwrap_or("644"), "--", &temp_path],
        )
        .await?;

        crate::services::system_user::run_as_user(
            tenant,
            &["mv", "-f", "--", &temp_path, &record.original_path],
        )
        .await
    }
    .await;

    if result.is_err() {
        let _ =
            crate::services::system_user::run_as_user(tenant, &["rm", "-f", "--", &temp_path]).await;
    }
    result
}

/// Restore a quarantined file back to its original location.
///
/// The file is streamed back *as the owning hosting user* and its recorded
/// mode/owner reapplied, so a restored file is usable again and no root write
/// ever traverses a tenant-controlled path.
///
/// Updates the database record with the admin who approved the restore.
pub async fn restore_quarantined(db: &PgPool, id: i64, admin_id: Uuid) -> Result<(), AppError> {
    let record =
        sqlx::query_as::<_, QuarantinedFile>("SELECT * FROM quarantined_files WHERE id = $1")
            .bind(id)
            .fetch_optional(db)
            .await?
            .ok_or_else(|| AppError::BadRequest(format!("quarantined file {id} not found")))?;

    if record.status != "quarantined" {
        return Err(AppError::BadRequest(format!(
            "file is not quarantined (status: {})",
            record.status
        )));
    }

    // `original_mode`/`original_uid`/`original_gid` were added after the model
    // struct was written; read them directly rather than widening the row type.
    let (original_mode, original_uid, original_gid): (Option<String>, Option<i32>, Option<i32>) =
        sqlx::query_as(
            "SELECT original_mode, original_uid, original_gid FROM quarantined_files WHERE id = $1",
        )
        .bind(id)
        .fetch_one(db)
        .await?;

    let (parent, _) = split_parent(&record.original_path)
        .ok_or_else(|| AppError::BadRequest("original path is not a restorable file".to_owned()))?;

    let realpath = crate::sudo::Sudo::new()
        .args(["realpath", "-e", "--", parent])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to resolve restore path: {e}")))?;
    if !realpath.status.success() {
        return Err(AppError::BadRequest(format!(
            "original directory no longer exists: {parent}"
        )));
    }
    let canonical_parent = String::from_utf8_lossy(&realpath.stdout).trim().to_owned();
    let tenant = quarantine_restore_target(&record.original_path, &canonical_parent)?;

    restore_as_tenant(&record, &tenant, original_mode.as_deref()).await?;

    // The restored file belongs to the site user who wrote it back; root
    // changes no owner by a path in the tenant's tree.
    if let (Some(uid), Some(_)) = (original_uid, original_gid) {
        tracing::debug!(path = %record.original_path, uid, "restored file is owned by the site user");
    }

    // Drop the quarantine copy now that the file is back in place.
    let _ = remove_quarantine_entry(&record.quarantine_path).await;

    sqlx::query(
        r#"
        UPDATE quarantined_files
        SET status = 'restored', resolved_at = NOW(), resolved_by = $1
        WHERE id = $2
        "#,
    )
    .bind(admin_id)
    .bind(id)
    .execute(db)
    .await?;

    Ok(())
}

/// `rm -f` a quarantine entry: as root in the root-only store, but AS the
/// site user when the entry is still in their staging folder (root removes
/// nothing by a path in a folder the site user controls).
async fn remove_quarantine_entry(path: &str) -> Result<std::process::Output, AppError> {
    let mut cmd = crate::sudo::Sudo::new();
    if let Some(tenant) = crate::services::files::tenant_for_path(path) {
        cmd.args(["--non-interactive", "-u", tenant.as_str(), "--"]);
    }
    cmd.args(["rm", "-f", "--", path])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to delete quarantined file: {e}")))
}

/// Permanently delete a quarantined file from the quarantine directory.
///
/// Updates the database record with the admin who approved the deletion.
pub async fn delete_quarantined(db: &PgPool, id: i64, admin_id: Uuid) -> Result<(), AppError> {
    let record =
        sqlx::query_as::<_, QuarantinedFile>("SELECT * FROM quarantined_files WHERE id = $1")
            .bind(id)
            .fetch_optional(db)
            .await?
            .ok_or_else(|| AppError::BadRequest(format!("quarantined file {id} not found")))?;

    if record.status != "quarantined" {
        return Err(AppError::BadRequest(format!(
            "file is not quarantined (status: {})",
            record.status
        )));
    }

    // Remove the quarantined file.
    let rm_output = remove_quarantine_entry(&record.quarantine_path).await?;

    if !rm_output.status.success() {
        let stderr = String::from_utf8_lossy(&rm_output.stderr);
        return Err(AppError::SystemCommand(format!(
            "rm quarantined file failed: {stderr}"
        )));
    }

    sqlx::query(
        r#"
        UPDATE quarantined_files
        SET status = 'deleted', resolved_at = NOW(), resolved_by = $1
        WHERE id = $2
        "#,
    )
    .bind(admin_id)
    .bind(id)
    .execute(db)
    .await?;

    Ok(())
}

/// List all quarantined files.
pub async fn list_quarantine(db: &PgPool) -> Result<Vec<QuarantinedFile>, AppError> {
    let files = sqlx::query_as::<_, QuarantinedFile>(
        r#"
        SELECT * FROM quarantined_files
        ORDER BY quarantined_at DESC
        "#,
    )
    .fetch_all(db)
    .await?;

    Ok(files)
}

// ---------------------------------------------------------------------------
// Public API -- scan history
// ---------------------------------------------------------------------------

/// List scan history with pagination and optional status filter.
pub async fn list_scans(
    db: &PgPool,
    query: ScanHistoryQuery,
) -> Result<ScanHistoryResponse, AppError> {
    let page = query.page.max(1);
    let per_page = query.per_page.clamp(1, 200);
    let offset = (page - 1) * per_page;

    let (scans, total) = if let Some(ref status) = query.status {
        let scans = sqlx::query_as::<_, VirusScan>(
            r#"
            SELECT * FROM virus_scans
            WHERE status = $1
            ORDER BY started_at DESC
            LIMIT $2 OFFSET $3
            "#,
        )
        .bind(status)
        .bind(per_page)
        .bind(offset)
        .fetch_all(db)
        .await?;

        let total =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM virus_scans WHERE status = $1")
                .bind(status)
                .fetch_one(db)
                .await?;

        (scans, total)
    } else {
        let scans = sqlx::query_as::<_, VirusScan>(
            r#"
            SELECT * FROM virus_scans
            ORDER BY started_at DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(per_page)
        .bind(offset)
        .fetch_all(db)
        .await?;

        let total = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM virus_scans")
            .fetch_one(db)
            .await?;

        (scans, total)
    };

    Ok(ScanHistoryResponse {
        scans,
        total,
        page,
        per_page,
    })
}

// ---------------------------------------------------------------------------
// Public API -- scan schedules
// ---------------------------------------------------------------------------

/// Create a new scan schedule.
pub async fn create_schedule(
    db: &PgPool,
    req: ScanScheduleRequest,
    account_id: Option<Uuid>,
) -> Result<ScanSchedule, AppError> {
    validate_scan_path(&req.scan_path)?;
    validate_frequency(&req.frequency)?;

    let next_run = compute_next_run(&req.frequency);

    let schedule = sqlx::query_as::<_, ScanSchedule>(
        r#"
        INSERT INTO scan_schedules
            (account_id, scan_path, frequency, is_active, quarantine_on_detect, next_run, created_at)
        VALUES ($1, $2, $3, true, $4, $5, NOW())
        RETURNING *
        "#,
    )
    .bind(account_id)
    .bind(&req.scan_path)
    .bind(&req.frequency)
    .bind(req.quarantine_on_detect)
    .bind(next_run)
    .fetch_one(db)
    .await?;

    Ok(schedule)
}

/// List all scan schedules.
pub async fn list_schedules(db: &PgPool) -> Result<Vec<ScanSchedule>, AppError> {
    let schedules =
        sqlx::query_as::<_, ScanSchedule>("SELECT * FROM scan_schedules ORDER BY created_at DESC")
            .fetch_all(db)
            .await?;

    Ok(schedules)
}

/// Update an existing scan schedule.
pub async fn update_schedule(
    db: &PgPool,
    id: i64,
    req: ScanScheduleRequest,
) -> Result<ScanSchedule, AppError> {
    validate_scan_path(&req.scan_path)?;
    validate_frequency(&req.frequency)?;

    let next_run = compute_next_run(&req.frequency);

    let schedule = sqlx::query_as::<_, ScanSchedule>(
        r#"
        UPDATE scan_schedules
        SET scan_path = $1, frequency = $2, quarantine_on_detect = $3, next_run = $4
        WHERE id = $5
        RETURNING *
        "#,
    )
    .bind(&req.scan_path)
    .bind(&req.frequency)
    .bind(req.quarantine_on_detect)
    .bind(next_run)
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::BadRequest(format!("scan schedule {id} not found")))?;

    Ok(schedule)
}

/// Delete a scan schedule.
pub async fn delete_schedule(db: &PgPool, id: i64) -> Result<(), AppError> {
    let result = sqlx::query("DELETE FROM scan_schedules WHERE id = $1")
        .bind(id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::BadRequest(format!(
            "scan schedule {id} not found"
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Compute the next run time based on frequency.
fn compute_next_run(frequency: &str) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    match frequency {
        "daily" => now + chrono::Duration::days(1),
        "weekly" => now + chrono::Duration::weeks(1),
        "monthly" => now + chrono::Duration::days(30),
        _ => now + chrono::Duration::days(1),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_infected_files, quarantine_file, quarantine_restore_target, split_parent};

    #[test]
    fn rescan_must_name_exactly_the_reported_path() {
        let p = "/home/usr_b/public_html/index.php";
        assert_eq!(super::single_confirmation(&format!("{p}: Eicar FOUND\n"), p).as_deref(), Some("Eicar"));
        // Clean file: no line. Another file: no match. Two lines: refused.
        assert!(super::single_confirmation("", p).is_none());
        assert!(super::single_confirmation("/home/usr_b/x.php: Eicar FOUND\n", p).is_none());
        assert!(super::single_confirmation(&format!("{p}: A FOUND\n{p}: B FOUND\n"), p).is_none());
    }

    #[test]
    fn infected_paths_split_on_the_last_separator() {
        let out = "/home/usr_a/public_html/a: b.php: Php.Webshell-1 FOUND\n";
        assert_eq!(
            parse_infected_files(out),
            vec![("/home/usr_a/public_html/a: b.php".to_owned(), "Php.Webshell-1".to_owned())]
        );
    }

    #[tokio::test]
    async fn quarantine_refuses_paths_outside_site_homes() {
        // A file named "x\n/etc/shadow" makes clamscan print a fake line.
        let pool = sqlx::PgPool::connect_lazy("postgres://invalid/none").unwrap();
        for path in ["/etc/shadow", "/home/usr_a/../../etc/shadow", "/home/usr_a/x\ny", "/opt/amira-solo/config/solo.toml"] {
            let err = quarantine_file("/opt/amira-solo/quarantine", path, "Eicar", 1, None, &pool)
                .await
                .expect_err(path);
            assert!(format!("{err:?}").contains("refusing"), "{path}: {err:?}");
        }
    }

    #[test]
    fn parent_and_name_are_split() {
        assert_eq!(
            split_parent("/home/usr_a/public_html/shell.php"),
            Some(("/home/usr_a/public_html", "shell.php"))
        );
        assert_eq!(split_parent("/home"), None);
        assert_eq!(split_parent("/home/usr_a/"), None);
    }

    #[test]
    fn restore_target_requires_a_tenant_home() {
        assert_eq!(
            quarantine_restore_target(
                "/home/usr_a/public_html/shell.php",
                "/home/usr_a/public_html"
            )
            .unwrap(),
            "usr_a"
        );
        // Outside a hosting home: refused rather than restored as root.
        assert!(quarantine_restore_target("/etc/cron.d/evil", "/etc/cron.d").is_err());
        assert!(quarantine_restore_target("/var/tmp/x", "/var/tmp").is_err());
    }

    #[test]
    fn restore_target_rejects_symlinked_parents() {
        // The canonical parent differs from the literal one, so some component
        // is a symbolic link.
        assert!(quarantine_restore_target("/home/usr_a/public_html/shell.php", "/etc").is_err());
        assert!(
            quarantine_restore_target("/home/usr_a/uploads/shell.php", "/home/usr_b/uploads")
                .is_err()
        );
    }
}
