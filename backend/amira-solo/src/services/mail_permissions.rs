//! Mailbox file permission scanning and repair service.
//!
//! Scans `/var/mail/vhosts` for files and directories that do not match the
//! expected ownership (`vmail:vmail`) or permission modes (700 for directories,
//! 600 for files).  The repair function corrects all discovered issues in a
//! single pass.

use crate::error::AppError;
use serde::Serialize;
use tokio::process::Command;

/// Base path for virtual mailbox storage.
const MAIL_VHOSTS_PATH: &str = "/var/mail/vhosts";

/// Result of scanning mailbox file permissions.
#[derive(Debug, Serialize)]
pub struct PermissionScanResult {
    pub dirs_scanned: u64,
    pub files_scanned: u64,
    pub issues: Vec<PermissionIssue>,
    pub total_issues: u64,
}

/// A single permission or ownership issue discovered during a scan.
#[derive(Debug, Serialize, Clone)]
pub struct PermissionIssue {
    pub path: String,
    pub issue_type: String,
    pub expected: String,
    pub actual: String,
}

/// Result of a permission repair operation.
#[derive(Debug, Serialize)]
pub struct RepairResult {
    pub fixed_count: u64,
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Check whether the mail vhosts directory exists on disk.
async fn vhosts_dir_exists() -> bool {
    tokio::fs::metadata(MAIL_VHOSTS_PATH)
        .await
        .map(|m| m.is_dir())
        .unwrap_or(false)
}

/// Run a shell command via `sudo` and return its stdout as a `String`.
///
/// Stderr is silenced (`2>/dev/null` equivalent) by discarding it on the Rust
/// side.  The caller is expected to handle an empty string as "no results".
async fn run_find_command(args: &[&str]) -> Result<String, AppError> {
    let output = crate::sudo::Sudo::new()
        .args(args)
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute find: {e}")))?;

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Parse newline-delimited paths from `find` output into `PermissionIssue`
/// entries.
fn parse_issues(raw: &str, issue_type: &str, expected: &str, actual: &str) -> Vec<PermissionIssue> {
    raw.lines()
        .filter(|l| !l.is_empty())
        .map(|path| PermissionIssue {
            path: path.to_owned(),
            issue_type: issue_type.to_owned(),
            expected: expected.to_owned(),
            actual: actual.to_owned(),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Scan `/var/mail/vhosts` for ownership and permission issues.
///
/// Returns an empty result (zero counts, no issues) if the directory does not
/// exist.
pub async fn scan_permissions() -> Result<PermissionScanResult, AppError> {
    if !vhosts_dir_exists().await {
        return Ok(PermissionScanResult {
            dirs_scanned: 0,
            files_scanned: 0,
            issues: Vec::new(),
            total_issues: 0,
        });
    }

    // -- Totals ---------------------------------------------------------------

    let dirs_raw = run_find_command(&["find", MAIL_VHOSTS_PATH, "-type", "d"]).await?;
    let dirs_scanned = if dirs_raw.is_empty() {
        0
    } else {
        dirs_raw.lines().count() as u64
    };

    let files_raw = run_find_command(&["find", MAIL_VHOSTS_PATH, "-type", "f"]).await?;
    let files_scanned = if files_raw.is_empty() {
        0
    } else {
        files_raw.lines().count() as u64
    };

    // -- Ownership issues (user OR group) ------------------------------------

    let wrong_owner_dirs = run_find_command(&[
        "find",
        MAIL_VHOSTS_PATH,
        "-type",
        "d",
        "(",
        "!",
        "-user",
        "vmail",
        "-o",
        "!",
        "-group",
        "vmail",
        ")",
    ])
    .await?;

    let wrong_owner_files = run_find_command(&[
        "find",
        MAIL_VHOSTS_PATH,
        "-type",
        "f",
        "(",
        "!",
        "-user",
        "vmail",
        "-o",
        "!",
        "-group",
        "vmail",
        ")",
    ])
    .await?;

    // -- Permission issues ----------------------------------------------------

    // Use -perm /077 to find entries where group or other have any access.
    // This tolerates the setgid bit (2700 is fine, 2755 is not).
    let wrong_perm_dirs =
        run_find_command(&["find", MAIL_VHOSTS_PATH, "-type", "d", "-perm", "/077"]).await?;

    let wrong_perm_files =
        run_find_command(&["find", MAIL_VHOSTS_PATH, "-type", "f", "-perm", "/077"]).await?;

    // -- Build issue list -----------------------------------------------------

    let mut issues = Vec::new();

    issues.extend(parse_issues(
        &wrong_owner_dirs,
        "wrong_owner",
        "vmail:vmail",
        "directory owned by another user",
    ));
    issues.extend(parse_issues(
        &wrong_owner_files,
        "wrong_owner",
        "vmail:vmail",
        "file owned by another user",
    ));
    issues.extend(parse_issues(
        &wrong_perm_dirs,
        "wrong_permissions",
        "700",
        "directory has incorrect permissions",
    ));
    issues.extend(parse_issues(
        &wrong_perm_files,
        "wrong_permissions",
        "600",
        "file has incorrect permissions",
    ));

    let total_issues = issues.len() as u64;
    // Cap the returned list to avoid huge payloads; total_issues still
    // reflects the real count.
    issues.truncate(500);

    Ok(PermissionScanResult {
        dirs_scanned,
        files_scanned,
        issues,
        total_issues,
    })
}

/// Repair all ownership and permission issues under `/var/mail/vhosts`.
///
/// Performs three operations in order:
/// 1. Recursively set ownership to `vmail:vmail`.
/// 2. Set all directories to mode `700`.
/// 3. Set all files to mode `600`.
///
/// Returns the number of issues that were fixed (determined by running a scan
/// before and after repair) along with any errors encountered during the
/// repair commands.
pub async fn repair_permissions() -> Result<RepairResult, AppError> {
    if !vhosts_dir_exists().await {
        return Ok(RepairResult {
            fixed_count: 0,
            errors: Vec::new(),
        });
    }

    // Scan before repair so we know how many issues exist.
    let before = scan_permissions().await?;

    let mut errors: Vec<String> = Vec::new();

    // 1. Fix ownership --------------------------------------------------------
    let chown = crate::sudo::Sudo::new()
        .args(["chown", "-R", "vmail:vmail", "--", MAIL_VHOSTS_PATH])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute chown: {e}")))?;

    if !chown.status.success() {
        errors.push(format!(
            "chown failed: {}",
            String::from_utf8_lossy(&chown.stderr).trim()
        ));
    }

    // 2. Fix directory permissions --------------------------------------------
    let chmod_dirs = crate::sudo::Sudo::new()
        .args([
            "find",
            MAIL_VHOSTS_PATH,
            "-type",
            "d",
            "-exec",
            "chmod",
            "700",
            "{}",
            "+",
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute chmod dirs: {e}")))?;

    if !chmod_dirs.status.success() {
        errors.push(format!(
            "chmod dirs failed: {}",
            String::from_utf8_lossy(&chmod_dirs.stderr).trim()
        ));
    }

    // 3. Fix file permissions -------------------------------------------------
    let chmod_files = crate::sudo::Sudo::new()
        .args([
            "find",
            MAIL_VHOSTS_PATH,
            "-type",
            "f",
            "-exec",
            "chmod",
            "600",
            "{}",
            "+",
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute chmod files: {e}")))?;

    if !chmod_files.status.success() {
        errors.push(format!(
            "chmod files failed: {}",
            String::from_utf8_lossy(&chmod_files.stderr).trim()
        ));
    }

    // Scan after repair to determine how many issues were fixed.
    let after = scan_permissions().await?;
    let fixed_count = before.total_issues.saturating_sub(after.total_issues);

    Ok(RepairResult {
        fixed_count,
        errors,
    })
}
