//! ClamAV on-demand malware scanning service.
//!
//! Wraps `sudo clamscan` to perform recursive scans of user home directories.
//! All commands use argument arrays (never shell strings) to prevent command
//! injection.  Path validation restricts scans to `/home/` to prevent
//! unauthorized filesystem access.

use std::time::Duration;

use tokio::process::Command;

use crate::error::AppError;
use crate::models::security::ClamScanResult;

/// Maximum time (in seconds) a scan is allowed to run before being killed.
const SCAN_TIMEOUT_SECS: u64 = 300;

/// Maximum number of characters retained from scan output.
const MAX_OUTPUT_CHARS: usize = 10_000;

/// Maximum file size ClamAV will inspect (prevents DoS on huge files).
const MAX_FILESIZE: &str = "50M";

/// Maximum cumulative scan data size.
const MAX_SCANSIZE: &str = "500M";

// ---------------------------------------------------------------------------
// Path validation
// ---------------------------------------------------------------------------

/// Characters that must never appear in a scan path.
///
/// These are shell metacharacters that could be abused if an argument were ever
/// accidentally interpolated into a shell string.  While we use argument arrays
/// exclusively, defense-in-depth dictates we reject them anyway.
const FORBIDDEN_CHARS: &[char] = &[
    ';', '|', '&', '$', '`', '(', ')', '{', '}', '<', '>', '!', '~', '*', '?', '[', ']', '\'', '"',
    '\\', '\n', '\r',
];

/// Validate that `path` is safe to pass to `clamscan`.
///
/// Rules:
/// - Must start with `/home/` (only user home directories).
/// - Must not contain `..` (no path traversal).
/// - Must not contain null bytes.
/// - Must not contain shell metacharacters.
fn validate_scan_path(path: &str) -> Result<(), AppError> {
    if path.is_empty() {
        return Err(AppError::Validation("scan path cannot be empty".to_owned()));
    }

    if !path.starts_with("/home/") {
        return Err(AppError::Validation(
            "scan path must be under /home/ -- scanning outside user directories is not allowed"
                .to_owned(),
        ));
    }

    if path.contains('\0') {
        return Err(AppError::Validation(
            "scan path contains null bytes".to_owned(),
        ));
    }

    if path.contains("..") {
        return Err(AppError::Validation(
            "scan path must not contain '..' (path traversal is not allowed)".to_owned(),
        ));
    }

    if path.contains(FORBIDDEN_CHARS) {
        return Err(AppError::Validation(
            "scan path contains forbidden shell metacharacters".to_owned(),
        ));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Output parsing
// ---------------------------------------------------------------------------

/// Parse `clamscan -i` output into a [`ClamScanResult`].
///
/// With `--no-summary -i`, clamscan prints one line per infected file.  We
/// count non-empty lines as infections.  The total scanned count is not
/// available without the summary, so we set it to zero unless clamscan reports
/// no infections (exit code 0), in which case infected is zero by definition.
fn parse_output(stdout: &str, exit_code: i32) -> ClamScanResult {
    // Trim and cap the output to prevent excessive memory use.
    let capped_output = if stdout.len() > MAX_OUTPUT_CHARS {
        let mut truncated = stdout[..MAX_OUTPUT_CHARS].to_owned();
        truncated.push_str("\n... [output truncated]");
        truncated
    } else {
        stdout.to_owned()
    };

    let infected_files = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count() as i32;

    // exit code 0 = clean, 1 = virus(es) found, 2 = error.
    // When clean, override infected count to 0 in case of stray blank lines.
    let infected_files = if exit_code == 0 { 0 } else { infected_files };

    ClamScanResult {
        scanned_files: 0, // not available with --no-summary
        infected_files,
        output: capped_output,
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Perform a recursive ClamAV scan of a directory.
///
/// Runs `sudo <clamscan_path> -r --no-summary -i <path>` with size limits to
/// prevent denial-of-service.  A 300-second timeout kills runaway scans.
///
/// # Security
///
/// - `path` must start with `/home/` and must not contain `..`, null bytes, or
///   shell metacharacters.
/// - Commands are executed via argument arrays -- never shell interpolation.
/// - Output is capped at 10 000 characters.
///
/// # Exit codes
///
/// - **0** -- clean (no infections found).
/// - **1** -- one or more infections found (not an error).
/// - **2** -- a scan error occurred (returned as [`AppError::SystemCommand`]).
/// Whether `path` is a staged upload of `routes::files::upload`
/// (`/tmp/amira_upload_<uuid>`), the only file outside /home/ the panel
/// scans.
fn is_staged_upload_path(path: &str) -> bool {
    path.strip_prefix("/tmp/amira_upload_")
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())
}

/// Scan one staged upload before it is written into a user's home. Uploads
/// of PHP, scripts, SVG and .htaccess files went through [`scan_directory`],
/// which only accepts paths under /home/, so every such upload failed with
/// "internal server error".
pub async fn scan_upload_file(clamscan_path: &str, path: &str) -> Result<ClamScanResult, AppError> {
    if !is_staged_upload_path(path) {
        return Err(AppError::Validation("not a staged upload path".to_owned()));
    }
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(|e| AppError::Io(format!("staged upload missing: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(AppError::Validation("staged upload is not a regular file".to_owned()));
    }
    scan_path_unchecked(clamscan_path, path).await
}

/// Scan a finished agent upload in the panel's staging directory
/// (`services::agent_upload`), before it is written into a site.
pub async fn scan_staged_agent_upload(clamscan_path: &str, path: &str) -> Result<ClamScanResult, AppError> {
    let ok = path
        .strip_prefix("/opt/amira-solo/tmp/agent-uploads/")
        .and_then(|f| f.strip_suffix(".part"))
        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok());
    if !ok {
        return Err(AppError::Validation("not a staged agent upload".to_owned()));
    }
    scan_path_unchecked(clamscan_path, path).await
}

pub async fn scan_directory(clamscan_path: &str, path: &str) -> Result<ClamScanResult, AppError> {
    validate_scan_path(path)?;
    scan_path_unchecked(clamscan_path, path).await
}

async fn scan_path_unchecked(clamscan_path: &str, path: &str) -> Result<ClamScanResult, AppError> {

    let result = tokio::time::timeout(
        Duration::from_secs(SCAN_TIMEOUT_SECS),
        crate::sudo::Sudo::new()
            .arg(clamscan_path)
            .arg("-r")
            .arg("--no-summary")
            .arg("-i")
            .arg(format!("--max-filesize={MAX_FILESIZE}"))
            .arg(format!("--max-scansize={MAX_SCANSIZE}"))
            .arg(path)
            .output(),
    )
    .await;

    let output = match result {
        Ok(Ok(output)) => output,
        Ok(Err(e)) => {
            return Err(AppError::SystemCommand(format!(
                "failed to execute clamscan: {e}"
            )));
        }
        Err(_) => {
            return Err(AppError::SystemCommand(format!(
                "clamscan timed out after {SCAN_TIMEOUT_SECS} seconds scanning {path}"
            )));
        }
    };

    let exit_code = output.status.code().unwrap_or(2);
    let stdout = String::from_utf8_lossy(&output.stdout);

    match exit_code {
        // 0 = clean, 1 = virus found -- both are valid results.
        0 | 1 => Ok(parse_output(&stdout, exit_code)),
        // 2 (or anything else) = scan error.
        _ => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(AppError::SystemCommand(format!(
                "clamscan exited with code {exit_code}: {stderr}"
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// ClamAV status detection & daemon management
// ---------------------------------------------------------------------------

/// Check ClamAV installation status, daemon state, and RAM usage.
pub async fn get_status() -> crate::models::security::ClamavStatus {
    use crate::models::security::ClamavStatus;

    // Check if clamscan binary exists.
    let installed = tokio::fs::metadata("/usr/bin/clamscan").await.is_ok();

    // Get version.
    let version = if installed {
        Command::new("clamscan")
            .arg("--version")
            .output()
            .await
            .ok()
            .and_then(|o| {
                if o.status.success() {
                    Some(String::from_utf8_lossy(&o.stdout).trim().to_owned())
                } else {
                    None
                }
            })
    } else {
        None
    };

    // Check daemon status via systemctl.
    let daemon_running = Command::new("systemctl")
        .args(["is-active", "--quiet", "clamav-daemon"])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false);

    let daemon_enabled = Command::new("systemctl")
        .args(["is-enabled", "--quiet", "clamav-daemon"])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false);

    // Check freshclam status.
    let freshclam_running = Command::new("systemctl")
        .args(["is-active", "--quiet", "clamav-freshclam"])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false);

    // Get daemon RAM usage (sum of clamd process RSS).
    let daemon_ram_mb = if daemon_running {
        Command::new("bash")
            .args([
                "-c",
                "ps -C clamd -o rss= 2>/dev/null | awk '{s+=$1}END{print s+0}'",
            ])
            .output()
            .await
            .ok()
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
            .unwrap_or(0)
            / 1024 // KB to MB
    } else {
        0
    };

    // Get system RAM info.
    let (total_ram_mb, available_ram_mb) = Command::new("bash")
        .args(["-c", "free -m | awk '/Mem:/{print $2,$7}'"])
        .output()
        .await
        .ok()
        .and_then(|o| {
            let out = String::from_utf8_lossy(&o.stdout);
            let mut parts = out.trim().split_whitespace();
            let total = parts.next()?.parse::<u64>().ok()?;
            let available = parts.next()?.parse::<u64>().ok()?;
            Some((total, available))
        })
        .unwrap_or((0, 0));

    ClamavStatus {
        installed,
        version,
        daemon_running,
        daemon_enabled,
        daemon_ram_mb,
        total_ram_mb,
        available_ram_mb,
        freshclam_running,
        recommended_ram_mb: 4096,
    }
}

/// Install ClamAV packages if not already installed.
pub async fn install_packages() -> Result<(), AppError> {
    if tokio::fs::metadata("/usr/bin/clamscan").await.is_ok() {
        return Ok(());
    }

    let output = crate::sudo::Sudo::new()
        .args([
            "apt-get",
            "install",
            "-y",
            "clamav",
            "clamav-daemon",
            "clamav-freshclam",
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to run apt-get: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "apt-get install failed: {stderr}"
        )));
    }

    // Update signatures.
    let _ = crate::sudo::Sudo::new().arg("freshclam").output().await;

    // Start freshclam updater.
    let _ = crate::sudo::Sudo::new()
        .args(["systemctl", "enable", "--now", "clamav-freshclam"])
        .output()
        .await;

    Ok(())
}

/// Enable and start the ClamAV daemon (clamd) for real-time scanning.
///
/// This will use ~900MB RAM. The caller should verify the server has enough.
pub async fn enable_daemon() -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", "enable", "--now", "clamav-daemon"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to enable clamd: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "failed to start clamd: {stderr}"
        )));
    }

    Ok(())
}

/// Disable and stop the ClamAV daemon to free ~900MB RAM.
pub async fn disable_daemon() -> Result<(), AppError> {
    let output = crate::sudo::Sudo::new()
        .args(["systemctl", "disable", "--now", "clamav-daemon"])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to disable clamd: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppError::SystemCommand(format!(
            "failed to stop clamd: {stderr}"
        )));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- path validation ----------------------------------------------------

    #[test]
    fn valid_paths_accepted() {
        assert!(validate_scan_path("/home/user1").is_ok());
        assert!(validate_scan_path("/home/user1/public_html").is_ok());
        assert!(validate_scan_path("/home/john/public_html/wp-content").is_ok());
    }

    #[test]
    fn empty_path_rejected() {
        assert!(validate_scan_path("").is_err());
    }

    #[test]
    fn path_outside_home_rejected() {
        assert!(validate_scan_path("/etc/passwd").is_err());
        assert!(validate_scan_path("/var/log").is_err());
        assert!(validate_scan_path("/tmp").is_err());
        assert!(validate_scan_path("/root").is_err());
        assert!(validate_scan_path("/home").is_err()); // must be /home/<something>
    }

    #[test]
    fn path_traversal_rejected() {
        assert!(validate_scan_path("/home/user1/../etc/passwd").is_err());
        assert!(validate_scan_path("/home/user1/..").is_err());
        assert!(validate_scan_path("/home/../root").is_err());
    }

    #[test]
    fn null_bytes_rejected() {
        assert!(validate_scan_path("/home/user1\0/evil").is_err());
    }

    #[test]
    fn shell_metacharacters_rejected() {
        assert!(validate_scan_path("/home/user1; rm -rf /").is_err());
        assert!(validate_scan_path("/home/user1|cat /etc/shadow").is_err());
        assert!(validate_scan_path("/home/user1&bg").is_err());
        assert!(validate_scan_path("/home/user1$(whoami)").is_err());
        assert!(validate_scan_path("/home/user1`id`").is_err());
    }

    // -- output parsing -----------------------------------------------------

    #[test]
    fn parse_clean_scan() {
        let result = parse_output("", 0);
        assert_eq!(result.infected_files, 0);
        assert!(result.output.is_empty());
    }

    #[test]
    fn parse_infected_scan() {
        let stdout = "/home/user1/malware.php: Php.Malware.Agent FOUND\n\
                      /home/user1/shell.php: Unix.Trojan.Agent FOUND\n";
        let result = parse_output(stdout, 1);
        assert_eq!(result.infected_files, 2);
        assert!(result.output.contains("malware.php"));
        assert!(result.output.contains("shell.php"));
    }

    #[test]
    fn parse_output_capped() {
        // Build output that exceeds MAX_OUTPUT_CHARS.
        let long_line = "x".repeat(MAX_OUTPUT_CHARS + 500);
        let result = parse_output(&long_line, 1);
        assert!(result.output.len() <= MAX_OUTPUT_CHARS + 30); // room for truncation msg
        assert!(result.output.contains("[output truncated]"));
    }

    #[test]
    fn parse_single_infection() {
        let stdout = "/home/user1/backdoor.php: Win.Trojan FOUND\n";
        let result = parse_output(stdout, 1);
        assert_eq!(result.infected_files, 1);
    }
}

#[cfg(test)]
mod upload_scan_tests {
    #[test]
    fn only_staged_uploads_are_accepted_outside_home() {
        let id = uuid::Uuid::new_v4();
        assert!(super::is_staged_upload_path(&format!("/tmp/amira_upload_{id}")));
        assert!(!super::is_staged_upload_path("/tmp/amira_upload_../../etc/shadow"));
        assert!(!super::is_staged_upload_path("/etc/passwd"));
        assert!(!super::is_staged_upload_path(&format!("/tmp/amira_upload_{id}/x")));
    }
}
