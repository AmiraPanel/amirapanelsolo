//! Rootkit scanning service using rkhunter and chkrootkit.
//!
//! Provides functions to run both scanners, parse their output for warnings
//! and findings, and persist results in the `rootkit_scans` table.  All
//! commands use argument arrays (never shell strings) to prevent injection.

use std::time::{Duration, Instant};

use chrono::Utc;
use sqlx::PgPool;
use tokio::process::Command;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::security::RootkitScan;
use crate::services::scanner_binary;

/// Maximum characters retained from raw scan output.
const MAX_OUTPUT_CHARS: usize = 10_000;

// ---------------------------------------------------------------------------
// Known-safe classification
// ---------------------------------------------------------------------------

/// Patterns that identify known-safe false positives: (substring, reason).
const KNOWN_SAFE_PATTERNS: &[(&str, &str)] = &[
    ("/var/cache/nginx/", "Nginx FastCGI cache directory"),
    ("/var/run/nginx.pid", "Nginx PID file"),
    (
        "/etc/.resolv.conf.systemd-resolved",
        "systemd-resolved backup file",
    ),
    ("/etc/.updated", "systemd timestamp file"),
    (
        "The kernel modules directory '/lib/modules' is missing or empty",
        "Normal in containers (LXC, OpenVZ): the host's kernel provides the modules",
    ),
    (
        "SSH and rkhunter configuration options should be the same",
        "SSH config differs from rkhunter defaults — not a security issue",
    ),
];

/// A finding with known-safe classification attached.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ClassifiedFinding {
    pub message: String,
    pub known_safe: bool,
    pub reason: Option<String>,
}

/// Classify raw finding strings against known-safe patterns.
pub fn classify_findings(findings: &[String]) -> Vec<ClassifiedFinding> {
    findings
        .iter()
        .map(|f| {
            let hit = KNOWN_SAFE_PATTERNS
                .iter()
                .find(|(pattern, _)| f.contains(pattern));
            match hit {
                Some((_, reason)) => ClassifiedFinding {
                    message: f.clone(),
                    known_safe: true,
                    reason: Some((*reason).to_owned()),
                },
                None => ClassifiedFinding {
                    message: f.clone(),
                    known_safe: false,
                    reason: None,
                },
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

/// Parse rkhunter findings: `Warning:` / `[ Warning ]` lines and the
/// `[ Found ]` result of a known-rootkit check.
fn parse_rkhunter_findings(output: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.contains("Warning:")
            || trimmed.contains("[ Warning ]")
            || trimmed.contains("[ Found ]")
        {
            findings.push(trimmed.to_owned());
        }
    }
    findings
}

/// chkrootkit lines that report a check passing (some checks print them
/// even with `-q`); they are not findings.
const CHKROOTKIT_CLEAN_MARKERS: &[&str] = &[
    "not infected",
    "nothing found",
    "nothing detected",
    "not tested",
    "no suspicious files",
    "not promisc and no packet sniffer sockets",
];

/// Parse chkrootkit findings from non-empty output lines.
///
/// With `-q` flag, chkrootkit only outputs lines for suspicious findings.
/// Each non-empty, non-comment line is considered a finding, except the
/// lines of a check that passed.
fn parse_chkrootkit_findings(output: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if CHKROOTKIT_CLEAN_MARKERS.iter().any(|m| lower.contains(m)) {
            continue;
        }
        findings.push(trimmed.to_owned());
    }
    findings
}

/// Ports chkrootkit's `bindshell` check lists that this server opens itself
/// (Postfix submission over TLS, ManageSieve).
const BINDSHELL_SERVICE_PORTS: &[u16] = &[465, 4190];

/// `Checking `bindshell'... INFECTED (PORTS:  465)` where every port is one
/// a mail service of this server listens on.
fn is_bindshell_service_port(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("bindshell") {
        return false;
    }
    let Some(ports) = lower.split("ports:").nth(1) else {
        return false;
    };
    let ports: Vec<u16> = ports
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|p| p.parse().ok())
        .collect();
    !ports.is_empty() && ports.iter().all(|p| BINDSHELL_SERVICE_PORTS.contains(p))
}

/// Paths chkrootkit's "suspicious files" check lists that packages ship
/// themselves (dot-files inside Python/Node packages and docs: .gitignore,
/// test .htaccess files, newsfragments). 128 such lines on a fresh Solo
/// server raised a "rootkit findings" alert every day.
const PACKAGED_PATH_PREFIXES: &[&str] = &["/usr/lib/", "/usr/share/", "/usr/local/lib/", "/opt/amira", "/snap/"];

fn is_packaged_file(line: &str) -> bool {
    line.starts_with('/')
        && (PACKAGED_PATH_PREFIXES.iter().any(|p| line.starts_with(p))
            || line.contains("/node_modules/")
            || line.contains("/site-packages/")
            || line.contains("/dist-packages/"))
}

/// Drop chkrootkit lines that are not worth a look: the server's own mail
/// ports reported as a "bindshell", files packages ship, and a heading
/// ("WARNING: ... found:", "Output from ifpromisc:") left with nothing
/// under it.
fn drop_benign_chkrootkit(lines: Vec<String>) -> Vec<String> {
    let kept: Vec<String> = lines
        .into_iter()
        .filter(|l| !is_bindshell_service_port(l) && !is_packaged_file(l))
        .collect();
    let heading = |l: &str| l.trim_end().ends_with(':');
    kept.iter()
        .enumerate()
        .filter(|(i, l)| !heading(l) || kept.get(i + 1).is_some_and(|n| !heading(n)))
        .map(|(_, l)| l.clone())
        .collect()
}

/// Whether a finding line reports a rootkit or malware detection rather
/// than a warning to review.
///
/// - chkrootkit: `INFECTED` (except `bindshell` on the server's own mail
///   ports) and `Possible <name> Rootkit installed`;
/// - rkhunter: the `[ Found ]` result of a known-rootkit check and any
///   warning that names a rootkit.
///
/// Everything else (a missing `/lib/modules` in a container, changed file
/// properties after an update, hidden files, SSH config notes,
/// `chkproc: Warning: Possible LKM Trojan installed` on VMs) is a warning.
#[must_use]
pub fn is_infection(line: &str) -> bool {
    if line.contains("INFECTED") {
        return !is_bindshell_service_port(line);
    }
    if line.contains("[ Found ]") {
        return true;
    }
    line.to_ascii_lowercase().contains("rootkit")
}

/// rkhunter's summary line `Possible rootkits: N`, when present.
fn rkhunter_possible_rootkits(output: &str) -> Option<usize> {
    output.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Possible rootkits:")
            .and_then(|n| n.trim().parse().ok())
    })
}

/// Number of real detections among the findings of one run.
fn count_infections(findings: &[String], raw_output: &str) -> i32 {
    let lines = findings.iter().filter(|f| is_infection(f)).count();
    let summary = rkhunter_possible_rootkits(raw_output).unwrap_or(0);
    i32::try_from(lines.max(summary)).unwrap_or(i32::MAX)
}

/// Cap output to `MAX_OUTPUT_CHARS`, respecting UTF-8 char boundaries.
fn cap_output(output: &str) -> String {
    if output.len() <= MAX_OUTPUT_CHARS {
        return output.to_owned();
    }
    // Find the last valid char boundary at or before MAX_OUTPUT_CHARS
    let truncated = if output.is_char_boundary(MAX_OUTPUT_CHARS) {
        &output[..MAX_OUTPUT_CHARS]
    } else {
        let idx = output[..MAX_OUTPUT_CHARS]
            .char_indices()
            .last()
            .map(|(i, _)| i)
            .unwrap_or(0);
        &output[..idx]
    };
    format!("{truncated}\n... [output truncated]")
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Run rkhunter in report-warnings-only mode and persist results.
///
/// Executes `sudo rkhunter --check --skip-keypress --report-warnings-only`
/// and parses the output for warning lines.
pub async fn run_rkhunter(
    db: &PgPool,
    rkhunter_path: &str,
    timeout_secs: u64,
    initiated_by: Option<Uuid>,
) -> Result<RootkitScan, AppError> {
    let scan = create_scan(db, "rkhunter", initiated_by).await?;
    execute_rkhunter(db, rkhunter_path, timeout_secs, scan.id).await
}

/// Run rkhunter for a scan recorded by [`create_scan`] and record the
/// outcome. The row always leaves the `running` state.
pub async fn execute_rkhunter(
    db: &PgPool,
    rkhunter_path: &str,
    timeout_secs: u64,
    scan_id: i64,
) -> Result<RootkitScan, AppError> {
    let result = execute_rkhunter_inner(db, rkhunter_path, timeout_secs, scan_id).await;
    fail_if_err(db, scan_id, &result).await;
    // Every completed scan, scheduled or started by hand (REST, MCP), is
    // compared with the baseline and alerts on what is new.
    if let Ok(scan) = &result {
        if scan.status == "completed" {
            crate::services::security_alerts::after_rootkit_scan(db, "rkhunter", scan.id, &scan.findings).await;
        }
    }
    result
}

async fn execute_rkhunter_inner(
    db: &PgPool,
    rkhunter_path: &str,
    timeout_secs: u64,
    scan_id: i64,
) -> Result<RootkitScan, AppError> {
    let timer = Instant::now();

    // Execute rkhunter.
    let result = tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        crate::sudo::Sudo::new()
            .arg(rkhunter_path)
            .arg("--check")
            .arg("--skip-keypress")
            .arg("--report-warnings-only")
            .kill_on_drop(true)
            .output(),
    )
    .await;

    let (status, raw_output, _exit_code) = match result {
        Ok(Ok(output)) => {
            let code = output.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let combined = if stderr.is_empty() {
                stdout
            } else {
                format!("{stdout}\n--- STDERR ---\n{stderr}")
            };
            // A missing binary is NOT a clean scan: `sudo <path>` prints
            // "command not found" and produces zero findings, which used to be
            // recorded as `completed` with 0 warnings.
            match scanner_binary::missing_binary("rkhunter", rkhunter_path, Some(code), &combined) {
                Some(msg) => {
                    tracing::warn!(scanner = "rkhunter", path = %rkhunter_path, "scanner binary is not installed");
                    ("failed".to_owned(), msg, -1)
                }
                None => ("completed".to_owned(), combined, code),
            }
        }
        Ok(Err(e)) => {
            let msg = format!("failed to execute rkhunter: {e}");
            ("failed".to_owned(), msg, -1)
        }
        Err(_) => {
            let msg = format!("rkhunter timed out after {timeout_secs}s");
            ("failed".to_owned(), msg, -1)
        }
    };

    // A failed run has no findings to report — parsing its error text could
    // otherwise surface phantom warnings.
    let findings = if status == "failed" {
        Vec::new()
    } else {
        parse_rkhunter_findings(&raw_output)
    };
    let warnings_count = findings.len() as i32;
    // rkhunter exits 1 for any warning; only rootkit detections are
    // infections, the rest are warnings to review.
    let infected_count = if status == "failed" {
        0
    } else {
        count_infections(&findings, &raw_output)
    };
    let elapsed = timer.elapsed().as_secs() as i32;

    let findings_json =
        serde_json::to_value(&findings).unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));
    let capped = cap_output(&raw_output);

    let updated = sqlx::query_as::<_, RootkitScan>(
        r#"
        UPDATE rootkit_scans
        SET status = $1, warnings_count = $2, infected_count = $3,
            findings = $4, raw_output = $5, completed_at = NOW(),
            duration_secs = $6
        WHERE id = $7
        RETURNING *
        "#,
    )
    .bind(&status)
    .bind(warnings_count)
    .bind(infected_count)
    .bind(&findings_json)
    .bind(&capped)
    .bind(elapsed)
    .bind(scan_id)
    .fetch_one(db)
    .await?;

    Ok(updated)
}

/// Run chkrootkit in quiet mode and persist results.
///
/// Executes `sudo chkrootkit -q` which only outputs suspicious findings.
pub async fn run_chkrootkit(
    db: &PgPool,
    chkrootkit_path: &str,
    timeout_secs: u64,
    initiated_by: Option<Uuid>,
) -> Result<RootkitScan, AppError> {
    let scan = create_scan(db, "chkrootkit", initiated_by).await?;
    execute_chkrootkit(db, chkrootkit_path, timeout_secs, scan.id).await
}

/// Run chkrootkit for a scan recorded by [`create_scan`] and record the
/// outcome. The row always leaves the `running` state.
pub async fn execute_chkrootkit(
    db: &PgPool,
    chkrootkit_path: &str,
    timeout_secs: u64,
    scan_id: i64,
) -> Result<RootkitScan, AppError> {
    let result = execute_chkrootkit_inner(db, chkrootkit_path, timeout_secs, scan_id).await;
    fail_if_err(db, scan_id, &result).await;
    // Every completed scan, scheduled or started by hand (REST, MCP), is
    // compared with the baseline and alerts on what is new.
    if let Ok(scan) = &result {
        if scan.status == "completed" {
            crate::services::security_alerts::after_rootkit_scan(db, "chkrootkit", scan.id, &scan.findings).await;
        }
    }
    result
}

async fn execute_chkrootkit_inner(
    db: &PgPool,
    chkrootkit_path: &str,
    timeout_secs: u64,
    scan_id: i64,
) -> Result<RootkitScan, AppError> {
    let timer = Instant::now();

    // Execute chkrootkit.
    let result = tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        crate::sudo::Sudo::new().arg(chkrootkit_path).arg("-q").kill_on_drop(true).output(),
    )
    .await;

    let (status, raw_output) = match result {
        Ok(Ok(output)) => {
            let code = output.status.code();
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let combined = if stderr.is_empty() {
                stdout
            } else {
                format!("{stdout}\n--- STDERR ---\n{stderr}")
            };
            match scanner_binary::missing_binary("chkrootkit", chkrootkit_path, code, &combined) {
                Some(msg) => {
                    tracing::warn!(scanner = "chkrootkit", path = %chkrootkit_path, "scanner binary is not installed");
                    ("failed".to_owned(), msg)
                }
                None => ("completed".to_owned(), combined),
            }
        }
        Ok(Err(e)) => {
            let msg = format!("failed to execute chkrootkit: {e}");
            ("failed".to_owned(), msg)
        }
        Err(_) => {
            let msg = format!("chkrootkit timed out after {timeout_secs}s");
            ("failed".to_owned(), msg)
        }
    };

    let findings = if status == "failed" {
        Vec::new()
    } else {
        drop_benign_chkrootkit(parse_chkrootkit_findings(&raw_output))
    };
    let warnings_count = findings.len() as i32;
    // Only INFECTED / "Possible ... Rootkit installed" lines are infections;
    // suspicious files, sniffer notes and LKM warnings are warnings.
    let infected_count = count_infections(&findings, "");
    let elapsed = timer.elapsed().as_secs() as i32;

    let findings_json =
        serde_json::to_value(&findings).unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));
    let capped = cap_output(&raw_output);

    let updated = sqlx::query_as::<_, RootkitScan>(
        r#"
        UPDATE rootkit_scans
        SET status = $1, warnings_count = $2, infected_count = $3,
            findings = $4, raw_output = $5, completed_at = NOW(),
            duration_secs = $6
        WHERE id = $7
        RETURNING *
        "#,
    )
    .bind(&status)
    .bind(warnings_count)
    .bind(infected_count)
    .bind(&findings_json)
    .bind(&capped)
    .bind(elapsed)
    .bind(scan_id)
    .fetch_one(db)
    .await?;

    Ok(updated)
}

/// The scanners a rootkit scan can use.
pub const SCANNERS: &[&str] = &["rkhunter", "chkrootkit"];

/// Record a new scan as `running` (the route answers with it at once and
/// runs the scanner in the background).
pub async fn create_scan(
    db: &PgPool,
    scanner: &str,
    initiated_by: Option<Uuid>,
) -> Result<RootkitScan, AppError> {
    if !SCANNERS.contains(&scanner) {
        return Err(AppError::Validation(
            "scanner must be 'rkhunter' or 'chkrootkit'".to_owned(),
        ));
    }
    let scan = sqlx::query_as::<_, RootkitScan>(
        r#"
        INSERT INTO rootkit_scans
            (scanner, status, warnings_count, infected_count, findings,
             started_at, initiated_by)
        VALUES ($1, 'running', 0, 0, '[]'::jsonb, $2, $3)
        RETURNING *
        "#,
    )
    .bind(scanner)
    .bind(Utc::now())
    .bind(initiated_by)
    .fetch_one(db)
    .await?;
    Ok(scan)
}

/// The scan of `scanner` currently running, if any (a second request joins
/// it instead of starting the same scanner twice).
pub async fn running_scan(
    db: &PgPool,
    scanner: &str,
    timeout_secs: u64,
) -> Result<Option<RootkitScan>, AppError> {
    let scan = sqlx::query_as::<_, RootkitScan>(
        r#"
        SELECT * FROM rootkit_scans
        WHERE scanner = $1 AND status = 'running'
          AND started_at > NOW() - make_interval(secs => $2)
        ORDER BY started_at DESC
        LIMIT 1
        "#,
    )
    .bind(scanner)
    .bind(crate::services::scan_jobs::running_window_secs(timeout_secs))
    .fetch_optional(db)
    .await?;
    Ok(scan)
}

/// One scan by id (the page polls it while it runs).
pub async fn get_scan(db: &PgPool, id: i64) -> Result<RootkitScan, AppError> {
    sqlx::query_as::<_, RootkitScan>("SELECT * FROM rootkit_scans WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)
}

/// A scan whose run returned an error must not stay `running`.
async fn fail_if_err(db: &PgPool, scan_id: i64, result: &Result<RootkitScan, AppError>) {
    if let Err(e) = result {
        let _ = sqlx::query(
            "UPDATE rootkit_scans SET status = 'failed', raw_output = $2, completed_at = NOW() \
             WHERE id = $1 AND status = 'running'",
        )
        .bind(scan_id)
        .bind(format!("Scan failed: {e}"))
        .execute(db)
        .await;
    }
}

/// Get the latest completed rootkit scan (from any scanner).
pub async fn get_latest(db: &PgPool) -> Result<Option<RootkitScan>, AppError> {
    let scan = sqlx::query_as::<_, RootkitScan>(
        r#"
        SELECT * FROM rootkit_scans
        WHERE status <> 'running'
        ORDER BY completed_at DESC
        LIMIT 1
        "#,
    )
    .fetch_optional(db)
    .await?;

    Ok(scan)
}

/// List rootkit scan history, most recent first.
pub async fn list_scans(db: &PgPool, limit: i64) -> Result<Vec<RootkitScan>, AppError> {
    let limit = limit.clamp(1, 200);

    let scans = sqlx::query_as::<_, RootkitScan>(
        r#"
        SELECT * FROM rootkit_scans
        ORDER BY started_at DESC
        LIMIT $1
        "#,
    )
    .bind(limit)
    .fetch_all(db)
    .await?;

    Ok(scans)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rkhunter_warnings_typical() {
        let output = "\
/usr/bin/lwp-request                             [ Warning ]
Warning: The command '/usr/bin/lwp-request' has been replaced by a script
Checking for rootkits...
  Performing check of known rootkit files and directories
";
        let findings = parse_rkhunter_findings(output);
        assert_eq!(findings.len(), 2);
        assert!(findings[0].contains("Warning"));
        assert!(findings[1].contains("Warning:"));
    }

    #[test]
    fn parse_rkhunter_no_warnings() {
        let output = "System checks summary\nNo warnings found\n";
        let findings = parse_rkhunter_findings(output);
        assert!(findings.is_empty());
    }

    #[test]
    fn parse_chkrootkit_with_findings() {
        let output = "INFECTED: possible rootkit in /usr/bin/something\nSuspicious file found\n";
        let findings = parse_chkrootkit_findings(output);
        assert_eq!(findings.len(), 2);
    }

    #[test]
    fn benign_chkrootkit_lines_dropped() {
        let raw = "WARNING: The following suspicious files and directories were found:\n\
                   /usr/lib/python3/dist-packages/twisted/newsfragments/.gitignore\n\
                   /home/x/node_modules/a/.npmignore\n\
                   WARNING: Potential bindshell installed: infected ports: 465\n\
                   WARNING: Output from ifpromisc:\n\
                   /tmp/.x/backdoor\n";
        let kept = drop_benign_chkrootkit(parse_chkrootkit_findings(raw));
        assert_eq!(kept, vec!["WARNING: Output from ifpromisc:".to_owned(), "/tmp/.x/backdoor".to_owned()]);
        let clean = "WARNING: The following suspicious files and directories were found:\n/usr/share/doc/a/.keep\n";
        assert!(drop_benign_chkrootkit(parse_chkrootkit_findings(clean)).is_empty());
    }

    #[test]
    fn parse_chkrootkit_clean() {
        let output = "";
        let findings = parse_chkrootkit_findings(output);
        assert!(findings.is_empty());
    }

    /// `rkhunter --check --skip-keypress --report-warnings-only` on a fresh
    /// Ubuntu 24.04 VM / LXC container: five warnings, no rootkit.
    const RKHUNTER_VM_WARNINGS: &str = "\
Warning: The kernel modules directory '/lib/modules' is missing or empty.
Warning: The SSH and rkhunter configuration options should be the same:
         SSH configuration option 'PermitRootLogin': yes
         Rkhunter configuration option 'ALLOW_SSH_ROOT_USER': no
Warning: Hidden file found: /etc/.updated: ASCII text
Warning: Hidden file found: /etc/.resolv.conf.systemd-resolved.bak: ASCII text
Warning: Suspicious file types found in /dev:
         /dev/shm/PostgreSQL.2913418838: data
";

    #[test]
    fn rkhunter_plain_warnings_are_not_infections() {
        let findings = parse_rkhunter_findings(RKHUNTER_VM_WARNINGS);
        assert_eq!(findings.len(), 5);
        assert!(findings.iter().all(|f| !is_infection(f)));
        assert_eq!(count_infections(&findings, RKHUNTER_VM_WARNINGS), 0);
    }

    #[test]
    fn rkhunter_rootkit_detections_are_infections() {
        let output = "\
Warning: The command '/usr/bin/lwp-request' has been replaced by a script: /usr/bin/lwp-request: Perl script text executable
    Checking for Ebury - SSH Rootkit...                      [ Found ]
Warning: Ebury - SSH Rootkit                                 [ Warning ]
         Found file '/lib/x86_64-linux-gnu/libns2.so'

System checks summary
=====================
Rootkit checks...
    Rootkits checked : 498
    Possible rootkits: 1
    Rootkit names    : Ebury - SSH Rootkit
";
        let findings = parse_rkhunter_findings(output);
        assert_eq!(findings.len(), 3);
        assert!(!is_infection(&findings[0]));
        assert!(is_infection(&findings[1]));
        assert_eq!(rkhunter_possible_rootkits(output), Some(1));
        // Two lines about the same rootkit; never fewer than the summary.
        assert_eq!(count_infections(&findings, output), 2);
        assert_eq!(count_infections(&[], output), 1);
    }

    #[test]
    fn chkrootkit_only_infected_lines_count() {
        // `chkrootkit -q` (0.58b, Ubuntu 24.04) on a VM running Postfix.
        let output = "\
WARNING: The following suspicious files and directories were found:
/usr/lib/python3/dist-packages/fail2ban/tests/files/config/apache-auth/basic/file/.htaccess
/usr/lib/debug/.build-id
WARNING: Output from ifpromisc:
lo: not promisc and no packet sniffer sockets
eth0: PACKET SNIFFER(/usr/lib/systemd/systemd-networkd[612])
chkproc: Warning: Possible LKM Trojan installed
Checking `bindshell'... INFECTED (PORTS:  465)
INFECTED: Possible Malicious Linux.Xor.DDoS installed
Warning: Possible Showtee Rootkit installed
";
        let findings = parse_chkrootkit_findings(output);
        assert_eq!(findings.len(), 9, "{findings:?}");
        assert!(!findings.iter().any(|f| f.contains("not promisc")));
        let infected: Vec<&String> = findings.iter().filter(|f| is_infection(f)).collect();
        assert_eq!(infected.len(), 2, "{infected:?}");
        assert!(infected[0].contains("Xor.DDoS"));
        assert!(infected[1].contains("Showtee"));
        assert_eq!(count_infections(&findings, ""), 2);
    }

    #[test]
    fn bindshell_on_other_ports_is_an_infection() {
        assert!(is_infection("Checking `bindshell'... INFECTED (PORTS:  465 31337)"));
        assert!(!is_infection("Checking `bindshell'... INFECTED (PORTS:  465)"));
        assert!(is_infection("INFECTED (PORTS: 1524)"));
    }

    #[test]
    fn cap_output_under_limit() {
        let short = "hello";
        assert_eq!(cap_output(short), short);
    }

    #[test]
    fn cap_output_over_limit() {
        let long = "x".repeat(MAX_OUTPUT_CHARS + 500);
        let capped = cap_output(&long);
        assert!(capped.len() <= MAX_OUTPUT_CHARS + 30);
        assert!(capped.contains("[output truncated]"));
    }

    #[test]
    fn classify_known_safe_nginx() {
        let findings = vec![
            "Warning: Hidden file found: /var/cache/nginx/fastcgi_temp".to_owned(),
            "Warning: Hidden file found: /var/run/nginx.pid".to_owned(),
            "Warning: Something actually suspicious".to_owned(),
        ];
        let classified = classify_findings(&findings);
        assert_eq!(classified.len(), 3);
        assert!(classified[0].known_safe);
        assert!(classified[0].reason.as_deref().unwrap().contains("Nginx"));
        assert!(classified[1].known_safe);
        assert!(!classified[2].known_safe);
        assert!(classified[2].reason.is_none());
    }

    #[test]
    fn classify_all_safe() {
        let findings = vec![
            "Warning: Hidden file found: /etc/.updated".to_owned(),
            "Warning: Hidden file found: /etc/.resolv.conf.systemd-resolved".to_owned(),
        ];
        let classified = classify_findings(&findings);
        assert!(classified.iter().all(|c| c.known_safe));
    }

    #[test]
    fn classify_empty() {
        let classified = classify_findings(&[]);
        assert!(classified.is_empty());
    }
}
