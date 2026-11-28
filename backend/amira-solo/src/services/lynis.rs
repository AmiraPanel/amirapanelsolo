//! Lynis security audit service.
//!
//! Wraps `sudo lynis audit system` to perform system-level security audits.
//! Results (hardening index, warnings, suggestions) are parsed from the
//! output and persisted in the `lynis_audits` table.  All commands use
//! argument arrays (never shell strings) to prevent injection.

use std::time::{Duration, Instant};

use chrono::Utc;
use sqlx::PgPool;
use tokio::process::Command;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::security::LynisAudit;
use crate::services::scanner_binary;

/// Maximum characters retained from raw audit output.
const MAX_OUTPUT_CHARS: usize = 10_000;

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

/// Extract the hardening index from Lynis output.
///
/// Looks for a line matching `Hardening index : NN` (with possible brackets).
fn parse_hardening_index(output: &str) -> Option<i32> {
    for line in output.lines() {
        let trimmed = line.trim();
        // Lynis formats this as "Hardening index : [NN] [...]" or
        // "Hardening index : NN"
        if trimmed.contains("Hardening index") {
            // Try to extract the numeric value after the colon.
            if let Some(after_colon) = trimmed.split(':').nth(1) {
                let cleaned = after_colon
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                // Take first whitespace-delimited token.
                if let Some(num_str) = cleaned.split_whitespace().next() {
                    if let Ok(n) = num_str.parse::<i32>() {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

/// Extract warning lines from Lynis output.
///
/// Warnings are lines starting with "! " or containing "[WARNING]".
fn parse_warnings(output: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("! ") || trimmed.contains("[WARNING]") {
            warnings.push(trimmed.to_owned());
        }
    }
    warnings
}

/// Extract suggestion lines from Lynis output.
///
/// Suggestions are lines containing "[SUGGESTION]" or starting with "- "
/// within suggestion sections.
fn parse_suggestions(output: &str) -> Vec<String> {
    let mut suggestions = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.contains("[SUGGESTION]") {
            suggestions.push(trimmed.to_owned());
        }
    }
    suggestions
}

/// Count lines that appear to be test results (lines with "[" brackets
/// indicating test output).
fn count_tests_performed(output: &str) -> i32 {
    output
        .lines()
        .filter(|line| {
            let t = line.trim();
            (t.starts_with('[') || t.starts_with("- "))
                && (t.contains("[ OK ]")
                    || t.contains("[ WARNING ]")
                    || t.contains("[ FOUND ]")
                    || t.contains("[ NOT FOUND ]")
                    || t.contains("[ SUGGESTION ]")
                    || t.contains("[ NONE ]")
                    || t.contains("[ DONE ]"))
        })
        .count() as i32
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

/// Record a new audit as `running` (the route answers with it at once and
/// runs [`execute_audit`] in the background).
pub async fn create_audit(db: &PgPool, initiated_by: Option<Uuid>) -> Result<LynisAudit, AppError> {
    let audit = sqlx::query_as::<_, LynisAudit>(
        r#"
        INSERT INTO lynis_audits
            (status, hardening_index, warnings_count, suggestions_count,
             tests_performed, warnings, suggestions, started_at, initiated_by)
        VALUES ('running', NULL, 0, 0, 0, '[]'::jsonb, '[]'::jsonb, $1, $2)
        RETURNING *
        "#,
    )
    .bind(Utc::now())
    .bind(initiated_by)
    .fetch_one(db)
    .await?;
    Ok(audit)
}

/// The audit currently running, if any (started less than the timeout plus
/// a margin ago). Lynis refuses to run twice at once (PID file), so a second
/// request joins the running audit instead of starting another.
pub async fn running_audit(db: &PgPool, timeout_secs: u64) -> Result<Option<LynisAudit>, AppError> {
    let audit = sqlx::query_as::<_, LynisAudit>(
        r#"
        SELECT * FROM lynis_audits
        WHERE status = 'running' AND started_at > NOW() - make_interval(secs => $1)
        ORDER BY started_at DESC
        LIMIT 1
        "#,
    )
    .bind(crate::services::scan_jobs::running_window_secs(timeout_secs))
    .fetch_optional(db)
    .await?;
    Ok(audit)
}

/// Run a Lynis system audit and wait for it (weekly schedule, MCP).
///
/// Inserts a record with status `running`, executes `sudo lynis audit system
/// --no-colors --quick`, parses the output for the hardening index, warnings,
/// and suggestions, then updates the record.
pub async fn run_audit(
    db: &PgPool,
    lynis_path: &str,
    timeout_secs: u64,
    initiated_by: Option<Uuid>,
) -> Result<LynisAudit, AppError> {
    let audit = create_audit(db, initiated_by).await?;
    execute_audit(db, lynis_path, timeout_secs, audit.id).await
}

/// Run Lynis for an audit recorded by [`create_audit`] and record the
/// outcome. The row always leaves the `running` state.
pub async fn execute_audit(
    db: &PgPool,
    lynis_path: &str,
    timeout_secs: u64,
    audit_id: i64,
) -> Result<LynisAudit, AppError> {
    let result = execute_audit_inner(db, lynis_path, timeout_secs, audit_id).await;
    if let Err(e) = &result {
        let _ = sqlx::query(
            "UPDATE lynis_audits SET status = 'failed', raw_log = $2, completed_at = NOW() \
             WHERE id = $1 AND status = 'running'",
        )
        .bind(audit_id)
        .bind(format!("Audit failed: {e}"))
        .execute(db)
        .await;
    }
    result
}

async fn execute_audit_inner(
    db: &PgPool,
    lynis_path: &str,
    timeout_secs: u64,
    audit_id: i64,
) -> Result<LynisAudit, AppError> {
    let timer = Instant::now();

    // Execute Lynis.
    let result = tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        crate::sudo::Sudo::new()
            .arg(lynis_path)
            .arg("audit")
            .arg("system")
            .arg("--no-colors")
            .arg("--quick")
            .kill_on_drop(true)
            .output(),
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
            // Lynis may exit with non-zero for warnings -- still a valid
            // result. A MISSING binary is not: "command not found" is a
            // failed audit, never a completed one with 0 warnings.
            match scanner_binary::missing_binary("lynis", lynis_path, code, &combined) {
                Some(msg) => {
                    tracing::warn!(scanner = "lynis", path = %lynis_path, "scanner binary is not installed");
                    ("failed".to_owned(), msg)
                }
                None => ("completed".to_owned(), combined),
            }
        }
        Ok(Err(e)) => {
            let msg = format!("failed to execute lynis: {e}");
            ("failed".to_owned(), msg)
        }
        Err(_) => {
            let msg = format!("lynis timed out after {timeout_secs}s");
            ("failed".to_owned(), msg)
        }
    };

    // Parse results from the raw output. A failed audit has nothing to parse
    // (an error message must not read as a clean pass).
    let failed = status == "failed";
    let hardening_index = if failed {
        None
    } else {
        parse_hardening_index(&raw_output)
    };
    let warnings = if failed {
        Vec::new()
    } else {
        parse_warnings(&raw_output)
    };
    let suggestions = if failed {
        Vec::new()
    } else {
        parse_suggestions(&raw_output)
    };
    let tests_performed = if failed {
        0
    } else {
        count_tests_performed(&raw_output)
    };
    let elapsed = timer.elapsed().as_secs() as i32;

    let warnings_json =
        serde_json::to_value(&warnings).unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));
    let suggestions_json =
        serde_json::to_value(&suggestions).unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));
    let capped = cap_output(&raw_output);

    // Update the audit record.
    let updated = sqlx::query_as::<_, LynisAudit>(
        r#"
        UPDATE lynis_audits
        SET status = $1, hardening_index = $2, warnings_count = $3,
            suggestions_count = $4, tests_performed = $5, warnings = $6,
            suggestions = $7, raw_log = $8, completed_at = NOW(),
            duration_secs = $9
        WHERE id = $10
        RETURNING *
        "#,
    )
    .bind(&status)
    .bind(hardening_index)
    .bind(warnings.len() as i32)
    .bind(suggestions.len() as i32)
    .bind(tests_performed)
    .bind(&warnings_json)
    .bind(&suggestions_json)
    .bind(&capped)
    .bind(elapsed)
    .bind(audit_id)
    .fetch_one(db)
    .await?;

    Ok(updated)
}

/// Get the latest completed Lynis audit.
pub async fn get_latest(db: &PgPool) -> Result<Option<LynisAudit>, AppError> {
    let audit = sqlx::query_as::<_, LynisAudit>(
        r#"
        SELECT * FROM lynis_audits
        WHERE status <> 'running'
        ORDER BY completed_at DESC
        LIMIT 1
        "#,
    )
    .fetch_optional(db)
    .await?;

    Ok(audit)
}

/// List audit history, most recent first.
pub async fn list_audits(db: &PgPool, limit: i64) -> Result<Vec<LynisAudit>, AppError> {
    let limit = limit.clamp(1, 200);

    let audits = sqlx::query_as::<_, LynisAudit>(
        r#"
        SELECT * FROM lynis_audits
        ORDER BY started_at DESC
        LIMIT $1
        "#,
    )
    .bind(limit)
    .fetch_all(db)
    .await?;

    Ok(audits)
}

/// Get a single audit by ID.
pub async fn get_audit(db: &PgPool, id: i64) -> Result<LynisAudit, AppError> {
    let audit = sqlx::query_as::<_, LynisAudit>("SELECT * FROM lynis_audits WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)?;

    Ok(audit)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hardening_index_standard() {
        let output = "  Hardening index : 67 [#############       ]\n";
        assert_eq!(parse_hardening_index(output), Some(67));
    }

    #[test]
    fn parse_hardening_index_bracketed() {
        let output = "  Hardening index : [72]\n";
        assert_eq!(parse_hardening_index(output), Some(72));
    }

    #[test]
    fn parse_hardening_index_missing() {
        let output = "No hardening info here\n";
        assert_eq!(parse_hardening_index(output), None);
    }

    #[test]
    fn parse_warnings_typical() {
        let output = "  ! Found some issue [WARNING]\n  - Some suggestion\n  ! Another warning\n";
        let warnings = parse_warnings(output);
        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].contains("WARNING"));
        assert!(warnings[1].starts_with("! "));
    }

    #[test]
    fn parse_suggestions_typical() {
        let output = "  - Configure firewall [SUGGESTION]\n  - Update packages [SUGGESTION]\n";
        let suggestions = parse_suggestions(output);
        assert_eq!(suggestions.len(), 2);
    }

    #[test]
    fn cap_output_under_limit() {
        let short = "hello world";
        assert_eq!(cap_output(short), short);
    }

    #[test]
    fn cap_output_over_limit() {
        let long = "x".repeat(MAX_OUTPUT_CHARS + 500);
        let capped = cap_output(&long);
        assert!(capped.len() <= MAX_OUTPUT_CHARS + 30);
        assert!(capped.contains("[output truncated]"));
    }
}
