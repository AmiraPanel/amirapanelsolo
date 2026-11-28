//! Shared plumbing for the security scanners (ClamAV, Lynis, rkhunter,
//! chkrootkit) that run as background jobs. Port of Pro's
//! `services::scan_jobs`.
//!
//! A scan can take many minutes, longer than nginx in front of the panel
//! keeps a request open. The routes therefore insert the job row
//! (`status = 'running'`), hand the work to a spawned task and answer at
//! once; the page polls the row until it is `completed` or `failed`.
//!
//! Solo is one process (API and background tasks together), so a row still
//! `running` when the panel starts belongs to a scan that died with the
//! previous process: [`fail_interrupted_jobs`] marks them all failed.

use sqlx::PgPool;

/// Message stored on a job that never finished.
pub const INTERRUPTED: &str =
    "Interrupted: the panel service restarted while this scan was running. Run it again.";

/// The statements that fail interrupted jobs, one per scanner table. Each
/// binds the message as `$1` and only touches rows still `running`.
#[must_use]
pub fn interrupted_job_statements() -> [&'static str; 3] {
    [
        "UPDATE virus_scans SET status = 'failed', output = $1, completed_at = NOW() \
         WHERE status = 'running'",
        "UPDATE lynis_audits SET status = 'failed', raw_log = $1, completed_at = NOW() \
         WHERE status = 'running'",
        "UPDATE rootkit_scans SET status = 'failed', raw_output = $1, completed_at = NOW() \
         WHERE status = 'running'",
    ]
}

/// Mark every `running` scan row as failed. Called once at startup, before
/// any new job can be started. Errors are logged, never fatal.
pub async fn fail_interrupted_jobs(db: &PgPool) {
    for sql in interrupted_job_statements() {
        match sqlx::query(sql).bind(INTERRUPTED).execute(db).await {
            Ok(r) if r.rows_affected() > 0 => {
                tracing::warn!(rows = r.rows_affected(), "marked interrupted security scans as failed");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "could not mark interrupted security scans"),
        }
    }
}

/// How long a `running` row may be joined by a second request instead of
/// starting another run: the scanner timeout plus two minutes.
#[must_use]
pub fn running_window_secs(timeout_secs: u64) -> f64 {
    i64::try_from(timeout_secs).unwrap_or(86_400).saturating_add(120) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_statements_only_touch_running_rows() {
        let sql = interrupted_job_statements();
        for (s, table) in sql.iter().zip(["virus_scans", "lynis_audits", "rootkit_scans"]) {
            assert!(s.contains(&format!("UPDATE {table} ")), "{s}");
            assert!(s.contains("status = 'failed'"), "{s}");
            assert!(s.trim_end().ends_with("WHERE status = 'running'"), "{s}");
            assert!(s.contains("$1"), "{s}");
            assert!(s.contains("completed_at = NOW()"), "{s}");
        }
    }

    #[test]
    fn running_window_adds_a_margin() {
        assert_eq!(running_window_secs(600), 720.0);
        assert_eq!(running_window_secs(u64::MAX), (86_400 + 120) as f64);
    }
}
