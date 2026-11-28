//! Owner alerts for security findings: rootkit scanner findings, suspicious
//! processes, a Lynis hardening-score drop and malware found by a scheduled
//! ClamAV scan.
//!
//! Like the RBL alerts (`rbl_alerts`), each finding becomes a security event
//! that goes to every notification channel whose severity and event filters
//! want it (`notifications::channel_accepts`). Incidents (severity high) also
//! reach the owner's account email when no channel is configured at all.
//!
//! De-duplication is by change, not by run:
//! - rootkit: only findings not already reported for that scanner (known-safe
//!   rkhunter noise is ignored); a finding that goes away and comes back is
//!   reported again;
//! - malware: only infected files not already reported for that schedule;
//! - processes: once per process (one open detection row per process);
//! - Lynis: when an audit scores lower than the previous one.
//!
//! What was last reported lives in `panel_settings` (category
//! `security_alerts`), so a panel restart does not repeat alerts.

use std::collections::BTreeSet;

use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::security::{SecurityEvent, SuspiciousProcess};

/// Event type of rootkit scanner findings (the settings page's filter name).
pub const EVENT_ROOTKIT: &str = "rootkit_found";
/// Event type of a suspicious process.
pub const EVENT_PROCESS: &str = "suspicious_process";
/// Event type of a Lynis hardening-score drop.
pub const EVENT_LYNIS_DROP: &str = "lynis_score_drop";
/// Event type of malware found by a scheduled scan.
pub const EVENT_MALWARE: &str = "malware_detected";

/// `panel_settings` category of the de-duplication state.
const STATE_CATEGORY: &str = "security_alerts";

/// Most items listed in one message.
const MAX_LISTED: usize = 20;

/// One alert, ready to record and send.
#[derive(Debug, Clone)]
pub struct Alert {
    pub event_type: &'static str,
    pub severity: &'static str,
    pub source: &'static str,
    pub account_id: Option<Uuid>,
    pub details: serde_json::Value,
    pub subject: String,
    pub body: String,
}

/// Record the alert as a security event and hand it to the channels.
pub async fn raise(db: &PgPool, alert: &Alert) -> Result<(), AppError> {
    let event = sqlx::query_as::<_, SecurityEvent>(
        r#"
        INSERT INTO security_events
            (event_type, severity, source, account_id, details, created_at)
        VALUES ($1, $2, $3, $4, $5, NOW())
        RETURNING id, event_type, severity, source, account_id, ip_address,
                  details, acknowledged, created_at
        "#,
    )
    .bind(alert.event_type)
    .bind(alert.severity)
    .bind(alert.source)
    .bind(alert.account_id)
    .bind(&alert.details)
    .fetch_one(db)
    .await?;

    let owner_fallback = matches!(alert.severity, "high" | "critical");
    crate::services::notifications::deliver(db, &event, &alert.subject, &alert.body, owner_fallback)
        .await?;
    tracing::warn!(event_type = alert.event_type, source = alert.source, "security alert raised");
    Ok(())
}

/// [`raise`], logging instead of failing: an alert problem must never break
/// the scan that found it.
pub async fn raise_or_log(db: &PgPool, alert: &Alert) {
    if let Err(e) = raise(db, alert).await {
        tracing::error!(event_type = alert.event_type, error = %e, "failed to send security alert");
    }
}

// ---------------------------------------------------------------------------
// De-duplication state
// ---------------------------------------------------------------------------

/// The set last reported under `key` (empty when none).
async fn reported(db: &PgPool, key: &str) -> BTreeSet<String> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
            .bind(key)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    value
        .and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

/// Remember `items` as the current state under `key`.
async fn remember(db: &PgPool, key: &str, items: &BTreeSet<String>) -> Result<(), AppError> {
    let value = serde_json::to_string(items).unwrap_or_else(|_| "[]".to_owned());
    sqlx::query(
        "INSERT INTO panel_settings (key, value, category, updated_at) \
         VALUES ($1, $2, $3, NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(key)
    .bind(value)
    .bind(STATE_CATEGORY)
    .execute(db)
    .await?;
    Ok(())
}

/// Items of `now` that were not in `before`.
#[must_use]
pub fn new_items(before: &BTreeSet<String>, now: &BTreeSet<String>) -> Vec<String> {
    now.difference(before).cloned().collect()
}

/// Compare `now` with what was last reported under `key`, store `now` and
/// return the new items. A storage error is logged and treated as "nothing
/// new" only for the store; the comparison still happens.
async fn diff_and_remember(db: &PgPool, key: &str, now: &BTreeSet<String>) -> Vec<String> {
    let before = reported(db, key).await;
    let fresh = new_items(&before, now);
    if before != *now {
        if let Err(e) = remember(db, key, now).await {
            tracing::warn!(key, error = %e, "could not store security alert state");
        }
    }
    fresh
}

fn list(items: &[String]) -> String {
    let mut out: String = items
        .iter()
        .take(MAX_LISTED)
        .map(|i| format!("  - {i}\n"))
        .collect();
    if items.len() > MAX_LISTED {
        out.push_str(&format!("  ... and {} more\n", items.len() - MAX_LISTED));
    }
    out
}

// ---------------------------------------------------------------------------
// Rootkit scanners
// ---------------------------------------------------------------------------

/// Message for new rootkit findings. A rootkit or malware detection is an
/// incident (high); plain scanner warnings (a missing `/lib/modules` in a
/// container, changed file properties after an update) are medium.
#[must_use]
pub fn rootkit_alert(scanner: &str, scan_id: i64, fresh: &[String], total: usize) -> Alert {
    let detections: Vec<String> = fresh
        .iter()
        .filter(|f| crate::services::rootkit_scanner::is_infection(f))
        .cloned()
        .collect();
    let infected = !detections.is_empty();
    Alert {
        event_type: EVENT_ROOTKIT,
        severity: if infected { "high" } else { "medium" },
        source: "rootkit_checker",
        account_id: None,
        details: serde_json::json!({
            "scanner": scanner,
            "scan_id": scan_id,
            "new_findings": fresh,
            "new_detections": detections,
            "warnings_count": total,
        }),
        subject: if infected {
            format!(
                "[Amira] {scanner} reported {} possible rootkit/malware detection(s)",
                detections.len()
            )
        } else {
            format!("[Amira] {scanner} found {} new warning(s)", fresh.len())
        },
        body: format!(
            "The weekly {scanner} scan reported {} finding(s) not seen before:\n{}\n{}\
             Review them in Security > Rootkit Scanner. A warning after a package \
             update is often harmless (run `rkhunter --propupd` once you have \
             checked it); an unknown hidden file or a modified system binary is not.\n\n\
             You will not be told about these findings again unless they go away and come back.",
            fresh.len(),
            list(fresh),
            if infected {
                format!(
                    "{} of them name a rootkit or malware: treat the server as possibly \
                     compromised until you have checked them.\n\n",
                    detections.len()
                )
            } else {
                String::new()
            },
        ),
    }
}

/// What a scan reports: everything new, or on the first scan (`first`) only
/// rootkit / malware detections. Pure.
fn baseline_findings(first: bool, fresh: Vec<String>) -> Vec<String> {
    if !first {
        return fresh;
    }
    fresh.into_iter().filter(|f| crate::services::rootkit_scanner::is_infection(f)).collect()
}

/// After a scheduled rootkit scan: alert on findings not reported before for
/// this scanner. Known-safe rkhunter messages are ignored.
pub async fn after_rootkit_scan(db: &PgPool, scanner: &str, scan_id: i64, findings: &serde_json::Value) {
    let raw: Vec<String> = findings
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| f.as_str().map(str::to_owned))
        .collect();
    let now: BTreeSet<String> = crate::services::rootkit_scanner::classify_findings(&raw)
        .into_iter()
        .filter(|f| !f.known_safe)
        .map(|f| f.message)
        .collect();
    let key = format!("security_alert.rootkit.{scanner}");
    // The first scan of a server sets the baseline (a fresh install raises
    // warnings that are the install's own users, groups and settings): only
    // a detection is reported then; later scans report what is new against
    // it.
    let first = matches!(
        sqlx::query_scalar::<_, bool>("SELECT NOT EXISTS (SELECT 1 FROM panel_settings WHERE key = $1)").bind(&key).fetch_one(db).await,
        Ok(true)
    );
    let fresh = baseline_findings(first, diff_and_remember(db, &key, &now).await);
    // A CLEAN first scan must store its (empty) baseline
    // too, or every later scan would still count as the first and its
    // findings would be taken as the baseline, never reported.
    if first {
        if let Err(e) = remember(db, &key, &now).await {
            tracing::warn!(key, error = %e, "could not store the rootkit scan baseline");
        }
    }
    if !fresh.is_empty() {
        raise_or_log(db, &rootkit_alert(scanner, scan_id, &fresh, now.len())).await;
    }
}

// ---------------------------------------------------------------------------
// Suspicious processes
// ---------------------------------------------------------------------------

/// Message for a newly detected suspicious process.
#[must_use]
pub fn process_alert(proc: &SuspiciousProcess) -> Alert {
    // A busy process is worth a look; a miner, reverse shell or malware is
    // an incident.
    let hog = proc.reason.starts_with("resource hog");
    let user = proc.user_name.as_deref().unwrap_or("?");
    let command: String = proc.command.chars().take(300).collect();
    Alert {
        event_type: EVENT_PROCESS,
        severity: if hog { "medium" } else { "high" },
        source: "process_monitor",
        account_id: proc.account_id,
        details: serde_json::json!({
            "pid": proc.pid,
            "user": proc.user_name,
            "command": proc.command,
            "cpu_pct": proc.cpu_pct,
            "mem_pct": proc.mem_pct,
            "reason": proc.reason,
            "detection_id": proc.id,
        }),
        subject: if hog {
            format!("[Amira] Busy process: PID {} ({user})", proc.pid)
        } else {
            format!("[Amira] Suspicious process: PID {} ({user})", proc.pid)
        },
        body: format!(
            "The process monitor flagged a process: {}.\n\n\
             PID: {}\nUser: {user}\nCPU: {:.1}%  Memory: {:.1}%\nCommand: {command}\n\n\
             Check it in Security > Process Monitor (you can kill it there). \
             You are told once per process.",
            proc.reason,
            proc.pid,
            proc.cpu_pct.unwrap_or(0.0),
            proc.mem_pct.unwrap_or(0.0),
        ),
    }
}

// ---------------------------------------------------------------------------
// Lynis
// ---------------------------------------------------------------------------

/// Message for a hardening-score drop (`previous` > `current`).
#[must_use]
pub fn lynis_drop_alert(audit_id: i64, previous: i32, current: i32) -> Alert {
    let drop = previous - current;
    Alert {
        event_type: EVENT_LYNIS_DROP,
        severity: if drop >= 10 { "high" } else { "medium" },
        source: "lynis_scheduler",
        account_id: None,
        details: serde_json::json!({
            "audit_id": audit_id,
            "previous_score": previous,
            "current_score": current,
            "drop": drop,
        }),
        subject: format!("[Amira] Lynis hardening score dropped {previous} → {current}"),
        body: format!(
            "The weekly Lynis audit scored {current}, down {drop} from {previous}.\n\n\
             Something on the server got less hardened since the last audit (a \
             service, a setting or a package). Compare the warnings and suggestions \
             in Security > Lynis Audit."
        ),
    }
}

// ---------------------------------------------------------------------------
// Malware (scheduled ClamAV scans)
// ---------------------------------------------------------------------------

/// Message for newly infected files.
#[must_use]
pub fn malware_alert(
    schedule_id: i64,
    scan_id: i64,
    scan_path: &str,
    fresh: &[String],
    quarantined: i32,
    account_id: Option<Uuid>,
) -> Alert {
    let quarantine_note = if quarantined > 0 {
        format!("{quarantined} file(s) were moved to quarantine.")
    } else {
        "Quarantine is off for this schedule: the files are still in place.".to_owned()
    };
    Alert {
        event_type: EVENT_MALWARE,
        severity: "high",
        source: "security_scanner",
        account_id,
        details: serde_json::json!({
            "schedule_id": schedule_id,
            "scan_id": scan_id,
            "scan_path": scan_path,
            "new_infections": fresh,
            "quarantined": quarantined,
        }),
        subject: format!("[Amira] Malware found in {scan_path} ({} new file(s))", fresh.len()),
        body: format!(
            "A scheduled ClamAV scan of {scan_path} found {} infected file(s) not reported before:\n{}\n\
             {quarantine_note}\n\nReview them in Security > Virus Scanner.",
            fresh.len(),
            list(fresh),
        ),
    }
}

/// After a scheduled ClamAV scan: alert on infected files not reported before
/// for this schedule. `infected` are `(path, threat)` pairs.
pub async fn after_malware_scan(
    db: &PgPool,
    schedule_id: i64,
    scan: &crate::models::security::VirusScan,
    infected: &[(String, String)],
) {
    if scan.status != "completed" {
        return;
    }
    let now: BTreeSet<String> = infected
        .iter()
        .map(|(path, threat)| format!("{path} ({threat})"))
        .collect();
    let fresh =
        diff_and_remember(db, &format!("security_alert.malware.schedule.{schedule_id}"), &now).await;
    if !fresh.is_empty() {
        let alert = malware_alert(
            schedule_id,
            scan.id,
            &scan.scan_path,
            &fresh,
            scan.quarantined_files,
            scan.account_id,
        );
        raise_or_log(db, &alert).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::notifications::channel_accepts;
    use serde_json::json;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn only_new_items_alert() {
        assert_eq!(new_items(&set(&[]), &set(&["a"])), vec!["a".to_owned()]);
        assert!(new_items(&set(&["a"]), &set(&["a"])).is_empty(), "same findings: silent");
        assert!(new_items(&set(&["a", "b"]), &set(&["a"])).is_empty(), "one went away: silent");
        assert_eq!(new_items(&set(&["a"]), &set(&["a", "b"])), vec!["b".to_owned()]);
        // Gone, then back: reported again (the state was replaced in between).
        assert_eq!(new_items(&set(&[]), &set(&["a"])), vec!["a".to_owned()]);
    }

    #[test]
    fn channel_filters_select_the_new_alerts() {
        // The first scan is the baseline: warnings are not reported, a
        // detection is.
        let warn = vec!["Warning: The user 'usr_admin' has been added to the passwd file".to_owned()];
        assert!(baseline_findings(true, warn.clone()).is_empty());
        assert_eq!(baseline_findings(false, warn.clone()), warn);
        let found = vec!["Checking for Xzibit Rootkit... [ Found ]".to_owned()];
        assert_eq!(baseline_findings(true, found.clone()), found);
        let rootkit = rootkit_alert("rkhunter", 1, &["Warning: x".to_owned()], 1);
        // The settings page's filter name selects rootkit alerts, old name too.
        assert!(channel_accepts("medium", &json!(["rootkit_found"]), rootkit.event_type, rootkit.severity));
        assert!(channel_accepts("medium", &json!(["rootkit_findings"]), rootkit.event_type, rootkit.severity));
        assert!(!channel_accepts("medium", &json!(["malware_detected"]), rootkit.event_type, rootkit.severity));

        assert_eq!(rootkit.severity, "medium", "a plain warning is not an incident");
        let found = rootkit_alert(
            "chkrootkit",
            2,
            &["INFECTED: Possible Malicious Linux.Xor.DDoS installed".to_owned()],
            1,
        );
        assert_eq!(found.severity, "high");
        assert!(found.subject.contains("rootkit/malware"));
        assert!(found.body.contains("possibly compromised"));

        let lynis = lynis_drop_alert(1, 70, 66);
        assert_eq!(lynis.severity, "medium");
        assert!(!channel_accepts("high", &json!([]), lynis.event_type, lynis.severity));
        assert_eq!(lynis_drop_alert(1, 80, 60).severity, "high");
    }

    #[test]
    fn busy_processes_are_medium_incidents_high() {
        let mut p = SuspiciousProcess {
            id: 1,
            pid: 4242,
            user_name: Some("usr_admin".to_owned()),
            account_id: None,
            command: "/tmp/xmrig -o stratum+tcp://pool".to_owned(),
            cpu_pct: Some(99.0),
            mem_pct: Some(1.0),
            reason: "crypto miner detected: matched pattern 'xmrig'".to_owned(),
            action_taken: None,
            detected_at: chrono::Utc::now(),
        };
        let a = process_alert(&p);
        assert_eq!(a.severity, "high");
        assert!(a.subject.contains("4242") && a.body.contains("xmrig"));
        p.reason = "resource hog: CPU usage 99.0% by non-system user 'usr_admin'".to_owned();
        assert_eq!(process_alert(&p).severity, "medium");
    }

    #[test]
    fn malware_message_says_whether_files_were_quarantined() {
        let a = malware_alert(3, 9, "/home/usr_admin", &["/home/usr_admin/x.php (Php.Webshell)".to_owned()], 0, None);
        assert!(a.body.contains("still in place"));
        let a = malware_alert(3, 9, "/home/usr_admin", &["f".to_owned()], 1, None);
        assert!(a.body.contains("moved to quarantine"));
        let many: Vec<String> = (0..25).map(|i| format!("f{i}")).collect();
        assert!(malware_alert(3, 9, "/", &many, 0, None).body.contains("and 5 more"));
    }

    /// A clean first scan stores its (empty) baseline, so
    /// the next scan's findings are new and reported.
    #[tokio::test]
    #[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
    async fn db_a_clean_first_scan_stores_its_baseline() {
        let url = std::env::var("LOCAL_PROXY_TEST_DATABASE_URL").expect("LOCAL_PROXY_TEST_DATABASE_URL");
        let db = PgPool::connect(&url).await.unwrap();
        let scanner = format!("rkt{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let key = format!("security_alert.rootkit.{scanner}");
        after_rootkit_scan(&db, &scanner, 1, &serde_json::json!([])).await;
        let stored: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1").bind(&key).fetch_optional(&db).await.unwrap();
        assert_eq!(stored.as_deref(), Some("[]"), "the empty baseline is stored");
        // The next scan (manual or scheduled:
        // both end in after_rootkit_scan) with a new warning raises the alert.
        let events = |db: PgPool, sc: String| async move {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM security_events WHERE details->>'scanner' = $1").bind(sc).fetch_one(&db).await.unwrap()
        };
        assert_eq!(events(db.clone(), scanner.clone()).await, 0, "a clean first scan raises nothing");
        let warning = serde_json::json!(["Warning: The file properties have changed: /usr/bin/ssh"]);
        after_rootkit_scan(&db, &scanner, 2, &warning).await;
        assert_eq!(events(db.clone(), scanner.clone()).await, 1, "the new warning after the baseline is an alert");
        after_rootkit_scan(&db, &scanner, 3, &warning).await;
        assert_eq!(events(db.clone(), scanner.clone()).await, 1, "the same warning again is not");
        // Both entry points end in after_rootkit_scan (the scan functions).
        let src = include_str!("rootkit_scanner.rs");
        assert_eq!(src.matches("security_alerts::after_rootkit_scan(db, ").count(), 2, "rkhunter and chkrootkit scans alert themselves");
        sqlx::query("DELETE FROM security_events WHERE details->>'scanner' = $1").bind(&scanner).execute(&db).await.unwrap();
        sqlx::query("DELETE FROM panel_settings WHERE key = $1").bind(&key).execute(&db).await.unwrap();
    }
}
