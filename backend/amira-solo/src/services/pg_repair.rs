//! The panel's repair of hosting PostgreSQL databases an older release set
//! up for PostGIS: the root helper's `repair <db>`
//! (installer/solo/lib/sudoers.sh, `amira_pg_extension_script`) revokes the
//! owner's CREATE on `topology` and lists the objects a PostGIS install
//! would refuse. The upgrade makes a first attempt; this task owns the
//! retries: at start (once the hosting cluster answers) and then hourly, one
//! database at a time, every database not yet recorded as done at
//! [`REPAIR_VERSION`] (table `pg_extension_repairs`). A database it could
//! not repair, and one with suspect objects, is an alert on the Alerts page
//! (`alert_type = 'postgis_repair'`), acknowledged by the panel once it is
//! repaired and clean. Never blocks the panel's start.

use std::time::Duration;

use serde::Deserialize;
use sqlx::PgPool;

use crate::config::PostgresUserConfig;

/// Bump when the helper's `repair` does more: every database is repaired again.
pub const REPAIR_VERSION: i32 = 1;

const HELPER: &str = "/usr/local/lib/amira-solo/pg-extension.sh";

/// The helper's report is ONE line; anything longer than this is not read.
const MAX_REPORT_BYTES: usize = 64 * 1024;

/// At most this many suspect names are kept and shown.
const MAX_SUSPECTS: usize = 50;

/// What the helper said about one database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing an older release set up (no PostGIS, no topology, no trigger).
    Nothing,
    /// Repaired; the objects to check, if any (`total` may exceed the list).
    Repaired { total: i64, suspects: Vec<String> },
}

#[derive(Deserialize)]
struct Report {
    db: String,
    status: String,
    #[serde(default)]
    suspects_total: Option<i64>,
    #[serde(default)]
    suspects: Option<Vec<String>>,
}

/// The helper's stdout for database `db`: the last line that is a JSON
/// object, for this database, with a known status. Bounded (the first
/// [`MAX_REPORT_BYTES`], at most [`MAX_SUSPECTS`] names of at most 300
/// characters, control characters replaced). Pure.
pub fn parse_report(stdout: &[u8], db: &str) -> Result<Outcome, String> {
    let text = String::from_utf8_lossy(&stdout[..stdout.len().min(MAX_REPORT_BYTES)]);
    let line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| l.starts_with('{'))
        .ok_or_else(|| "the helper gave no report".to_owned())?;
    let r: Report = serde_json::from_str(line).map_err(|e| format!("the helper's report is not readable ({e})"))?;
    if r.db != db {
        return Err(format!("the helper's report is about another database ({})", clean(&r.db)));
    }
    match r.status.as_str() {
        "nothing" => Ok(Outcome::Nothing),
        "repaired" => {
            let suspects: Vec<String> = r.suspects.unwrap_or_default().iter().take(MAX_SUSPECTS).map(|s| clean(s)).collect();
            let total = r.suspects_total.unwrap_or(suspects.len() as i64).max(suspects.len() as i64);
            Ok(Outcome::Repaired { total, suspects })
        }
        other => Err(format!("the helper's report has an unknown status ({})", clean(other))),
    }
}

/// A name as shown: control characters as `?`, at most 300 characters. Pure.
fn clean(s: &str) -> String {
    s.chars().take(300).map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// Whether `db` still needs the helper: not recorded as done at this
/// version. Pure.
#[must_use]
pub fn needs_repair(recorded: Option<(i32, &str)>) -> bool {
    !matches!(recorded, Some((v, "repaired" | "nothing")) if v >= REPAIR_VERSION)
}

/// The pause after a round: an hour, or sooner while a database failed
/// (1, 2, 4 … minutes, at most the hour). Pure.
#[must_use]
pub fn next_pause(failures_in_a_row: u32) -> Duration {
    if failures_in_a_row == 0 {
        return Duration::from_secs(3600);
    }
    Duration::from_secs((60u64 << failures_in_a_row.min(6).saturating_sub(1)).min(3600))
}

/// The hosting databases (names checked as the panel creates them).
async fn hosting_databases(cfg: &PostgresUserConfig) -> Result<Vec<String>, String> {
    let out = tokio::time::timeout(
        Duration::from_secs(30),
        crate::services::pg_user_db::pg_exec(
            cfg,
            "SELECT datname FROM pg_catalog.pg_database WHERE datname OPERATOR(pg_catalog.~) '^usr_[a-z0-9_]{1,59}$' ORDER BY 1",
        ),
    )
    .await
    .map_err(|_| "no answer in 30 s".to_owned())?
    .map_err(|e| e.to_string())?;
    Ok(out.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect())
}

/// One run of the helper for `db` (as root through its sudo rule).
async fn run_helper(db: &str) -> Result<Outcome, String> {
    let out = tokio::time::timeout(
        Duration::from_secs(150),
        crate::sudo::Sudo::new().args(["-n", HELPER, "repair", db]).stdin(std::process::Stdio::null()).output(),
    )
    .await
    .map_err(|_| "the helper did not answer in 150 s".to_owned())?
    .map_err(|e| format!("could not run {HELPER}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(MAX_REPORT_BYTES)]);
        let reason = err
            .lines()
            .find_map(|l| l.find("pg-extension: ").map(|i| l[i + "pg-extension: ".len()..].trim().to_owned()))
            .unwrap_or_else(|| err.lines().last().unwrap_or("").trim().to_owned());
        return Err(clean(&reason));
    }
    parse_report(&out.stdout, db)
}

/// Record the result for `db` and raise or clear its alerts.
pub async fn record(db: &PgPool, name: &str, result: &Result<Outcome, String>) -> Result<(), sqlx::Error> {
    let (status, total, suspects, error) = match result {
        Ok(Outcome::Nothing) => ("nothing", 0i64, Vec::new(), None),
        Ok(Outcome::Repaired { total, suspects }) => ("repaired", *total, suspects.clone(), None),
        Err(e) => ("failed", 0, Vec::new(), Some(e.clone())),
    };
    let version = if error.is_some() { 0 } else { REPAIR_VERSION };
    sqlx::query(
        "INSERT INTO pg_extension_repairs (database_name, repair_version, status, suspects_total, suspects, last_error, attempts, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $6 IS NULL THEN 0 ELSE 1 END, NOW()) \
         ON CONFLICT (database_name) DO UPDATE SET repair_version = EXCLUDED.repair_version, status = EXCLUDED.status, \
           suspects_total = EXCLUDED.suspects_total, suspects = EXCLUDED.suspects, last_error = EXCLUDED.last_error, \
           attempts = CASE WHEN EXCLUDED.last_error IS NULL THEN 0 ELSE pg_extension_repairs.attempts + 1 END, updated_at = NOW()",
    )
    .bind(name)
    .bind(version)
    .bind(status)
    .bind(i32::try_from(total).unwrap_or(i32::MAX))
    .bind(serde_json::json!(suspects))
    .bind(&error)
    .execute(db)
    .await?;
    // One alert per database: why it is not repaired, else what
    // to check, else none — the upgrade's own alerts for it included.
    let message = match (&error, total > 0) {
        (Some(e), _) => Some(format!("PostGIS: database {name} could not be checked or repaired ({e}); the panel tries again.")),
        (None, true) => Some(format!(
            "PostGIS: database {name} has {total} object(s) a PostGIS install would refuse (they may have been planted to run as the database superuser): {}",
            suspects.join(", ")
        )),
        (None, false) => None,
    };
    set_alert(db, name, message).await
}

/// The one open `postgis_repair` alert of database `name`: `message`, or
/// none. Others of it (an older message, the upgrade's) are acknowledged.
async fn set_alert(db: &PgPool, name: &str, message: Option<String>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE alerts SET acknowledged = TRUE, acknowledged_at = NOW() \
         WHERE alert_type = 'postgis_repair' AND NOT COALESCE(acknowledged, FALSE) AND metadata->>'db' = $1 \
           AND message IS DISTINCT FROM $2",
    )
    .bind(name)
    .bind(&message)
    .execute(db)
    .await?;
    if let Some(msg) = message {
        sqlx::query(
            "INSERT INTO alerts (alert_type, severity, message, metadata) \
             SELECT 'postgis_repair', 'warning', $2, jsonb_build_object('db', $1::text) \
             WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE alert_type = 'postgis_repair' AND NOT COALESCE(acknowledged, FALSE) \
                               AND metadata->>'db' = $1 AND message = $2)",
        )
        .bind(name)
        .bind(msg)
        .execute(db)
        .await?;
    }
    Ok(())
}

/// The databases of `all` this round works on, from the table. Pure over
/// the rows.
async fn pending(db: &PgPool, all: &[String]) -> Result<Vec<String>, sqlx::Error> {
    let rows: Vec<(String, i32, String)> =
        sqlx::query_as("SELECT database_name, repair_version, status FROM pg_extension_repairs").fetch_all(db).await?;
    Ok(all
        .iter()
        .filter(|n| needs_repair(rows.iter().find(|r| &r.0 == *n).map(|r| (r.1, r.2.as_str()))))
        .cloned()
        .collect())
}

/// One round: every hosting database that needs it, one at a time. The
/// number that failed (`Err`: the round itself could not start).
pub async fn round_with<F, Fut>(db: &PgPool, all: &[String], mut repair: F) -> Result<u32, sqlx::Error>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<Outcome, String>>,
{
    let mut failed = 0;
    for name in pending(db, all).await? {
        let result = repair(name.clone()).await;
        if result.is_err() {
            failed += 1;
        }
        if let Err(e) = record(db, &name, &result).await {
            tracing::warn!(database = %name, error = %e, "PostGIS repair: the result could not be recorded");
        }
    }
    Ok(failed)
}

/// The background task (tasks::mod): waits for the hosting cluster, then a
/// round at start and every hour (sooner after a failure).
pub async fn run(db: PgPool, cfg: PostgresUserConfig) {
    let mut failures = 0u32;
    loop {
        let pause = match hosting_databases(&cfg).await {
            Err(e) => {
                tracing::debug!(error = %e, "PostGIS repair: the hosting PostgreSQL does not answer yet");
                Duration::from_secs(60)
            }
            Ok(all) => match round_with(&db, &all, |name| async move { run_helper(&name).await }).await {
                Ok(0) => {
                    failures = 0;
                    next_pause(0)
                }
                Ok(n) => {
                    failures = failures.saturating_add(1);
                    tracing::info!(failed = n, "PostGIS repair: some databases are tried again later");
                    next_pause(failures)
                }
                Err(e) => {
                    tracing::warn!(error = %e, "PostGIS repair: the panel database could not be read");
                    Duration::from_secs(300)
                }
            },
        };
        tokio::time::sleep(pause).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The helper's one JSON line, bounded; anything else is a failure.
    #[test]
    fn the_report_is_read_strictly() {
        assert_eq!(parse_report(b"{\"db\":\"usr_a_db\",\"status\":\"nothing\"}\n", "usr_a_db"), Ok(Outcome::Nothing));
        let line = br#"{"db" : "usr_a_db", "status" : "repaired", "suspects_total" : 2, "suspects" : ["function topology.\"a\nb\"()", "type t"]}"#;
        assert_eq!(
            parse_report(line, "usr_a_db"),
            Ok(Outcome::Repaired { total: 2, suspects: vec!["function topology.\"a?b\"()".to_owned(), "type t".to_owned()] })
        );
        // Noise before the line (a NOTICE) is skipped; the last object counts.
        assert!(matches!(parse_report(b"NOTICE: x\n{\"db\":\"usr_a_db\",\"status\":\"repaired\"}\n", "usr_a_db"), Ok(Outcome::Repaired { total: 0, .. })));
        assert!(parse_report(b"", "usr_a_db").is_err());
        assert!(parse_report(b"{\"db\":\"usr_b_db\",\"status\":\"nothing\"}", "usr_a_db").unwrap_err().contains("another database"));
        assert!(parse_report(b"{\"db\":\"usr_a_db\",\"status\":\"done\"}", "usr_a_db").is_err());
        assert!(parse_report(b"{not json", "usr_a_db").is_err());
        // At most 50 names, the total kept.
        let many: Vec<String> = (0..80).map(|i| format!("type t{i}")).collect();
        let line = serde_json::json!({"db": "usr_a_db", "status": "repaired", "suspects_total": 80, "suspects": many}).to_string();
        match parse_report(line.as_bytes(), "usr_a_db") {
            Ok(Outcome::Repaired { total, suspects }) => assert_eq!((total, suspects.len()), (80, 50)),
            other => panic!("{other:?}"),
        }
        // A report larger than the bound is not read past it.
        let mut huge = vec![b' '; MAX_REPORT_BYTES + 10];
        huge.extend_from_slice(b"{\"db\":\"usr_a_db\",\"status\":\"nothing\"}");
        assert!(parse_report(&huge, "usr_a_db").is_err());
    }

    #[test]
    fn what_is_done_and_when_to_try_again() {
        assert!(needs_repair(None));
        assert!(needs_repair(Some((0, "failed"))));
        assert!(needs_repair(Some((REPAIR_VERSION - 1, "repaired"))));
        assert!(!needs_repair(Some((REPAIR_VERSION, "repaired"))));
        assert!(!needs_repair(Some((REPAIR_VERSION, "nothing"))));
        assert!(needs_repair(Some((REPAIR_VERSION, "failed"))));
        assert_eq!(next_pause(0), Duration::from_secs(3600));
        assert_eq!(next_pause(1), Duration::from_secs(60));
        assert_eq!(next_pause(2), Duration::from_secs(120));
        assert_eq!(next_pause(30), Duration::from_secs(1920));
    }

    async fn test_db() -> PgPool {
        let url = std::env::var("LOCAL_PROXY_TEST_DATABASE_URL").expect("LOCAL_PROXY_TEST_DATABASE_URL");
        PgPool::connect(&url).await.unwrap()
    }

    /// Recorded databases are skipped; a busy one is tried again in the next
    /// round, its alert raised and then cleared.
    #[tokio::test]
    #[ignore = "needs LOCAL_PROXY_TEST_DATABASE_URL"]
    async fn db_rounds_skip_what_is_done_and_retry_what_was_busy() {
        let db = test_db().await;
        let tag = uuid::Uuid::new_v4().simple().to_string();
        let (done, busy) = (format!("usr_t{}_done", &tag[..8]), format!("usr_t{}_busy", &tag[..8]));
        let all = vec![done.clone(), busy.clone()];
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let fake = |busy_now: bool| {
            let (calls, busy) = (calls.clone(), busy.clone());
            move |name: String| {
                let (calls, busy) = (calls.clone(), busy.clone());
                async move {
                    calls.lock().unwrap().push(name.clone());
                    if busy_now && name == busy {
                        Err("busy: another change of this database is running; try again".to_owned())
                    } else {
                        Ok(Outcome::Repaired { total: 0, suspects: Vec::new() })
                    }
                }
            }
        };
        let alert_open = |name: String| {
            let db = db.clone();
            async move {
                sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM alerts WHERE alert_type = 'postgis_repair' AND NOT COALESCE(acknowledged, FALSE) AND metadata->>'db' = $1)")
                    .bind(name).fetch_one(&db).await.unwrap()
            }
        };
        assert_eq!(round_with(&db, &all, fake(true)).await.unwrap(), 1);
        assert_eq!(*calls.lock().unwrap(), all, "both tried, one at a time");
        assert!(alert_open(busy.clone()).await && !alert_open(done.clone()).await);
        calls.lock().unwrap().clear();
        assert_eq!(round_with(&db, &all, fake(false)).await.unwrap(), 0);
        assert_eq!(*calls.lock().unwrap(), vec![busy.clone()], "the repaired one is skipped, the busy one retried");
        assert!(!alert_open(busy.clone()).await, "cleared once repaired");
        calls.lock().unwrap().clear();
        assert_eq!(round_with(&db, &all, fake(false)).await.unwrap(), 0);
        assert!(calls.lock().unwrap().is_empty(), "nothing left to do");
        // Suspects: an alert until the database is clean; one per database,
        // the upgrade's own one replaced.
        sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('postgis_repair', 'warning', 'from the upgrade', jsonb_build_object('db', $1::text))")
            .bind(&done).execute(&db).await.unwrap();
        record(&db, &done, &Ok(Outcome::Repaired { total: 1, suspects: vec!["type public.t".to_owned()] })).await.unwrap();
        let open: i64 = sqlx::query_scalar("SELECT count(*) FROM alerts WHERE alert_type = 'postgis_repair' AND NOT COALESCE(acknowledged, FALSE) AND metadata->>'db' = $1")
            .bind(&done).fetch_one(&db).await.unwrap();
        assert_eq!(open, 1, "one alert per database");
        record(&db, &done, &Ok(Outcome::Nothing)).await.unwrap();
        assert!(!alert_open(done.clone()).await);
        sqlx::query("DELETE FROM pg_extension_repairs WHERE database_name = ANY($1)").bind(&all).execute(&db).await.unwrap();
        sqlx::query("DELETE FROM alerts WHERE alert_type = 'postgis_repair' AND metadata->>'db' = ANY($1)").bind(&all).execute(&db).await.unwrap();
    }
}
