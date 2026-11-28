//! Database security scanner.
//!
//! Checks MySQL and PostgreSQL instances for common security misconfigurations
//! such as anonymous users, empty passwords, remote root access, and weak
//! authentication settings.

use sqlx::PgPool;

use crate::error::AppError;
use crate::models::security::{DbScanFinding, DbScanResult};

/// Maximum output characters retained from command output.
const MAX_OUTPUT_CHARS: usize = 10_000;

// ---------------------------------------------------------------------------
// MySQL scanning
// ---------------------------------------------------------------------------

/// Scan the MySQL instance for security issues.
pub async fn scan_mysql(
    db: &PgPool,
    mysql_host: &str,
    mysql_port: u16,
    mysql_user: &str,
    mysql_password: &str,
) -> Result<DbScanResult, AppError> {
    let row = sqlx::query_as::<_, DbScanResult>(
        "INSERT INTO db_scan_results (db_type, status) VALUES ('mysql', 'running') RETURNING *",
    )
    .fetch_one(db)
    .await
    .map_err(AppError::Database)?;

    let scan_id = row.id;
    let mut findings: Vec<DbScanFinding> = Vec::new();

    // Check: anonymous users
    match run_mysql_query(
        mysql_host,
        mysql_port,
        mysql_user,
        mysql_password,
        "SELECT COUNT(*) as cnt FROM mysql.user WHERE User=''",
    )
    .await
    {
        Ok(output) => {
            let count = parse_mysql_count(&output);
            if count > 0 {
                findings.push(DbScanFinding {
                    check: "anonymous_users".to_owned(),
                    severity: "critical".to_owned(),
                    message: format!("Found {count} anonymous MySQL user(s)"),
                    recommendation: Some("DROP USER ''@'localhost'; DROP USER ''@'%';".to_owned()),
                });
            }
        }
        Err(e) => {
            findings.push(DbScanFinding {
                check: "anonymous_users".to_owned(),
                severity: "info".to_owned(),
                message: format!("Could not check: {e}"),
                recommendation: None,
            });
        }
    }

    // Check: remote root access
    match run_mysql_query(mysql_host, mysql_port, mysql_user, mysql_password,
        "SELECT COUNT(*) as cnt FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1')").await {
        Ok(output) => {
            let count = parse_mysql_count(&output);
            if count > 0 {
                findings.push(DbScanFinding {
                    check: "remote_root".to_owned(),
                    severity: "critical".to_owned(),
                    message: format!("Root user has {count} remote access grant(s)"),
                    recommendation: Some("Remove remote root access: DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1'); FLUSH PRIVILEGES;".to_owned()),
                });
            }
        }
        Err(e) => {
            findings.push(DbScanFinding {
                check: "remote_root".to_owned(),
                severity: "info".to_owned(),
                message: format!("Could not check: {e}"),
                recommendation: None,
            });
        }
    }

    // Check: empty passwords
    match run_mysql_query(mysql_host, mysql_port, mysql_user, mysql_password,
        "SELECT COUNT(*) as cnt FROM mysql.user WHERE authentication_string='' OR authentication_string IS NULL").await {
        Ok(output) => {
            let count = parse_mysql_count(&output);
            if count > 0 {
                findings.push(DbScanFinding {
                    check: "empty_passwords".to_owned(),
                    severity: "high".to_owned(),
                    message: format!("Found {count} user(s) with empty passwords"),
                    recommendation: Some("Set passwords for all MySQL users".to_owned()),
                });
            }
        }
        Err(e) => {
            findings.push(DbScanFinding {
                check: "empty_passwords".to_owned(),
                severity: "info".to_owned(),
                message: format!("Could not check: {e}"),
                recommendation: None,
            });
        }
    }

    // Check: test database
    match run_mysql_query(
        mysql_host,
        mysql_port,
        mysql_user,
        mysql_password,
        "SELECT COUNT(*) as cnt FROM information_schema.schemata WHERE schema_name = 'test'",
    )
    .await
    {
        Ok(output) => {
            let count = parse_mysql_count(&output);
            if count > 0 {
                findings.push(DbScanFinding {
                    check: "test_database".to_owned(),
                    severity: "medium".to_owned(),
                    message: "Default 'test' database exists".to_owned(),
                    recommendation: Some("DROP DATABASE test;".to_owned()),
                });
            }
        }
        Err(e) => {
            findings.push(DbScanFinding {
                check: "test_database".to_owned(),
                severity: "info".to_owned(),
                message: format!("Could not check: {e}"),
                recommendation: None,
            });
        }
    }

    let warnings_count = findings
        .iter()
        .filter(|f| f.severity == "medium" || f.severity == "high")
        .count() as i32;
    let critical_count = findings.iter().filter(|f| f.severity == "critical").count() as i32;
    let total_checks = 4i32;

    let result = sqlx::query_as::<_, DbScanResult>(
        "UPDATE db_scan_results SET status = 'completed', total_checks = $1, warnings_count = $2, critical_count = $3, findings = $4, completed_at = NOW() WHERE id = $5 RETURNING *"
    )
    .bind(total_checks)
    .bind(warnings_count)
    .bind(critical_count)
    .bind(serde_json::to_value(&findings).unwrap_or_default())
    .bind(scan_id)
    .fetch_one(db)
    .await
    .map_err(AppError::Database)?;

    Ok(result)
}

// ---------------------------------------------------------------------------
// PostgreSQL scanning
// ---------------------------------------------------------------------------

/// Scan the PostgreSQL user instance for security issues.
pub async fn scan_postgresql(
    db: &PgPool,
    pg_host: &str,
    pg_port: u16,
    pg_user: &str,
    pg_password: &str,
) -> Result<DbScanResult, AppError> {
    let row = sqlx::query_as::<_, DbScanResult>(
        "INSERT INTO db_scan_results (db_type, status) VALUES ('postgresql', 'running') RETURNING *"
    )
    .fetch_one(db)
    .await
    .map_err(AppError::Database)?;

    let scan_id = row.id;
    let mut findings: Vec<DbScanFinding> = Vec::new();

    // Check: trust entries in pg_hba
    match run_pg_query(
        pg_host,
        pg_port,
        pg_user,
        pg_password,
        "SELECT COUNT(*) FROM pg_hba_file_rules WHERE auth_method = 'trust'",
    )
    .await
    {
        Ok(output) => {
            let count = parse_pg_count(&output);
            if count > 0 {
                findings.push(DbScanFinding {
                    check: "trust_auth".to_owned(),
                    severity: "critical".to_owned(),
                    message: format!("Found {count} 'trust' authentication entries in pg_hba.conf"),
                    recommendation: Some(
                        "Change trust entries to md5 or scram-sha-256 in pg_hba.conf".to_owned(),
                    ),
                });
            }
        }
        Err(e) => {
            findings.push(DbScanFinding {
                check: "trust_auth".to_owned(),
                severity: "info".to_owned(),
                message: format!("Could not check: {e}"),
                recommendation: None,
            });
        }
    }

    // Check: superuser count
    match run_pg_query(
        pg_host,
        pg_port,
        pg_user,
        pg_password,
        "SELECT COUNT(*) FROM pg_roles WHERE rolsuper = true",
    )
    .await
    {
        Ok(output) => {
            let count = parse_pg_count(&output);
            if count > 2 {
                findings.push(DbScanFinding {
                    check: "superuser_count".to_owned(),
                    severity: "high".to_owned(),
                    message: format!("Found {count} superuser roles (expected <= 2)"),
                    recommendation: Some(
                        "Review and remove unnecessary superuser privileges".to_owned(),
                    ),
                });
            }
        }
        Err(e) => {
            findings.push(DbScanFinding {
                check: "superuser_count".to_owned(),
                severity: "info".to_owned(),
                message: format!("Could not check: {e}"),
                recommendation: None,
            });
        }
    }

    // Check: SSL enabled
    match run_pg_query(pg_host, pg_port, pg_user, pg_password, "SHOW ssl").await {
        Ok(output) => {
            let ssl_on = output.trim().contains("on");
            if !ssl_on {
                findings.push(DbScanFinding {
                    check: "ssl_enabled".to_owned(),
                    severity: "high".to_owned(),
                    message: "SSL is not enabled on PostgreSQL".to_owned(),
                    recommendation: Some("Enable SSL in postgresql.conf: ssl = on".to_owned()),
                });
            }
        }
        Err(e) => {
            findings.push(DbScanFinding {
                check: "ssl_enabled".to_owned(),
                severity: "info".to_owned(),
                message: format!("Could not check: {e}"),
                recommendation: None,
            });
        }
    }

    // Check: password encryption
    match run_pg_query(
        pg_host,
        pg_port,
        pg_user,
        pg_password,
        "SHOW password_encryption",
    )
    .await
    {
        Ok(output) => {
            if !output.contains("scram-sha-256") {
                findings.push(DbScanFinding {
                    check: "password_encryption".to_owned(),
                    severity: "medium".to_owned(),
                    message: format!(
                        "Password encryption is not scram-sha-256: {}",
                        output.trim()
                    ),
                    recommendation: Some(
                        "Set password_encryption = 'scram-sha-256' in postgresql.conf".to_owned(),
                    ),
                });
            }
        }
        Err(e) => {
            findings.push(DbScanFinding {
                check: "password_encryption".to_owned(),
                severity: "info".to_owned(),
                message: format!("Could not check: {e}"),
                recommendation: None,
            });
        }
    }

    let warnings_count = findings
        .iter()
        .filter(|f| f.severity == "medium" || f.severity == "high")
        .count() as i32;
    let critical_count = findings.iter().filter(|f| f.severity == "critical").count() as i32;
    let total_checks = 4i32;

    let result = sqlx::query_as::<_, DbScanResult>(
        "UPDATE db_scan_results SET status = 'completed', total_checks = $1, warnings_count = $2, critical_count = $3, findings = $4, completed_at = NOW() WHERE id = $5 RETURNING *"
    )
    .bind(total_checks)
    .bind(warnings_count)
    .bind(critical_count)
    .bind(serde_json::to_value(&findings).unwrap_or_default())
    .bind(scan_id)
    .fetch_one(db)
    .await
    .map_err(AppError::Database)?;

    Ok(result)
}

/// Get the latest DB scan result for a given type.
pub async fn get_latest(db: &PgPool, db_type: &str) -> Result<Option<DbScanResult>, AppError> {
    let result = sqlx::query_as::<_, DbScanResult>(
        "SELECT * FROM db_scan_results WHERE db_type = $1 AND status = 'completed' ORDER BY started_at DESC LIMIT 1"
    )
    .bind(db_type)
    .fetch_optional(db)
    .await
    .map_err(AppError::Database)?;

    Ok(result)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn run_mysql_query(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    query: &str,
) -> Result<String, String> {
    // Password via MYSQL_PWD, never `-p<pw>`: command lines are world-readable
    // through /proc/<pid>/cmdline, so the MySQL root password was visible to
    // every local user for the lifetime of the scan (matches `mysql_db`).
    let output = tokio::process::Command::new("mysql")
        .env("MYSQL_PWD", password)
        .arg("-h")
        .arg(host)
        .arg("-P")
        .arg(port.to_string())
        .arg("-u")
        .arg(user)
        .arg("-N")
        .arg("-B")
        .arg("-e")
        .arg(query)
        .output()
        .await
        .map_err(|e| format!("failed to execute mysql: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("mysql query failed: {}", cap_output(&stderr)));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

async fn run_pg_query(
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    query: &str,
) -> Result<String, String> {
    let output = tokio::process::Command::new("psql")
        .env("PGPASSWORD", password)
        .arg("-h")
        .arg(host)
        .arg("-p")
        .arg(port.to_string())
        .arg("-U")
        .arg(user)
        .arg("-t")
        .arg("-A")
        .arg("-c")
        .arg(query)
        .output()
        .await
        .map_err(|e| format!("failed to execute psql: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("psql query failed: {}", cap_output(&stderr)));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn parse_mysql_count(output: &str) -> i64 {
    output.trim().parse::<i64>().unwrap_or(0)
}

fn parse_pg_count(output: &str) -> i64 {
    output.trim().parse::<i64>().unwrap_or(0)
}

fn cap_output(s: &str) -> String {
    if s.len() > MAX_OUTPUT_CHARS {
        let mut t = s[..MAX_OUTPUT_CHARS].to_owned();
        t.push_str("... [truncated]");
        t
    } else {
        s.to_owned()
    }
}
