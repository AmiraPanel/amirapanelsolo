//! MySQL database management — create/drop databases, manage users.
//!
//! Uses the `mysql` CLI with root credentials to execute admin operations.
//! Root password is passed via MYSQL_PWD environment variable (not CLI args)
//! to avoid exposure in `/proc/<pid>/cmdline`.

use crate::config::MysqlConfig;
use crate::error::AppError;

/// Escape a string for safe interpolation into single-quoted MySQL SQL.
///
/// Handles all characters that can break out of a MySQL single-quoted string.
fn mysql_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            '\0' => out.push_str("\\0"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\x1a' => out.push_str("\\Z"),
            _ => out.push(c),
        }
    }
    out
}

/// Validate that a db_name/user contains only safe characters (defense-in-depth).
///
/// This is called in addition to the service-layer validation to ensure
/// no injection is possible even if called from new code paths.
pub(crate) fn assert_safe_identifier(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name.len() > 64 {
        return Err(AppError::Validation(
            "Identifier must be 1-64 characters".to_owned(),
        ));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(AppError::Validation(
            "Identifier contains unsafe characters".to_owned(),
        ));
    }
    Ok(())
}

/// Execute a MySQL command as root and return stdout.
///
/// Root password is passed via MYSQL_PWD env var to avoid /proc exposure.
pub(crate) async fn mysql_exec(config: &MysqlConfig, sql: &str) -> Result<String, AppError> {
    let output = tokio::process::Command::new("mysql")
        .env("MYSQL_PWD", &config.root_password)
        .args([
            "-u",
            &config.root_user,
            "-h",
            &config.host,
            "-P",
            &config.port.to_string(),
            "--batch",
            "--skip-column-names",
            "-e",
            sql,
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute mysql: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Sanitize stderr to avoid leaking credentials in error messages
        let clean_stderr = stderr
            .replace(&config.root_password, "[REDACTED]")
            .replace(&config.root_user, "[ROOT]");
        Err(AppError::SystemCommand(format!(
            "mysql command failed: {clean_stderr}"
        )))
    }
}

/// Create a MySQL database and its associated user with the given password.
pub async fn create_database(
    config: &MysqlConfig,
    db_name: &str,
    db_user: &str,
    password: &str,
    max_connections: i32,
) -> Result<(), AppError> {
    assert_safe_identifier(db_name)?;
    assert_safe_identifier(db_user)?;
    let escaped_password = mysql_escape(password);

    // A legacy wildcard grant (an old release's `usr_a_long_name`, too long
    // to be rewritten escaped) would also cover this new database of
    // another account: refuse the name.
    ensure_no_wildcard_grant_covers(config, db_name).await?;

    // Create the database
    let sql =
        format!("CREATE DATABASE `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;");
    mysql_exec(config, &sql).await?;

    // Create user with connection limits
    let sql = format!(
        "CREATE USER '{db_user}'@'localhost' IDENTIFIED BY '{escaped_password}' \
         WITH MAX_USER_CONNECTIONS {max_connections};"
    );
    if let Err(e) = mysql_exec(config, &sql).await {
        // Compensating cleanup: drop the database we just created
        let _ = mysql_exec(config, &format!("DROP DATABASE IF EXISTS `{db_name}`;")).await;
        return Err(e);
    }

    // Grant full privileges on the database (the name escaped: in GRANT,
    // `_` and `%` in a database name are wildcards).
    let gp = grant_db_pattern(db_name);
    let sql = format!(
        "GRANT ALL PRIVILEGES ON `{gp}`.* TO '{db_user}'@'localhost'; FLUSH PRIVILEGES;"
    );
    if let Err(e) = mysql_exec(config, &sql).await {
        // Compensating cleanup: drop user and database
        let _ = mysql_exec(
            config,
            &format!("DROP USER IF EXISTS '{db_user}'@'localhost';"),
        )
        .await;
        let _ = mysql_exec(config, &format!("DROP DATABASE IF EXISTS `{db_name}`;")).await;
        return Err(e);
    }

    Ok(())
}

/// Drop a MySQL database and its associated user.
pub async fn drop_database(
    config: &MysqlConfig,
    db_name: &str,
    db_user: &str,
) -> Result<(), AppError> {
    assert_safe_identifier(db_name)?;
    assert_safe_identifier(db_user)?;

    let sql = format!("DROP DATABASE IF EXISTS `{db_name}`;");
    mysql_exec(config, &sql).await?;

    let sql = format!("DROP USER IF EXISTS '{db_user}'@'localhost';");
    mysql_exec(config, &sql).await?;

    let sql = format!("DROP USER IF EXISTS '{db_user}'@'%';");
    mysql_exec(config, &sql).await?;

    Ok(())
}

/// Update a MySQL user's password.
pub async fn update_password(
    config: &MysqlConfig,
    db_user: &str,
    new_password: &str,
) -> Result<(), AppError> {
    assert_safe_identifier(db_user)?;
    let escaped_password = mysql_escape(new_password);

    let sql = format!(
        "ALTER USER '{db_user}'@'localhost' IDENTIFIED BY '{escaped_password}'; FLUSH PRIVILEGES;"
    );
    mysql_exec(config, &sql).await?;

    // Also update remote user if it exists
    let check = format!("SELECT COUNT(*) FROM mysql.user WHERE User='{db_user}' AND Host='%';");
    let result = mysql_exec(config, &check).await?;
    if result.trim() != "0" {
        let sql = format!(
            "ALTER USER '{db_user}'@'%' IDENTIFIED BY '{escaped_password}'; FLUSH PRIVILEGES;"
        );
        mysql_exec(config, &sql).await?;
    }

    Ok(())
}

/// Enable or disable remote access for a MySQL user.
pub async fn set_remote_access(
    config: &MysqlConfig,
    db_name: &str,
    db_user: &str,
    password: &str,
    enable: bool,
) -> Result<(), AppError> {
    assert_safe_identifier(db_name)?;
    assert_safe_identifier(db_user)?;
    let escaped_password = mysql_escape(password);

    if enable {
        let gp = grant_db_pattern(db_name);
        let sql = format!(
            "CREATE USER IF NOT EXISTS '{db_user}'@'%' IDENTIFIED BY '{escaped_password}'; \
             GRANT ALL PRIVILEGES ON `{gp}`.* TO '{db_user}'@'%'; \
             FLUSH PRIVILEGES;"
        );
        mysql_exec(config, &sql).await?;
    } else {
        let sql = format!("DROP USER IF EXISTS '{db_user}'@'%'; FLUSH PRIVILEGES;");
        mysql_exec(config, &sql).await?;
    }
    Ok(())
}

/// Create a standalone MySQL user (without an associated database).
pub async fn create_user(
    config: &MysqlConfig,
    username: &str,
    password: &str,
    max_connections: i32,
) -> Result<(), AppError> {
    assert_safe_identifier(username)?;
    let escaped_password = mysql_escape(password);

    let sql = format!(
        "CREATE USER '{username}'@'localhost' IDENTIFIED BY '{escaped_password}' \
         WITH MAX_USER_CONNECTIONS {max_connections};"
    );
    mysql_exec(config, &sql).await?;

    Ok(())
}


/// Drop a standalone MySQL user (both localhost and '%' hosts).
pub async fn drop_user(config: &MysqlConfig, username: &str) -> Result<(), AppError> {
    assert_safe_identifier(username)?;

    let sql = format!("DROP USER IF EXISTS '{username}'@'localhost';");
    mysql_exec(config, &sql).await?;

    let sql = format!("DROP USER IF EXISTS '{username}'@'%';");
    mysql_exec(config, &sql).await?;

    Ok(())
}

/// Supported MySQL privilege keywords.
const VALID_PRIVILEGES: &[&str] = &[
    "ALL PRIVILEGES",
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "CREATE",
    "DROP",
    "ALTER",
    "INDEX",
    "CREATE TEMPORARY TABLES",
    "LOCK TABLES",
    "REFERENCES",
    "CREATE VIEW",
    "SHOW VIEW",
    "CREATE ROUTINE",
    "ALTER ROUTINE",
    "EXECUTE",
    "EVENT",
    "TRIGGER",
];

/// Validate that a host value is safe for interpolation into MySQL SQL.
/// Only 'localhost' and '%' are allowed.
fn assert_safe_host(host: &str) -> Result<(), AppError> {
    if host != "localhost" && host != "%" {
        return Err(AppError::Validation(
            "Host must be 'localhost' or '%'".to_owned(),
        ));
    }
    Ok(())
}

/// Grant specific privileges on a database to a user.
pub async fn grant_privileges(
    config: &MysqlConfig,
    db_name: &str,
    username: &str,
    host: &str,
    privileges: &[String],
) -> Result<(), AppError> {
    assert_safe_identifier(db_name)?;
    assert_safe_identifier(username)?;
    assert_safe_host(host)?;

    // Validate each privilege
    for p in privileges {
        let upper = p.to_uppercase();
        if !VALID_PRIVILEGES.contains(&upper.as_str()) {
            return Err(AppError::Validation(format!("Invalid privilege: {p}")));
        }
    }

    let privs_str = if privileges
        .iter()
        .any(|p| p.to_uppercase() == "ALL PRIVILEGES")
    {
        "ALL PRIVILEGES".to_owned()
    } else {
        privileges
            .iter()
            .map(|p| p.to_uppercase())
            .collect::<Vec<_>>()
            .join(", ")
    };

    // Ensure user exists on this host
    let escaped_host = mysql_escape(host);
    let check = format!(
        "SELECT COUNT(*) FROM mysql.user WHERE User='{username}' AND Host='{escaped_host}';"
    );
    let result = mysql_exec(config, &check).await?;
    if result.trim() == "0" {
        return Err(AppError::Validation(format!(
            "MySQL user '{username}'@'{host}' does not exist. \
             Create the user on this host first."
        )));
    }

    let gp = grant_db_pattern(db_name);
    let sql = format!(
        "GRANT {privs_str} ON `{gp}`.* TO '{username}'@'{escaped_host}'; FLUSH PRIVILEGES;"
    );
    mysql_exec(config, &sql).await?;

    Ok(())
}

/// Revoke all privileges on a database from a user at a specific host.
pub async fn revoke_all_privileges(
    config: &MysqlConfig,
    db_name: &str,
    username: &str,
    host: &str,
) -> Result<(), AppError> {
    assert_safe_identifier(db_name)?;
    assert_safe_identifier(username)?;
    assert_safe_host(host)?;

    let escaped_host = mysql_escape(host);
    // Every form a grant on this database may be stored under (exact, the
    // repair's narrowed form, the old wildcard); any may be missing, so it
    // succeeds when one revoke went through.
    let mut last_err = None;
    let mut any_ok = false;
    for pattern in revoke_patterns(db_name) {
        match mysql_exec(
            config,
            &format!("REVOKE ALL PRIVILEGES ON `{pattern}`.* FROM '{username}'@'{escaped_host}';"),
        )
        .await
        {
            Ok(_) => any_ok = true,
            Err(e) => last_err = Some(e),
        }
        // REVOKE ALL leaves WITH GRANT OPTION (some legacy grants had it);
        // absent on most grants, so its error is expected and ignored.
        let _ = mysql_exec(
            config,
            &format!("REVOKE GRANT OPTION ON `{pattern}`.* FROM '{username}'@'{escaped_host}';"),
        )
        .await;
    }
    let _ = mysql_exec(config, "FLUSH PRIVILEGES;").await;
    match (any_ok, last_err) {
        (false, Some(e)) => Err(e),
        _ => Ok(()),
    }
}

/// Get the size of a MySQL database in MB.
pub async fn get_database_size(config: &MysqlConfig, db_name: &str) -> Result<i32, AppError> {
    assert_safe_identifier(db_name)?;
    let sql = format!(
        "SELECT COALESCE(ROUND(SUM(data_length + index_length) / 1024 / 1024, 0), 0) \
         FROM information_schema.TABLES WHERE table_schema = '{db_name}';"
    );
    let result = mysql_exec(config, &sql).await?;
    let size: i32 = result.trim().parse().unwrap_or(0);
    Ok(size)
}

// ── Built-in database client (services::db_client) ─────────────────────────
// Each account gets one helper login for the panel's database browser. It
// holds privileges ONLY on that account's databases (granted per database),
// so SQL typed in the SQL editor can never reach another account's data or
// the server. Its password is random per panel process and never stored.

/// Create (or re-key) the helper user `user`@'localhost'.
pub async fn ensure_client_user(
    config: &MysqlConfig,
    user: &str,
    password: &str,
) -> Result<(), AppError> {
    assert_safe_identifier(user)?;
    let pw = mysql_escape(password);
    mysql_exec(
        config,
        &format!(
            "CREATE USER IF NOT EXISTS '{user}'@'localhost' IDENTIFIED BY '{pw}' WITH MAX_USER_CONNECTIONS 6; \
             ALTER USER '{user}'@'localhost' IDENTIFIED BY '{pw}' WITH MAX_USER_CONNECTIONS 6;"
        ),
    )
    .await
    .map(|_| ())
}

/// A database name as a GRANT/REVOKE database pattern: `_` and `%` are
/// wildcards there, so `usr_a_shop` also matched `usrXaXshop` (another
/// account's or a system database). Escaped, it matches only itself.
#[must_use]
pub fn grant_db_pattern(db_name: &str) -> String {
    db_name.replace('\\', "\\\\").replace('_', "\\_").replace('%', "\\%")
}

/// MySQL stores a database-level grant in `mysql.db.Db` (CHAR(64)) with
/// the escapes of [`grant_db_pattern`], so a name whose escaped form is
/// longer than 64 characters can be created but never granted. Checked when
/// a database is created.
pub fn check_grant_name_length(db_name: &str) -> Result<(), AppError> {
    if grant_db_pattern(db_name).len() > 64 {
        return Err(AppError::Validation(format!(
            "Database name {db_name} is too long: with each _ counted twice (as MySQL stores grants) it must stay within 64 characters"
        )));
    }
    Ok(())
}

/// `mysql.db` privilege columns in order, with the GRANT keyword each means.
/// `Grant_priv` is handled separately (WITH GRANT OPTION).
const DB_PRIV_COLUMNS: &[(&str, &str)] = &[
    ("Select_priv", "SELECT"),
    ("Insert_priv", "INSERT"),
    ("Update_priv", "UPDATE"),
    ("Delete_priv", "DELETE"),
    ("Create_priv", "CREATE"),
    ("Drop_priv", "DROP"),
    ("References_priv", "REFERENCES"),
    ("Index_priv", "INDEX"),
    ("Alter_priv", "ALTER"),
    ("Create_tmp_table_priv", "CREATE TEMPORARY TABLES"),
    ("Lock_tables_priv", "LOCK TABLES"),
    ("Create_view_priv", "CREATE VIEW"),
    ("Show_view_priv", "SHOW VIEW"),
    ("Create_routine_priv", "CREATE ROUTINE"),
    ("Alter_routine_priv", "ALTER ROUTINE"),
    ("Execute_priv", "EXECUTE"),
    ("Event_priv", "EVENT"),
    ("Trigger_priv", "TRIGGER"),
];

/// A grant pattern for `db` that fits `mysql.db.Db` (64 characters):
/// [`grant_db_pattern`] when it fits, else the name with as many of its
/// `_` escaped as fit, from the left — the account prefix stays exact and
/// only the last underscores stay one-character wildcards. Always narrower
/// than the unescaped name (as Pro).
#[must_use]
pub fn fitting_grant_pattern(db: &str) -> String {
    let full = grant_db_pattern(db);
    if full.len() <= 64 {
        return full;
    }
    let mut budget = 64usize.saturating_sub(db.len());
    let mut out = String::with_capacity(64);
    for c in db.chars() {
        if (c == '_' || c == '%') && budget > 0 {
            out.push('\\');
            budget -= 1;
        }
        out.push(c);
    }
    out
}

/// MySQL `LIKE` semantics of a grant pattern (`_` any one character, `%`
/// any run, `\` escapes); names compare exactly, as on Linux with
/// lower_case_table_names=0.
#[must_use]
pub fn grant_pattern_matches(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('%') => (0..=n.len()).any(|i| go(&p[1..], &n[i..])),
            Some('_') => !n.is_empty() && go(&p[1..], &n[1..]),
            Some('\\') if p.len() > 1 => n.first() == Some(&p[1]) && go(&p[2..], &n[1..]),
            Some(c) => n.first() == Some(c) && go(&p[1..], &n[1..]),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go(&p, &n)
}

/// The database patterns a grant on `db_name` may be stored under: the
/// escaped name, the narrowed form the legacy repair uses when that does not
/// fit, and the unescaped name older releases wrote — only those that fit
/// `mysql.db.Db` (a longer one is error 1059).
#[must_use]
pub fn revoke_patterns(db_name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in [grant_db_pattern(db_name), fitting_grant_pattern(db_name), db_name.to_owned()] {
        if p.len() <= 64 && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Refuse a new database name that an unescaped database-level grant of
/// someone else (a legacy wildcard row of `mysql.db`, or a narrowed long
/// name) would match.
async fn ensure_no_wildcard_grant_covers(config: &MysqlConfig, db_name: &str) -> Result<(), AppError> {
    let rows = mysql_exec(
        config,
        &format!(
            "SELECT Db, User FROM mysql.db WHERE '{}' LIKE Db AND Db <> '{}' AND Db <> '{}' LIMIT 1;",
            mysql_escape(db_name),
            mysql_escape(db_name),
            mysql_escape(&grant_db_pattern(db_name))
        ),
    )
    .await?;
    if let Some(line) = rows.lines().find(|l| !l.trim().is_empty()) {
        tracing::warn!(db_name, grant = line, "database name refused: an old wildcard grant would cover it");
        return Err(AppError::Validation(format!(
            "The database name {db_name} cannot be used on this server (an older grant would give another database user access to it); choose another name"
        )));
    }
    Ok(())
}

/// Where a legacy grant on a panel database goes.
#[derive(Debug, PartialEq, Eq)]
enum RepairTarget {
    /// The fully escaped name (it fits 64 characters).
    Exact(String),
    /// [`fitting_grant_pattern`]: it matches no other account's database,
    /// and new databases it would match are refused at creation
    /// ([`ensure_no_wildcard_grant_covers`]).
    Narrowed(String),
    /// Even the narrowed pattern matches another account's database: the
    /// privileges move to the database's tables (exact names).
    Tables,
}

/// `others`: the databases on the server that belong to another account
/// (or to none the panel knows).
fn repair_target(db: &str, others: &[String]) -> RepairTarget {
    let full = grant_db_pattern(db);
    if full.len() <= 64 {
        return RepairTarget::Exact(full);
    }
    let narrowed = fitting_grant_pattern(db);
    if others.iter().any(|o| o != db && grant_pattern_matches(&narrowed, o)) {
        RepairTarget::Tables
    } else {
        RepairTarget::Narrowed(narrowed)
    }
}

/// Privileges that exist at table level (a database-level-only one, such as
/// CREATE ROUTINE, cannot be given per table).
const TABLE_LEVEL: &[&str] = &[
    "SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "REFERENCES", "INDEX", "ALTER", "CREATE VIEW", "SHOW VIEW", "TRIGGER",
];

/// One `mysql.db` row: `Grant_priv`, then the [`DB_PRIV_COLUMNS`] flags.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DbGrantRow {
    user: String,
    host: String,
    grant_option: bool,
    flags: Vec<bool>,
}

fn grant_rows(out: &str) -> Vec<DbGrantRow> {
    out.lines()
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let [user, host, g, flags @ ..] = f.as_slice() else { return None };
            // `--batch` escapes tabs/newlines/backslashes; such names are
            // not panel-made: left alone.
            if flags.len() != DB_PRIV_COLUMNS.len()
                || user.contains('\\')
                || host.contains('\\')
                || user.chars().chain(host.chars()).any(char::is_control)
            {
                return None;
            }
            Some(DbGrantRow {
                user: (*user).to_owned(),
                host: (*host).to_owned(),
                grant_option: *g == "Y",
                flags: flags.iter().map(|x| *x == "Y").collect(),
            })
        })
        .collect()
}

fn privilege_list(flags: &[bool], only: Option<&[&str]>) -> Vec<&'static str> {
    DB_PRIV_COLUMNS
        .iter()
        .zip(flags)
        .filter(|(_, f)| **f)
        .map(|((_, kw), _)| *kw)
        .filter(|kw| only.is_none_or(|o| o.contains(kw)))
        .collect()
}

/// `now` holds every privilege (and the grant option) `old` held.
fn holds_at_least(old: &DbGrantRow, now: &DbGrantRow) -> bool {
    old.flags.len() == now.flags.len()
        && (!old.grant_option || now.grant_option)
        && old.flags.iter().zip(&now.flags).all(|(had, has)| !*had || *has)
}

/// A `mysql.tables_priv.Table_priv` set (`Select,Insert,Show view`) holds
/// every privilege in `wanted` (and `Grant` when asked).
fn table_privs_cover(stored: &str, wanted: &[&str], grant_option: bool) -> bool {
    let have: Vec<String> = stored.split(',').map(|s| s.trim().to_ascii_lowercase()).collect();
    wanted.iter().all(|w| have.iter().any(|h| *h == w.to_ascii_lowercase()))
        && (!grant_option || have.iter().any(|h| h == "grant"))
}

/// The rows holding a grant stored under exactly `pattern`.
async fn rows_on(config: &MysqlConfig, pattern: &str) -> Result<Vec<DbGrantRow>, AppError> {
    let cols = DB_PRIV_COLUMNS.iter().map(|(c, _)| *c).collect::<Vec<_>>().join(", ");
    let out = mysql_exec(
        config,
        &format!("SELECT User, Host, Grant_priv, {cols} FROM mysql.db WHERE Db = '{}';", mysql_escape(pattern)),
    )
    .await?;
    Ok(grant_rows(&out))
}

/// Move one user's grant from `from` (the legacy wildcard) to `target`:
/// grant first, read the result back, and revoke the old grant only when
/// the new one holds at least what it held. `Ok(false)`: the old grant was
/// kept (logged; the repair runs again at the next start).
async fn move_grant(
    config: &MysqlConfig,
    db: &str,
    from: &str,
    row: &DbGrantRow,
    target: &RepairTarget,
) -> Result<bool, AppError> {
    let (u, h) = (mysql_escape(&row.user), mysql_escape(&row.host));
    let wgo = if row.grant_option { " WITH GRANT OPTION" } else { "" };
    match target {
        RepairTarget::Exact(p) | RepairTarget::Narrowed(p) => {
            let privs = privilege_list(&row.flags, None);
            let privs = if privs.is_empty() { "USAGE".to_owned() } else { privs.join(", ") };
            mysql_exec(config, &format!("GRANT {privs} ON `{p}`.* TO '{u}'@'{h}'{wgo};")).await?;
            let now = rows_on(config, p).await?;
            let kept = now.iter().find(|r| r.user == row.user && r.host == row.host);
            if !kept.is_some_and(|k| holds_at_least(row, k)) {
                tracing::error!(db, user = %row.user, "MySQL grant repair: the new grant does not hold the old privileges; the old grant was kept");
                return Ok(false);
            }
        }
        RepairTarget::Tables => {
            let privs = privilege_list(&row.flags, Some(TABLE_LEVEL));
            let tables = mysql_exec(
                config,
                &format!("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = '{}';", mysql_escape(db)),
            )
            .await?;
            let tables: Vec<&str> = tables.lines().filter(|t| !t.is_empty()).collect();
            if let Some(t) = tables.iter().find(|t| assert_safe_identifier(t).is_err()) {
                tracing::error!(db, table = *t, "MySQL grant repair: unusual table name; the old grant was kept");
                return Ok(false);
            }
            if !privs.is_empty() {
                for t in &tables {
                    mysql_exec(config, &format!("GRANT {} ON `{db}`.`{t}` TO '{u}'@'{h}'{wgo};", privs.join(", "))).await?;
                }
                let stored = mysql_exec(
                    config,
                    &format!(
                        "SELECT Table_name, Table_priv FROM mysql.tables_priv WHERE Db = '{}' AND User = '{u}' AND Host = '{h}';",
                        mysql_escape(db)
                    ),
                )
                .await?;
                let covered = tables.iter().all(|t| {
                    stored.lines().any(|l| {
                        l.split_once('\t').is_some_and(|(name, set)| name == *t && table_privs_cover(set, &privs, row.grant_option))
                    })
                });
                if !covered {
                    tracing::error!(db, user = %row.user, "MySQL grant repair: the per-table grants do not hold the old privileges; the old grant was kept");
                    return Ok(false);
                }
            }
            let lost: Vec<&str> =
                privilege_list(&row.flags, None).into_iter().filter(|p| !TABLE_LEVEL.contains(p)).collect();
            tracing::error!(
                db,
                user = %row.user,
                lost = %lost.join(", "),
                "MySQL grant repair: the database name is too long for an exact grant and the old wildcard reached another \
                 account's database; its privileges are now per table (new tables and the listed database-wide privileges \
                 need a new grant: rename the database to a shorter name)"
            );
        }
    }
    let mut sql = format!("REVOKE ALL PRIVILEGES ON `{from}`.* FROM '{u}'@'{h}';");
    if row.grant_option {
        sql.push_str(&format!(" REVOKE GRANT OPTION ON `{from}`.* FROM '{u}'@'{h}';"));
    }
    mysql_exec(config, &sql).await?;
    Ok(true)
}

/// Bumped when the repair changes: hosts that ran an earlier version run it
/// again (version 1 skipped names too long to escape and could stop early).
const GRANT_REPAIR_VERSION: &str = "2";

/// Rewrite the wildcard grants older releases made on panel databases
/// (`panel_settings.mysql_grants_escaped` = [`GRANT_REPAIR_VERSION`] when
/// done, as Pro). In GRANT, `_` and `%` in a database name are wildcards;
/// new grants are escaped, and this rewrites the old `mysql.db` rows.
/// Only rows whose `Db` is exactly the name of a database the panel manages
/// are changed, each keeping its privileges; any failure leaves the marker
/// unset so the next start tries again. Idempotent.
pub fn spawn_escape_legacy_grants_once(db: sqlx::PgPool, config: Option<MysqlConfig>) {
    let Some(config) = config else { return };
    tokio::spawn(async move {
        const KEY: &str = "mysql_grants_escaped";
        let done: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
            .bind(KEY)
            .fetch_optional(&db)
            .await
            .ok()
            .flatten();
        if done.as_deref() == Some(GRANT_REPAIR_VERSION) {
            return;
        }
        match escape_legacy_grants(&db, &config).await {
            Ok((moved, failed)) => {
                tracing::info!(moved, failed, "MySQL database grants escaped");
                if failed == 0 {
                    let _ = sqlx::query(
                        "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'general', NOW()) \
                         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
                    )
                    .bind(KEY)
                    .bind(GRANT_REPAIR_VERSION)
                    .execute(&db)
                    .await;
                }
            }
            Err(e) => tracing::warn!(error = %e, "MySQL grant escape repair failed (will retry next start)"),
        }
    });
}

async fn escape_legacy_grants(db: &sqlx::PgPool, config: &MysqlConfig) -> Result<(usize, usize), AppError> {
    // With partial_revokes on, MySQL reads `_` literally and `\_` would name
    // another database: nothing to repair.
    let partial = mysql_exec(config, "SELECT @@GLOBAL.partial_revokes;").await?;
    if partial.trim() == "1" {
        return Ok((0, 0));
    }
    let panel: Vec<(String, uuid::Uuid)> =
        sqlx::query_as("SELECT name, account_id FROM databases WHERE db_type = 'mysql' AND strpos(name, '_') > 0")
            .fetch_all(db)
            .await?;
    let owner: std::collections::HashMap<String, uuid::Uuid> =
        panel.into_iter().filter(|(n, _)| assert_safe_identifier(n).is_ok()).collect();
    repair_grants(config, &owner).await
}

/// The MySQL side of [`escape_legacy_grants`]: `owner` maps each panel
/// database name to its account. Returns (moved, failed).
async fn repair_grants(
    config: &MysqlConfig,
    owner: &std::collections::HashMap<String, uuid::Uuid>,
) -> Result<(usize, usize), AppError> {
    if owner.is_empty() {
        return Ok((0, 0));
    }
    let schemata: Vec<String> = mysql_exec(config, "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA;")
        .await?
        .lines()
        .map(str::to_owned)
        .filter(|l| !l.is_empty())
        .collect();
    // Legacy rows are stored under the bare name (no backslash, so the
    // `--batch` output is the name itself).
    let stored: std::collections::HashSet<String> = mysql_exec(config, "SELECT DISTINCT Db FROM mysql.db;")
        .await?
        .lines()
        .map(str::to_owned)
        .collect();
    let (mut moved, mut failed) = (0, 0);
    for (name, account) in owner {
        if !stored.contains(name) {
            continue;
        }
        let others: Vec<String> =
            schemata.iter().filter(|s| *s != name && owner.get(*s) != Some(account)).cloned().collect();
        let target = repair_target(name, &others);
        let rows = match rows_on(config, name).await {
            Ok(rows) => rows,
            Err(e) => {
                failed += 1;
                tracing::warn!(error = %e, db = %name, "could not read a legacy MySQL grant");
                continue;
            }
        };
        for row in rows {
            match move_grant(config, name, name, &row, &target).await {
                Ok(true) => moved += 1,
                Ok(false) => failed += 1,
                Err(e) => {
                    failed += 1;
                    tracing::warn!(error = %e, db = %name, user = %row.user, "could not repair a MySQL grant (old grant kept)");
                }
            }
        }
    }
    Ok((moved, failed))
}

/// Let the helper user work on one database (idempotent).
pub async fn grant_client(config: &MysqlConfig, user: &str, db_name: &str) -> Result<(), AppError> {
    assert_safe_identifier(user)?;
    assert_safe_identifier(db_name)?;
    mysql_exec(
        config,
        &format!("GRANT ALL PRIVILEGES ON `{}`.* TO '{user}'@'localhost';", grant_db_pattern(db_name)),
    )
    .await
    .map(|_| ())
}

/// Remove the helper's access to a database (database deleted). Best effort.
pub async fn revoke_client(config: &MysqlConfig, user: &str, db_name: &str) {
    if assert_safe_identifier(user).is_err() || assert_safe_identifier(db_name).is_err() {
        return;
    }
    // Every form a grant may be stored under (exact, narrowed, old wildcard).
    for pattern in revoke_patterns(db_name) {
        if let Err(e) = mysql_exec(
            config,
            &format!("REVOKE ALL PRIVILEGES ON `{pattern}`.* FROM '{user}'@'localhost';"),
        )
        .await
        {
            tracing::debug!(error = %e, db = db_name, "revoking the database client's access failed");
        }
        let _ = mysql_exec(
            config,
            &format!("REVOKE GRANT OPTION ON `{pattern}`.* FROM '{user}'@'localhost';"),
        )
        .await;
    }
}

/// Stop a running statement of the helper (query timeout). Best effort.
pub async fn kill_query(config: &MysqlConfig, connection_id: u64) {
    if let Err(e) = mysql_exec(config, &format!("KILL QUERY {connection_id};")).await {
        tracing::warn!(error = %e, connection_id, "could not stop a timed-out query");
    }
}

#[cfg(test)]
mod grant_pattern_tests {
    use super::grant_db_pattern;

    #[test]
    fn wildcards_are_escaped() {
        assert_eq!(grant_db_pattern("usr_a_shop"), "usr\\_a\\_shop");
        assert_eq!(grant_db_pattern("a%b"), "a\\%b");
        assert_eq!(grant_db_pattern("plain"), "plain");
    }

    #[test]
    fn grant_name_length_counts_escapes() {
        assert!(super::check_grant_name_length(&"a".repeat(64)).is_ok());
        // 40 chars + 20 underscores = 60 raw, 80 escaped.
        let long = "ab_".repeat(20);
        assert!(long.len() <= 64);
        assert!(super::check_grant_name_length(&long).is_err());
    }

    fn row(user: &str, grant_option: bool, privs: &[&str]) -> super::DbGrantRow {
        super::DbGrantRow {
            user: user.to_owned(),
            host: "localhost".to_owned(),
            grant_option,
            flags: super::DB_PRIV_COLUMNS.iter().map(|(c, _)| privs.contains(c)).collect(),
        }
    }

    #[test]
    fn legacy_grants_get_the_narrowest_safe_target() {
        use super::{RepairTarget, fitting_grant_pattern, grant_pattern_matches, repair_target};
        assert_eq!(repair_target("usr_a_b", &[]), RepairTarget::Exact("usr\\_a\\_b".into()));
        // The escaped form is over 64 characters.
        let long = format!("usr_{}", "a_".repeat(25));
        assert!(long.len() <= 64 && super::grant_db_pattern(&long).len() > 64);
        let fit = fitting_grant_pattern(&long);
        assert_eq!(fit.len(), 64);
        assert!(fit.starts_with("usr\\_a\\_a\\_"), "the account prefix is escaped first");
        assert!(grant_pattern_matches(&fit, &long));
        assert_eq!(repair_target(&long, &["usr_b_wp".to_owned()]), RepairTarget::Narrowed(fit.clone()));
        // Another account's database matches even the narrowed pattern.
        let twin = format!("{}x", &long[..long.len() - 1]);
        assert!(grant_pattern_matches(&fit, &twin));
        assert_eq!(repair_target(&long, &[twin]), RepairTarget::Tables);
    }

    #[test]
    fn revokes_cover_every_stored_form() {
        assert_eq!(super::revoke_patterns("usr_a_b"), vec!["usr\\_a\\_b".to_owned(), "usr_a_b".to_owned()]);
        let long = format!("usr_{}", "a_".repeat(25));
        let p = super::revoke_patterns(&long);
        assert!(p.iter().all(|x| x.len() <= 64), "never a pattern MySQL refuses (1059)");
        assert!(p.contains(&super::fitting_grant_pattern(&long)) && p.contains(&long));
    }

    #[test]
    fn old_grant_is_revoked_only_when_the_new_one_holds_as_much() {
        let old = row("u", false, &["Select_priv", "Lock_tables_priv"]);
        assert!(super::holds_at_least(&old, &old));
        assert!(super::holds_at_least(&old, &row("u", true, &["Select_priv", "Lock_tables_priv", "Insert_priv"])));
        assert!(!super::holds_at_least(&old, &row("u", false, &["Select_priv"])));
        let with_grant = row("u", true, &["Select_priv"]);
        assert!(!super::holds_at_least(&with_grant, &row("u", false, &["Select_priv"])));
        // A malformed read-back is never "enough".
        let mut short = old.clone();
        short.flags.pop();
        assert!(!super::holds_at_least(&old, &short));
    }

    #[test]
    fn table_grants_are_checked_against_tables_priv() {
        assert!(super::table_privs_cover("Select,Insert,Show view", &["SELECT", "SHOW VIEW"], false));
        assert!(!super::table_privs_cover("Select", &["SELECT", "INSERT"], false));
        assert!(!super::table_privs_cover("Select", &["SELECT"], true));
        assert!(super::table_privs_cover("Select,Grant", &["SELECT"], true));
    }

    #[test]
    fn grant_rows_are_read_strictly() {
        let n = super::DB_PRIV_COLUMNS.len();
        let line = format!("usr_a_wp\tlocalhost\tN\t{}", vec!["Y"; n].join("\t"));
        let rows = super::grant_rows(&line);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].flags.iter().all(|f| *f) && !rows[0].grant_option);
        assert!(super::grant_rows(&format!("a\\\\b\tlocalhost\tN\t{}", vec!["Y"; n].join("\t"))).is_empty());
        assert!(super::grant_rows("x\tlocalhost\tN\tY").is_empty());
        assert_eq!(super::privilege_list(&rows[0].flags, Some(super::TABLE_LEVEL)).len(), super::TABLE_LEVEL.len());
    }

    #[test]
    fn grant_patterns_follow_mysql_like() {
        use super::grant_pattern_matches;
        assert!(grant_pattern_matches("usr\\_a\\_b", "usr_a_b"));
        assert!(!grant_pattern_matches("usr\\_a\\_b", "usrxa_b"));
        assert!(grant_pattern_matches("usr_a_b", "usrxaxb"));
        assert!(grant_pattern_matches("usr\\_%", "usr_anything"));
        assert!(!grant_pattern_matches("usr\\_%", "other"));
    }

    /// Real MySQL 8 (partial_revokes off), root with no password on
    /// 127.0.0.1:$GRANT_REPAIR_MYSQL_PORT, e.g. a scratch
    /// `mysqld --initialize-insecure` instance.
    #[tokio::test]
    #[ignore = "needs scratch MySQL: GRANT_REPAIR_MYSQL_PORT"]
    async fn legacy_grants_move_on_a_real_server() {
        use std::collections::HashMap;
        let Ok(port) = std::env::var("GRANT_REPAIR_MYSQL_PORT") else { return };
        let cfg = crate::config::MysqlConfig {
            host: "127.0.0.1".into(),
            port: port.parse().unwrap(),
            root_user: "root".into(),
            root_password: String::new(),
        };
        let x = |sql: String| {
            let cfg = cfg.clone();
            async move { super::mysql_exec(&cfg, &sql).await.unwrap() }
        };
        let long = format!("usr_{}", "a_".repeat(25)); // 54 chars, escaped 79
        let twin = format!("{}x", &long[..long.len() - 1]);
        let mut setup = String::from("DROP USER IF EXISTS 'ga'@'localhost', 'gb'@'localhost', 'gl'@'localhost', 'gt'@'localhost';");
        for d in ["usr_ga_shop", "usrXgaXshop", long.as_str(), twin.as_str(), "usr_gt_long"] {
            setup.push_str(&format!(" DROP DATABASE IF EXISTS `{d}`;"));
        }
        setup.push_str(&format!(
            " CREATE DATABASE usr_ga_shop; CREATE DATABASE usrXgaXshop; CREATE DATABASE `{long}`; \
              CREATE TABLE usr_ga_shop.t (id int); CREATE TABLE `{long}`.t1 (id int); CREATE TABLE `{long}`.t2 (id int); \
              CREATE USER 'ga'@'localhost'; CREATE USER 'gl'@'localhost'; \
              GRANT SELECT, INSERT, LOCK TABLES ON `usr_ga_shop`.* TO 'ga'@'localhost' WITH GRANT OPTION; \
              GRANT ALL PRIVILEGES ON `{long}`.* TO 'gl'@'localhost';"
        ));
        x(setup).await;
        // The legacy wildcard reaches another database.
        assert!(x("SHOW GRANTS FOR 'ga'@'localhost';".into()).await.contains("`usr_ga_shop`"));

        let (a, b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let owner: HashMap<String, uuid::Uuid> = [("usr_ga_shop".to_owned(), a), (long.clone(), b)].into();
        let (moved, failed) = super::repair_grants(&cfg, &owner).await.unwrap();
        assert_eq!((moved, failed), (2, 0));
        let ga = x("SHOW GRANTS FOR 'ga'@'localhost';".into()).await;
        assert!(ga.contains("GRANT SELECT, INSERT, LOCK TABLES ON `usr\\\\_ga\\\\_shop`.* TO `ga`@`localhost` WITH GRANT OPTION"), "{ga}");
        assert!(!ga.contains("`usr_ga_shop`"), "{ga}");
        let gl = x("SHOW GRANTS FOR 'gl'@'localhost';".into()).await;
        let fit = super::fitting_grant_pattern(&long).replace('\\', "\\\\");
        assert!(gl.contains(&format!("GRANT ALL PRIVILEGES ON `{fit}`.*")), "{gl}");
        assert!(!gl.contains(&format!("`{long}`")), "{gl}");
        // Idempotent: nothing left to move.
        assert_eq!(super::repair_grants(&cfg, &owner).await.unwrap(), (0, 0));

        // Another account's database matches even the narrowed pattern:
        // per-table grants, then the wildcard goes.
        x(format!(
            "REVOKE ALL PRIVILEGES ON `{}`.* FROM 'gl'@'localhost'; GRANT SELECT, UPDATE ON `{long}`.* TO 'gl'@'localhost'; \
             CREATE DATABASE `{twin}`;",
            super::fitting_grant_pattern(&long)
        ))
        .await;
        let owner: HashMap<String, uuid::Uuid> = [(long.clone(), b), (twin.clone(), a)].into();
        assert_eq!(super::repair_grants(&cfg, &owner).await.unwrap(), (1, 0));
        let gl = x("SHOW GRANTS FOR 'gl'@'localhost';".into()).await;
        assert!(gl.contains(&format!("GRANT SELECT, UPDATE ON `{long}`.`t1`")), "{gl}");
        assert!(gl.contains(&format!("GRANT SELECT, UPDATE ON `{long}`.`t2`")), "{gl}");
        assert!(!gl.contains(&format!("`{long}`.*")), "{gl}");

        // A grant that cannot be moved (unusual table name) stays, counted.
        x(format!(
            "CREATE TABLE `{long}`.`odd-name` (id int); REVOKE SELECT, UPDATE ON `{long}`.`t1` FROM 'gl'@'localhost'; \
             REVOKE SELECT, UPDATE ON `{long}`.`t2` FROM 'gl'@'localhost'; GRANT SELECT ON `{long}`.* TO 'gl'@'localhost';"
        ))
        .await;
        assert_eq!(super::repair_grants(&cfg, &owner).await.unwrap(), (0, 1));
        assert!(x("SHOW GRANTS FOR 'gl'@'localhost';".into()).await.contains(&format!("GRANT SELECT ON `{long}`.*")));

        // Revoking covers every stored form.
        super::revoke_all_privileges(&cfg, &long, "gl", "localhost").await.unwrap();
        assert!(!x("SHOW GRANTS FOR 'gl'@'localhost';".into()).await.contains(&format!("`{long}`.*")));
        super::revoke_all_privileges(&cfg, "usr_ga_shop", "ga", "localhost").await.unwrap();
        assert!(!x("SHOW GRANTS FOR 'ga'@'localhost';".into()).await.contains("shop"));

        let mut down = String::from("DROP USER IF EXISTS 'ga'@'localhost', 'gl'@'localhost';");
        for d in ["usr_ga_shop", "usrXgaXshop", long.as_str(), twin.as_str()] {
            down.push_str(&format!(" DROP DATABASE IF EXISTS `{d}`;"));
        }
        x(down).await;
    }

    #[test]
    fn repair_marker_is_versioned() {
        // Hosts marked "1" by the first repair must run the new one.
        assert_ne!(super::GRANT_REPAIR_VERSION, "1");
    }
}
