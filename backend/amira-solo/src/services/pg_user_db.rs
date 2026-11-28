//! PostgreSQL user database management — create/drop databases, manage roles.
//!
//! Uses the `psql` CLI with the panel's admin credentials to execute operations
//! on the second PostgreSQL cluster (port 5433) dedicated to hosting users.
//! Admin password is passed via PGPASSWORD environment variable (not CLI args)
//! to avoid exposure in `/proc/<pid>/cmdline`.

use crate::config::PostgresUserConfig;
use crate::error::AppError;

/// Escape a string for safe interpolation into single-quoted PostgreSQL SQL.
///
/// PostgreSQL uses `''` (a doubled single quote) and nothing else: with
/// `standard_conforming_strings = on` — the default since 9.1 — a backslash in
/// a regular string literal is an ordinary character. Doubling it therefore
/// did not add safety, it *changed the value*: a role created with the
/// password `a\b` ended up with `a\\b` and the user could never log in.
fn pg_escape(s: &str) -> String {
    s.replace('\'', "''")
}

/// Validate that an identifier contains only safe characters (defense-in-depth).
///
/// Same rules as MySQL: alphanumeric + underscore, 1-64 chars.
fn assert_safe_pg_identifier(name: &str) -> Result<(), AppError> {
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

/// Supported PostgreSQL privilege keywords.
const VALID_PG_PRIVILEGES: &[&str] = &[
    "ALL PRIVILEGES",
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "CREATE",
    "CONNECT",
    "TEMPORARY",
    "USAGE",
    "REFERENCES",
    "TRIGGER",
];

/// Execute a PostgreSQL command via psql and return stdout.
///
/// Admin password is passed via PGPASSWORD env var to avoid /proc exposure.
pub(crate) async fn pg_exec(config: &PostgresUserConfig, sql: &str) -> Result<String, AppError> {
    let output = tokio::process::Command::new("psql")
        .env("PGPASSWORD", &config.admin_password)
        .args([
            "-h",
            &config.host,
            "-p",
            &config.port.to_string(),
            "-U",
            &config.admin_user,
            "-d",
            "postgres",
            "-t",
            "-A",
            "-c",
            sql,
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute psql: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Sanitize stderr to avoid leaking credentials
        let clean_stderr = stderr
            .replace(&config.admin_password, "[REDACTED]")
            .replace(&config.admin_user, "[ADMIN]");
        Err(AppError::SystemCommand(format!(
            "psql command failed: {clean_stderr}"
        )))
    }
}

/// Execute a PostgreSQL command against a specific database.
async fn pg_exec_db(
    config: &PostgresUserConfig,
    db_name: &str,
    sql: &str,
) -> Result<String, AppError> {
    assert_safe_pg_identifier(db_name)?;
    let output = tokio::process::Command::new("psql")
        .env("PGPASSWORD", &config.admin_password)
        // This runs as the panel's admin role
        // inside a TENANT's database, where the owner sets the defaults and
        // owns `public`. Only pg_catalog is on the path (every operator the
        // statements use is qualified too), the session's own settings win
        // over the database's, and nothing waits for ever. (Not
        // `session_preload_libraries`: only a superuser may set it, the admin
        // role is CREATEDB CREATEROLE, and the connection would be refused.
        // A database owner cannot set it either.)
        .env("PGOPTIONS", "-c search_path=pg_catalog,pg_temp -c statement_timeout=30s -c lock_timeout=10s -c default_transaction_read_only=off -c local_preload_libraries= -c role=none")
        .env("PGCONNECT_TIMEOUT", "10")
        .args([
            "-h",
            &config.host,
            "-p",
            &config.port.to_string(),
            "-U",
            &config.admin_user,
            "-d",
            db_name,
            "-t",
            "-A",
            "-c",
            sql,
        ])
        .output()
        .await
        .map_err(|e| AppError::SystemCommand(format!("failed to execute psql: {e}")))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let clean_stderr = stderr
            .replace(&config.admin_password, "[REDACTED]")
            .replace(&config.admin_user, "[ADMIN]");
        Err(AppError::SystemCommand(format!(
            "psql command failed: {clean_stderr}"
        )))
    }
}

/// Create a PostgreSQL database and its associated role.
pub async fn create_database(
    config: &PostgresUserConfig,
    db_name: &str,
    db_user: &str,
    password: &str,
    conn_limit: i32,
) -> Result<(), AppError> {
    assert_safe_pg_identifier(db_name)?;
    assert_safe_pg_identifier(db_user)?;
    assert_safe_pg_identifier(&config.admin_user)?;
    let escaped_password = pg_escape(password);

    // Create the role with login and connection limit
    let sql = format!(
        "CREATE ROLE {db_user} WITH LOGIN PASSWORD '{escaped_password}' CONNECTION LIMIT {conn_limit};"
    );
    pg_exec(config, &sql).await?;

    // Grant the new role to the admin user so we can SET ROLE and CREATE DATABASE OWNER
    let sql = format!("GRANT {db_user} TO {};", config.admin_user);
    if let Err(e) = pg_exec(config, &sql).await {
        let _ = pg_exec(config, &format!("DROP ROLE IF EXISTS {db_user};")).await;
        return Err(e);
    }

    // Create the database owned by this role
    let sql = format!(
        "CREATE DATABASE {db_name} OWNER {db_user} ENCODING 'UTF8' LC_COLLATE 'en_US.UTF-8' LC_CTYPE 'en_US.UTF-8' TEMPLATE template0;"
    );
    if let Err(e) = pg_exec(config, &sql).await {
        // Compensating cleanup: drop the role we just created
        let _ = pg_exec(
            config,
            &format!("REVOKE {db_user} FROM {};", config.admin_user),
        )
        .await;
        let _ = pg_exec(config, &format!("DROP ROLE IF EXISTS {db_user};")).await;
        return Err(e);
    }

    // Revoke public access and grant full privileges to the owner
    let sql = format!(
        "REVOKE ALL ON DATABASE {db_name} FROM PUBLIC; GRANT ALL PRIVILEGES ON DATABASE {db_name} TO {db_user};"
    );
    if let Err(e) = pg_exec(config, &sql).await {
        let _ = pg_exec(config, &format!("DROP DATABASE IF EXISTS {db_name};")).await;
        let _ = pg_exec(
            config,
            &format!("REVOKE {db_user} FROM {};", config.admin_user),
        )
        .await;
        let _ = pg_exec(config, &format!("DROP ROLE IF EXISTS {db_user};")).await;
        return Err(e);
    }

    // Grant CONNECT on the database to admin (while still a member of the owner role)
    // so we can later query pg_database_size() and run schema-level grants
    let _ = pg_exec(
        config,
        &format!(
            "GRANT CONNECT ON DATABASE {db_name} TO {};",
            config.admin_user
        ),
    )
    .await;

    // Revoke the role membership from admin (no longer needed after DB creation)
    let _ = pg_exec(
        config,
        &format!("REVOKE {db_user} FROM {};", config.admin_user),
    )
    .await;

    Ok(())
}

/// Drop a PostgreSQL database and its associated role. `true` when the role
/// went too (it owned no other database).
pub async fn drop_database(
    config: &PostgresUserConfig,
    db_name: &str,
    db_user: &str,
) -> Result<bool, AppError> {
    assert_safe_pg_identifier(db_name)?;
    assert_safe_pg_identifier(db_user)?;
    assert_safe_pg_identifier(&config.admin_user)?;

    // Terminate active connections to the database
    let escaped_db = pg_escape(db_name);
    let sql = format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{escaped_db}' AND pid <> pg_backend_pid();"
    );
    let _ = pg_exec(config, &sql).await;

    // Grant the owner role to admin temporarily so we can drop the database
    let _ = pg_exec(
        config,
        &format!("GRANT {db_user} TO {};", config.admin_user),
    )
    .await;

    // Drop the database
    let sql = format!("DROP DATABASE IF EXISTS {db_name};");
    pg_exec(config, &sql).await?;

    let _ = pg_exec(config, &format!("REVOKE {db_user} FROM {};", config.admin_user)).await;
    // The owner role goes with its database unless it owns another one; no
    // REASSIGN OWNED (it would also move the other databases the role
    // owns). A role that still has objects or rights in another database
    // of the account is reported, not forced.
    let owns: String = pg_exec(config, &format!("SELECT count(*) FROM pg_catalog.pg_database WHERE datdba = pg_catalog.to_regrole('{db_user}');")).await.unwrap_or_else(|_| "0".to_owned());
    if owns.trim() != "0" {
        return Ok(false);
    }
    if let Err(e) = pg_exec(config, &format!("DROP ROLE IF EXISTS {db_user};")).await {
        // Another database still refers to the role: nothing more is
        // changed, the role and its user row stay; the database is gone,
        // so its row goes (the caller deletes it).
        tracing::warn!(role = db_user, error = %e, "the database's owner role could not be dropped: another database still refers to it");
        return Ok(false);
    }

    Ok(true)
}

/// Create a standalone PostgreSQL role (without an associated database).
pub async fn create_user(
    config: &PostgresUserConfig,
    username: &str,
    password: &str,
    conn_limit: i32,
) -> Result<(), AppError> {
    assert_safe_pg_identifier(username)?;
    let escaped_password = pg_escape(password);

    let sql = format!(
        "CREATE ROLE {username} WITH LOGIN PASSWORD '{escaped_password}' CONNECTION LIMIT {conn_limit};"
    );
    pg_exec(config, &sql).await?;

    Ok(())
}

/// Drop a standalone PostgreSQL role. Nothing is revoked, handed over or
/// dropped first (the caller refuses a user
/// with recorded access): a role that owns anything at all, in any database
/// (relations, sequences, routines, types, schemas, default privileges,
/// large objects, a database), is refused naming where (`account_dbs`: the
/// account's databases, the only ones named); then only DROP ROLE, and its
/// refusal is a 409 with PostgreSQL's reason. Either refusal changes
/// nothing. A role already gone is not an error.
pub async fn drop_user(config: &PostgresUserConfig, username: &str, account_dbs: &[String]) -> Result<(), AppError> {
    assert_safe_pg_identifier(username)?;
    let exists: String = pg_exec(config, &format!("SELECT pg_catalog.to_regrole('{username}') IS NOT NULL;")).await?;
    if exists.trim() != "t" {
        return Ok(());
    }
    let owned = owned_objects(config, username).await?;
    if let Some(text) = owned_refusal(username, &owned, account_dbs) {
        return Err(AppError::Conflict(text));
    }
    if let Err(e) = pg_exec(config, &format!("DROP ROLE IF EXISTS {username};")).await {
        // Another database still has privileges, policies or default
        // privileges for it.
        tracing::warn!(role = username, error = %e, "the database user could not be dropped");
        return Err(AppError::Conflict(role_still_referred_text(&e.to_string())));
    }
    Ok(())
}

/// The 409 text when PostgreSQL refuses DROP ROLE for a role that owns
/// nothing, with its reason (which names the database). Pure.
pub(crate) fn role_still_referred_text(psql_error: &str) -> String {
    let reason: Vec<&str> = psql_error
        .lines()
        .map(|l| l.trim().trim_start_matches("psql command failed:").trim())
        .filter(|l| !l.is_empty())
        .collect();
    format!(
        "Another database still has privileges or policies for this user; remove them there, or ask the administrator. (PostgreSQL: {})",
        reason.join(" ")
    )
}

/// Every object `username` owns, by database (`None`: a shared object, a
/// database it owns), from pg_shdepend: one read-only query over the whole
/// cluster, the objects of every kind (default privileges and large objects
/// included).
async fn owned_objects(config: &PostgresUserConfig, username: &str) -> Result<Vec<(Option<String>, i64)>, AppError> {
    assert_safe_pg_identifier(username)?;
    let out = pg_exec(
        config,
        &format!(
            "SELECT COALESCE(d.datname, ''), count(*) FROM pg_catalog.pg_shdepend s \
               LEFT JOIN pg_catalog.pg_database d ON d.oid = s.dbid \
              WHERE s.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass \
                AND s.refobjid = pg_catalog.to_regrole('{username}') AND s.deptype = 'o' \
              GROUP BY 1 ORDER BY 1;"
        ),
    )
    .await?;
    Ok(out
        .lines()
        .filter_map(|l| {
            let (db, n) = l.trim().rsplit_once('|')?;
            Some(((!db.is_empty()).then(|| db.to_owned()), n.parse().ok()?))
        })
        .collect())
}

/// The 409 text for a user that owns objects, or `None`. A database of
/// another account is not named. Pure.
pub(crate) fn owned_refusal(username: &str, owned: &[(Option<String>, i64)], granted: &[String]) -> Option<String> {
    if owned.is_empty() {
        return None;
    }
    let places: Vec<String> = owned
        .iter()
        .map(|(db, n)| match db {
            Some(d) if granted.iter().any(|g| g == d) => format!("{n} in the database {d}"),
            Some(_) => format!("{n} in another database"),
            None => format!("{n} outside any database (a database it owns)"),
        })
        .collect();
    Some(format!(
        "The database user {username} owns objects ({}): nothing was changed. Connect as the database owner and reassign or drop these objects (ALTER ... OWNER TO the owner, or DROP), then delete the user again; or delete that database first (it removes them with it).",
        places.join(", ")
    ))
}

/// Update a PostgreSQL role's password.
pub async fn update_password(
    config: &PostgresUserConfig,
    username: &str,
    new_password: &str,
) -> Result<(), AppError> {
    assert_safe_pg_identifier(username)?;
    let escaped_password = pg_escape(new_password);

    let sql = format!("ALTER ROLE {username} WITH PASSWORD '{escaped_password}';");
    pg_exec(config, &sql).await?;

    Ok(())
}

/// Get the size of a PostgreSQL database in MB.
pub async fn get_database_size(
    config: &PostgresUserConfig,
    db_name: &str,
) -> Result<i32, AppError> {
    assert_safe_pg_identifier(db_name)?;
    let escaped_name = pg_escape(db_name);
    let sql = format!("SELECT COALESCE(pg_database_size('{escaped_name}') / 1024 / 1024, 0);");
    let result = pg_exec(config, &sql).await?;
    let size: i32 = result.trim().parse().unwrap_or(0);
    Ok(size)
}

/// Grant specific privileges on a database's public schema to a role.
///
/// The admin acts as the database owner only (a temporary membership of the
/// owner role; never of another role). Table privileges go on
/// the owner's tables of `public` and its future ones; tables of other roles
/// (PostGIS's spatial_ref_sys, say) are not touched.
pub async fn grant_privileges(
    config: &PostgresUserConfig,
    db_name: &str,
    db_owner: &str,
    username: &str,
    privileges: &[String],
) -> Result<(), AppError> {
    assert_safe_pg_identifier(db_name)?;
    assert_safe_pg_identifier(db_owner)?;
    assert_safe_pg_identifier(username)?;

    // Every privilege checked BEFORE anything changes.
    let sql = grant_statements(db_name, db_owner, username, privileges)?;
    let mut held = Memberships::take(config, &[db_owner]).await?;
    // One `psql -c`: one transaction, all of it or nothing.
    let result = pg_exec_db(config, db_name, &sql).await.map(|_| ());
    held.release().await;
    result
}

/// The tables of `public` the database owner owns, as a `DO` loop running
/// `GRANT`/`REVOKE {privs} ON <table> {TO|FROM} username`. Pure.
fn owner_tables_sql(verb: &str, privs: &str, db_owner: &str, username: &str) -> String {
    let dir = if verb == "GRANT" { "TO" } else { "FROM" };
    format!(
        "DO $amira$ DECLARE r record; BEGIN FOR r IN SELECT c.oid::pg_catalog.regclass AS o FROM pg_catalog.pg_class c \
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
          WHERE n.nspname = 'public' AND c.relkind IN ('r','p','v','m','f') AND c.relowner = '{db_owner}'::pg_catalog.regrole LOOP \
           EXECUTE pg_catalog.format('{verb} {privs} ON %s {dir} %I', r.o, '{username}'); END LOOP; END $amira$;"
    )
}

/// The statements of [`grant_privileges`], by object: table privileges on
/// the owner's tables of `public` (and its future ones), USAGE on the schema
/// `public`, CONNECT / TEMPORARY on the database. CONNECT and USAGE always
/// (the grant must be usable). An unknown privilege refuses all of it; so
/// does CREATE for a user that is not the database's owner (an extra
/// database user owns nothing; the owner user creates
/// objects). Pure.
pub(crate) fn grant_statements(db_name: &str, db_owner: &str, username: &str, privileges: &[String]) -> Result<String, AppError> {
    const TABLE: &[&str] = &["SELECT", "INSERT", "UPDATE", "DELETE", "REFERENCES", "TRIGGER"];
    const DATABASE: &[&str] = &["CONNECT", "TEMPORARY"];
    let mut table: Vec<String> = Vec::new();
    let mut database: Vec<String> = vec!["CONNECT".to_owned()];
    for p in privileges {
        let upper = p.trim().to_uppercase();
        if !VALID_PG_PRIVILEGES.contains(&upper.as_str()) {
            return Err(AppError::Validation(format!("Invalid PostgreSQL privilege: {p}")));
        }
        if upper == "CREATE" && username != db_owner {
            return Err(AppError::Validation(
                "CREATE is not granted to an additional PostgreSQL user: tables, views and other objects are created by the database's owner user (use it for migrations), and additional users get access to them.".to_owned(),
            ));
        }
        let push = |v: &mut Vec<String>| {
            if !v.contains(&upper) {
                v.push(upper.clone());
            }
        };
        if upper == "ALL PRIVILEGES" {
            table = vec!["ALL PRIVILEGES".to_owned()];
        } else if TABLE.contains(&upper.as_str()) {
            if table.first().map(String::as_str) != Some("ALL PRIVILEGES") {
                push(&mut table);
            }
        } else if DATABASE.contains(&upper.as_str()) {
            push(&mut database);
        }
        // USAGE always; CREATE of the owner itself: it creates as the owner.
    }
    let mut sql = format!("GRANT {} ON DATABASE {db_name} TO {username};", database.join(", "));
    sql.push_str(&format!(" GRANT USAGE ON SCHEMA public TO {username};"));
    // Also for the owner itself (1.29.0's revoke ran
    // REVOKE ALL ON ALL TABLES FROM the owner; a re-grant must restore it).
    if !table.is_empty() {
        let t = table.join(", ");
        sql.push(' ');
        sql.push_str(&owner_tables_sql("GRANT", &t, db_owner, username));
        sql.push_str(&format!(" ALTER DEFAULT PRIVILEGES FOR ROLE {db_owner} IN SCHEMA public GRANT {t} ON TABLES TO {username};"));
    }
    Ok(sql)
}

/// Revoke all privileges on a database from a role: privileges only, no
/// ownership changes. `Some(text)` when the user owns objects there, which
/// it keeps (the answer says so).
pub async fn revoke_all_privileges(
    config: &PostgresUserConfig,
    db_name: &str,
    db_owner: &str,
    username: &str,
) -> Result<Option<String>, AppError> {
    revoke_in_database(config, db_name, db_owner, username).await?;
    if username == db_owner {
        return Ok(None);
    }
    let owned = owned_objects(config, username).await.unwrap_or_default();
    Ok(owned.iter().find(|(d, _)| d.as_deref() == Some(db_name)).map(|(_, n)| {
        format!("{username} still owns {n} object(s) in {db_name}: it keeps them (and full rights on them). Connect as the database owner to reassign or drop them.")
    }))
}

/// The temporary membership of the admin role a change in a tenant's
/// database needs: the database owner's, held once until
/// [`Memberships::release`] (when owner == user it is granted once, and
/// revoked only after the statements that need it).
struct Memberships<'a> {
    config: &'a PostgresUserConfig,
    held: Vec<String>,
}

impl<'a> Memberships<'a> {
    async fn take(config: &'a PostgresUserConfig, roles: &[&str]) -> Result<Memberships<'a>, AppError> {
        let mut m = Memberships { config, held: Vec::new() };
        for role in roles {
            if m.held.iter().any(|h| h == role) {
                continue;
            }
            if let Err(e) = pg_exec(config, &format!("GRANT {role} TO {};", config.admin_user)).await {
                m.release().await;
                return Err(e);
            }
            m.held.push((*role).to_owned());
        }
        Ok(m)
    }

    async fn release(&mut self) {
        while let Some(role) = self.held.pop() {
            let _ = pg_exec(self.config, &format!("REVOKE {role} FROM {};", self.config.admin_user)).await;
        }
    }
}

/// Revoke the privileges of `username` in one database of its account, as
/// the database owner, in one transaction. No ownership changes.
async fn revoke_in_database(config: &PostgresUserConfig, db_name: &str, db_owner: &str, username: &str) -> Result<(), AppError> {
    assert_safe_pg_identifier(db_name)?;
    assert_safe_pg_identifier(db_owner)?;
    assert_safe_pg_identifier(username)?;
    let mut held = Memberships::take(config, &[db_owner]).await?;
    let result = pg_exec_db(config, db_name, &revoke_sql(db_name, db_owner, username)).await.map(|_| ());
    held.release().await;
    result
}

/// The statements of [`revoke_in_database`]: the owner's tables of
/// `public`, the schema, the owner's default privileges, the database (not
/// for the owner itself: a wizard database's own user keeps its database).
/// Pure.
pub(crate) fn revoke_sql(db_name: &str, db_owner: &str, username: &str) -> String {
    let mut sql = String::new();
    if username != db_owner {
        sql.push_str(&owner_tables_sql("REVOKE", "ALL", db_owner, username));
        sql.push(' ');
    }
    sql.push_str(&format!("REVOKE ALL ON SCHEMA public FROM {username}; "));
    sql.push_str(&format!("ALTER DEFAULT PRIVILEGES FOR ROLE {db_owner} IN SCHEMA public REVOKE ALL ON TABLES FROM {username};"));
    if username != db_owner {
        sql.push_str(&format!(" REVOKE ALL PRIVILEGES ON DATABASE {db_name} FROM {username};"));
    }
    sql
}

// ── Built-in database client (services::db_client) ─────────────────────────
// Per-account helper role for the panel's database browser: LOGIN, not a
// superuser, member of the owner role of each of the account's databases
// (granted per database), random password per panel process. Sessions run
// with `role=<owner>` so objects it creates belong to the database owner.

/// Create (or re-key) the helper role.
pub async fn ensure_client_role(
    config: &PostgresUserConfig,
    role: &str,
    password: &str,
) -> Result<(), AppError> {
    assert_safe_pg_identifier(role)?;
    let pw = pg_escape(password);
    pg_exec(
        config,
        &format!(
            "DO $$ BEGIN \
               IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN \
                 CREATE ROLE {role} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE CONNECTION LIMIT 6; \
               END IF; \
             END $$; \
             ALTER ROLE {role} WITH LOGIN PASSWORD '{pw}' CONNECTION LIMIT 6;"
        ),
    )
    .await
    .map(|_| ())
}

/// Make the helper a member of a database's owner role (idempotent).
pub async fn grant_client(
    config: &PostgresUserConfig,
    role: &str,
    owner_role: &str,
) -> Result<(), AppError> {
    assert_safe_pg_identifier(role)?;
    assert_safe_pg_identifier(owner_role)?;
    pg_exec(config, &format!("GRANT {owner_role} TO {role};"))
        .await
        .map(|_| ())
}

/// Remove the helper's membership of an owner role. Best effort.
pub async fn revoke_client(config: &PostgresUserConfig, role: &str, owner_role: &str) {
    if assert_safe_pg_identifier(role).is_err() || assert_safe_pg_identifier(owner_role).is_err() {
        return;
    }
    if let Err(e) = pg_exec(config, &format!("REVOKE {owner_role} FROM {role};")).await {
        tracing::debug!(error = %e, owner_role, "revoking the database client's access failed");
    }
}

// ── Account backups (services::backups) ──────────────────────────────────
//
// Backups dump and restore a hosting database with `pg_dump`/`pg_restore`
// connected as the admin role (password in PGPASSWORD, never on the command
// line) and running as the database's owner role (`--role=<owner>`), so the
// dump can read every object and restored objects belong to the owner. The
// admin is not a superuser and holds no standing membership of owner roles,
// so it takes one for the duration of the dump/restore — the same temporary
// GRANT/REVOKE pattern `create_database` and `grant_privileges` use.

/// Owner-role memberships currently held for backups in this process,
/// counted per role so two overlapping backups of the same database do not
/// revoke each other's membership mid-dump.
static BACKUP_MEMBERSHIPS: std::sync::LazyLock<
    tokio::sync::Mutex<std::collections::HashMap<String, usize>>,
> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));

/// `true` when `role` is a tenant owner role a backup may run as: a safe
/// identifier that is neither the admin role nor a built-in/superuser role
/// name. (A real superuser cannot be granted by the admin anyway; this keeps
/// the error clear and the intent explicit.)
pub fn is_backup_owner_role(config: &PostgresUserConfig, role: &str) -> bool {
    assert_safe_pg_identifier(role).is_ok()
        && role != config.admin_user
        && role != "postgres"
        && !role.starts_with("pg_")
}

/// The role that owns `db_name` in the hosting cluster, or `None` when the
/// database does not exist.
pub async fn database_owner(
    config: &PostgresUserConfig,
    db_name: &str,
) -> Result<Option<String>, AppError> {
    assert_safe_pg_identifier(db_name)?;
    let out = pg_exec(
        config,
        &format!("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '{db_name}';"),
    )
    .await?;
    let owner = out.trim();
    Ok((!owner.is_empty()).then(|| owner.to_owned()))
}

/// Whether a role exists in the hosting cluster.
pub async fn role_exists(config: &PostgresUserConfig, role: &str) -> Result<bool, AppError> {
    assert_safe_pg_identifier(role)?;
    let out = pg_exec(
        config,
        &format!("SELECT 1 FROM pg_roles WHERE rolname = '{role}';"),
    )
    .await?;
    Ok(out.trim() == "1")
}

/// Take (or share) the admin's temporary membership of `owner` for a backup
/// dump or restore. Every successful call must be paired with
/// [`release_backup_owner`].
pub async fn acquire_backup_owner(
    config: &PostgresUserConfig,
    owner: &str,
) -> Result<(), AppError> {
    assert_safe_pg_identifier(&config.admin_user)?;
    if !is_backup_owner_role(config, owner) {
        return Err(AppError::Validation(format!(
            "PostgreSQL role '{owner}' cannot be used for an account backup"
        )));
    }
    let mut held = BACKUP_MEMBERSHIPS.lock().await;
    let count = held.get(owner).copied().unwrap_or(0);
    if count == 0 {
        pg_exec(config, &format!("GRANT {owner} TO {};", config.admin_user)).await?;
    }
    held.insert(owner.to_owned(), count + 1);
    Ok(())
}

/// Drop one hold on the admin's membership of `owner`; the last hold revokes
/// it. Best effort (a failed REVOKE is logged).
pub async fn release_backup_owner(config: &PostgresUserConfig, owner: &str) {
    let mut held = BACKUP_MEMBERSHIPS.lock().await;
    match held.get(owner).copied() {
        Some(n) if n > 1 => {
            held.insert(owner.to_owned(), n - 1);
            return;
        }
        Some(_) => {
            held.remove(owner);
        }
        None => return,
    }
    if assert_safe_pg_identifier(owner).is_err() || assert_safe_pg_identifier(&config.admin_user).is_err() {
        return;
    }
    if let Err(e) = pg_exec(config, &format!("REVOKE {owner} FROM {};", config.admin_user)).await {
        tracing::warn!(owner, error = %e, "could not revoke the temporary backup role membership");
    }
}

/// Recreate an owner role that no longer exists so a backup can be restored
/// into it. The role gets LOGIN but no password: the account owner sets a new
/// one from the panel (the old password is not in the backup).
pub async fn create_owner_role_for_restore(
    config: &PostgresUserConfig,
    owner: &str,
) -> Result<(), AppError> {
    if !is_backup_owner_role(config, owner) {
        return Err(AppError::Validation(format!(
            "PostgreSQL role '{owner}' cannot be used for an account backup"
        )));
    }
    pg_exec(config, &format!("CREATE ROLE {owner} WITH LOGIN;")).await?;
    Ok(())
}

/// Recreate a missing database for a restore, owned by `owner`, with the same
/// settings and grants [`create_database`] uses. The caller must hold the
/// admin's membership of `owner` ([`acquire_backup_owner`]).
pub async fn create_database_for_restore(
    config: &PostgresUserConfig,
    db_name: &str,
    owner: &str,
) -> Result<(), AppError> {
    assert_safe_pg_identifier(db_name)?;
    assert_safe_pg_identifier(&config.admin_user)?;
    if !is_backup_owner_role(config, owner) {
        return Err(AppError::Validation(format!(
            "PostgreSQL role '{owner}' cannot be used for an account backup"
        )));
    }
    pg_exec(
        config,
        &format!(
            "CREATE DATABASE {db_name} OWNER {owner} ENCODING 'UTF8' LC_COLLATE 'en_US.UTF-8' LC_CTYPE 'en_US.UTF-8' TEMPLATE template0;"
        ),
    )
    .await?;
    pg_exec(
        config,
        &format!(
            "REVOKE ALL ON DATABASE {db_name} FROM PUBLIC; GRANT ALL PRIVILEGES ON DATABASE {db_name} TO {owner}; GRANT CONNECT ON DATABASE {db_name} TO {};",
            config.admin_user
        ),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{is_backup_owner_role, pg_escape, PostgresUserConfig};

    #[test]
    fn only_single_quotes_are_doubled() {
        assert_eq!(pg_escape("plain"), "plain");
        assert_eq!(pg_escape("O'Brien"), "O''Brien");
        assert_eq!(pg_escape("a''b"), "a''''b");
    }

    #[test]
    fn backslashes_survive_untouched() {
        // With standard_conforming_strings = on a backslash is literal, so
        // doubling it silently corrupted every password containing one.
        assert_eq!(pg_escape(r"pa\ss"), r"pa\ss");
        assert_eq!(pg_escape(r"C:\temp\x"), r"C:\temp\x");
        assert_eq!(pg_escape(r"back\'slash"), r"back\''slash");
    }

    #[test]
    fn backup_owner_roles_exclude_privileged_names() {
        let cfg = PostgresUserConfig {
            host: "127.0.0.1".into(),
            port: 5433,
            admin_user: "amira_pgadmin".into(),
            admin_password: "x".into(),
        };
        assert!(is_backup_owner_role(&cfg, "usr_alice_shop"));
        assert!(!is_backup_owner_role(&cfg, "amira_pgadmin"));
        assert!(!is_backup_owner_role(&cfg, "postgres"));
        assert!(!is_backup_owner_role(&cfg, "pg_read_all_data"));
        assert!(!is_backup_owner_role(&cfg, "bad-name"));
        assert!(!is_backup_owner_role(&cfg, ""));
    }
}
// ── PostGIS ─────────────────────────────────────────────────────────

/// Extensions a customer database may have that only a superuser can create.
/// The panel creates them through the root helper (installer/solo/lib/sudoers.sh,
/// `pg-extension.sh`); backup restores skip their CREATE/COMMENT
/// statements, which the database owner may not run, after enabling them.
pub const HELPER_EXTENSIONS: &[&str] = &["postgis", "postgis_raster", "postgis_topology"];

/// Helper that creates or drops a [`HELPER_EXTENSIONS`] entry as postgres.
const PG_EXTENSION_HELPER: &str = "/usr/local/lib/amira-solo/pg-extension.sh";

/// Switch one of [`HELPER_EXTENSIONS`] on or off in a customer database.
pub async fn set_extension(db_name: &str, extension: &str, enabled: bool) -> Result<(), AppError> {
    assert_safe_pg_identifier(db_name)?;
    if !HELPER_EXTENSIONS.contains(&extension) {
        return Err(AppError::Validation(format!("The {extension} extension cannot be managed here")));
    }
    let action = if enabled { "enable" } else { "disable" };
    // The helper takes the database's catalog locks (a second change of the
    // database queues behind them); when an open transaction keeps them
    // past its lock_timeout it answers "busy", and it is tried again here.
    let mut attempt = 0u32;
    loop {
        let output = crate::sudo::Sudo::new()
            .args(["-n", PG_EXTENSION_HELPER, action, db_name, extension])
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .map_err(|e| AppError::SystemCommand(format!("could not run {PG_EXTENSION_HELPER}: {e}")))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        attempt += 1;
        if helper_busy(&stderr) && attempt < BUSY_ATTEMPTS {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            continue;
        }
        return Err(extension_error(extension, enabled, &stderr));
    }
}

/// Tries of [`set_extension`] while another change of the database holds
/// the helper's catalog locks (each try waits up to its 20 s lock_timeout
/// first): about a minute in all.
const BUSY_ATTEMPTS: u32 = 3;

/// Whether the helper said another extension change of the database runs.
/// Pure.
fn helper_busy(stderr: &str) -> bool {
    helper_reason(stderr).is_some_and(|r| r.starts_with("busy:"))
}

/// A customer-readable reason a helper call failed.
/// The helper's own reason: the text after `pg-extension: ` in the first
/// line that has it, wherever it is in the line (a refusal raised in SQL
/// arrives as `ERROR:  pg-extension: refused: …`). Pure.
fn helper_reason(text: &str) -> Option<String> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("NOTICE:"))
        .find_map(|l| l.find("pg-extension: ").map(|i| l[i + "pg-extension: ".len()..].trim().to_owned()))
        .filter(|r| !r.is_empty())
}

fn extension_error(extension: &str, enabled: bool, stderr: &str) -> AppError {
    let text = stderr.trim();
    if text.contains("could not open extension control file") || text.contains("is not available") {
        return AppError::BadRequest(format!(
            "{extension} is not installed on this server yet; run the panel upgrade (amira-solo-upgrade)"
        ));
    }
    // Checked first: sudo may prefix harmless warnings ("unable to resolve
    // host …") to the real PostgreSQL error.
    if !enabled && text.contains("depends on") {
        return AppError::Conflict(format!(
            "{extension} is still in use by tables or columns in this database; remove them first"
        ));
    }
    // The helper's own refusal (exit 2, "pg-extension: …") is
    // the request's problem, said in its words (422), not a server error.
    // It may come inside a PostgreSQL error (`ERROR:  pg-extension: refused:
    // …`, raised in the helper's SQL), after NOTICE lines: the reason is
    // taken wherever `pg-extension: ` occurs in a line; NOTICE / CONTEXT
    // lines are never shown.
    if let Some(reason) = helper_reason(&text) {
        return AppError::Validation(reason);
    }
    let sudo_refused = ["a password is required", "is not allowed to run", "is not in the sudoers", "command not found"]
        .iter()
        .any(|needle| text.contains(needle))
        || (text.contains("No such file") && text.contains("pg-extension"));
    if sudo_refused {
        return AppError::Internal(format!(
            "this server cannot manage {extension} yet; run the panel upgrade (amira-solo-upgrade)"
        ));
    }
    let detail = text
        .lines()
        .map(|l| l.trim_start_matches("pg-extension: ").trim_start_matches("ERROR:  ").trim())
        .find(|l| !l.is_empty() && !l.starts_with("sudo:") && !l.starts_with("NOTICE:") && !l.starts_with("CONTEXT:") && !l.starts_with("WARNING:"))
        .unwrap_or("unknown error");
    AppError::SystemCommand(format!("could not {} {extension}: {detail}", if enabled { "enable" } else { "disable" }))
}

/// Whether `extension` is installed in `db_name` (the admin role has CONNECT
/// on every customer database).
pub async fn has_extension(config: &PostgresUserConfig, db_name: &str, extension: &str) -> Result<bool, AppError> {
    assert_safe_pg_identifier(extension)?;
    let out = pg_exec_db(
        config,
        db_name,
        &format!("SELECT 1 FROM pg_catalog.pg_extension WHERE extname OPERATOR(pg_catalog.=) '{}';", pg_escape(extension)),
    )
    .await?;
    Ok(out.trim() == "1")
}

/// For a `pg_restore -l` table of contents: the [`HELPER_EXTENSIONS`] the dump
/// creates, and the same list without their EXTENSION and COMMENT entries
/// (to restore with `--use-list` once the panel has created them).
pub fn split_helper_extensions(toc: &str) -> (Vec<String>, String) {
    let mut found = Vec::new();
    let mut kept = String::with_capacity(toc.len());
    for line in toc.lines() {
        // "1234; 3079 16385 EXTENSION - postgis " / "4321; 0 0 COMMENT - EXTENSION postgis "
        let words: Vec<&str> = line.split_whitespace().collect();
        let ext = match words.as_slice() {
            [_, _, _, "EXTENSION", "-", name, ..] => Some(*name),
            [_, _, _, "COMMENT", "-", "EXTENSION", name, ..] => Some(*name),
            _ => None,
        }
        .filter(|name| !line.trim_start().starts_with(';') && HELPER_EXTENSIONS.contains(name));
        match ext {
            Some(name) => {
                if words[3] == "EXTENSION" && !found.iter().any(|f| f == name) {
                    found.push(name.to_owned());
                }
            }
            None => {
                kept.push_str(line);
                kept.push('\n');
            }
        }
    }
    (found, kept)
}

/// For a plain SQL dump line: the [`HELPER_EXTENSIONS`] entry it creates
/// (`CREATE EXTENSION [IF NOT EXISTS] postgis …`) or comments on
/// (`COMMENT ON EXTENSION postgis …`), as (name, is_create).
pub fn helper_extension_statement(stmt: &str) -> Option<(&'static str, bool)> {
    let words = pg_leading_words(stmt, 6);
    let w: Vec<&str> = words.iter().map(String::as_str).collect();
    let (name, create) = match w.as_slice() {
        ["create", "extension", "if", "not", "exists", name, ..] => (*name, true),
        ["create", "extension", name, ..] => (*name, true),
        ["comment", "on", "extension", name, ..] => (*name, false),
        _ => return None,
    };
    // A quoted name ("postgis") is exact; an unquoted one was folded.
    let name = name.strip_prefix('"').unwrap_or(name);
    HELPER_EXTENSIONS.iter().find(|e| **e == name).map(|e| (*e, create))
}

/// The first `max` words of a PostgreSQL statement as the server reads
/// them: white space, `--` comments and nested `/* */`
/// comments between them skipped; an unquoted word folded to lower case; a
/// quoted identifier exact, marked by a leading `"`. It stops at anything
/// else (a string, a parenthesis, `;`). Pure.
pub fn pg_leading_words(sql: &str, max: usize) -> Vec<String> {
    let b: Vec<char> = sql.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() && out.len() < max {
        let c = b[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '-' && b.get(i + 1) == Some(&'-') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && b.get(i + 1) == Some(&'*') {
            let mut depth = 0;
            while i < b.len() {
                if b[i] == '/' && b.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == '*' && b.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return out;
            }
        } else if c == '"' {
            let mut w = String::from("\"");
            i += 1;
            loop {
                match b.get(i) {
                    None => return out,
                    Some('"') if b.get(i + 1) == Some(&'"') => {
                        w.push('"');
                        i += 2;
                    }
                    Some('"') => {
                        i += 1;
                        break;
                    }
                    Some(&ch) => {
                        w.push(ch);
                        i += 1;
                    }
                }
            }
            out.push(w);
        } else if c.is_alphabetic() || c == '_' {
            let mut w = String::new();
            while i < b.len() && (b[i].is_alphanumeric() || b[i] == '_' || b[i] == '$') {
                w.push(b[i].to_ascii_lowercase());
                i += 1;
            }
            out.push(w);
        } else {
            break;
        }
    }
    out
}

#[cfg(test)]
mod extension_tests {
    use super::*;

    #[test]
    fn extension_errors_ignore_sudo_warnings() {
        let in_use = "sudo: unable to resolve host myserver: Name or service not known\n\
                      ERROR:  cannot drop extension postgis because other objects depend on it\n\
                      DETAIL:  column geom of table places depends on type geography\n";
        assert!(matches!(extension_error("postgis", false, in_use), AppError::Conflict(_)));
        let other = "sudo: unable to resolve host myserver: Name or service not known\nERROR:  permission denied for database x\n";
        match extension_error("postgis", true, other) {
            AppError::SystemCommand(m) => assert!(m.contains("permission denied"), "{m}"),
            e => panic!("unexpected {e:?}"),
        }
        let refused = "sudo: a password is required\n";
        assert!(matches!(extension_error("postgis", true, refused), AppError::Internal(_)));
    }

    /// A refusal raised in the helper's SQL arrives as
    /// `ERROR:  pg-extension: refused: …` after NOTICE lines. The reason is
    /// found anywhere in its line; NOTICE lines are never the message.
    #[test]
    fn the_helper_reason_is_found_inside_a_postgres_error() {
        let stderr = "NOTICE:  event trigger \"amira_pgx_lock\" does not exist, skipping\n\
                      NOTICE:  schema \"amira_pgx_lock\" does not exist, skipping\n\
                      ERROR:  pg-extension: refused: the public (or topology) schema holds objects the extension could pick up; remove them first\n\
                      CONTEXT:  PL/pgSQL function inline_code_block line 34 at RAISE\n";
        match extension_error("postgis", true, stderr) {
            AppError::Validation(m) => assert!(m.starts_with("refused: the public (or topology) schema") && !m.contains("NOTICE"), "{m}"),
            e => panic!("unexpected {e:?}"),
        }
        match extension_error("postgis", true, "pg-extension: database usr_x_db does not exist\n") {
            AppError::Validation(m) => assert_eq!(m, "database usr_x_db does not exist"),
            e => panic!("unexpected {e:?}"),
        }
        // A NOTICE line that quotes the prefix is not a reason; nor the detail.
        match extension_error("postgis", true, "NOTICE:  pg-extension: x\nERROR:  permission denied for schema public\n") {
            AppError::SystemCommand(m) => assert!(m.contains("permission denied") && !m.contains("NOTICE"), "{m}"),
            e => panic!("unexpected {e:?}"),
        }
        match extension_error("postgis", true, "NOTICE:  something\nERROR:  boom\n") {
            AppError::SystemCommand(m) => assert!(m.ends_with("boom"), "{m}"),
            e => panic!("unexpected {e:?}"),
        }
    }

    /// "busy" (another change of the database runs)
    /// is tried again; a refusal is not.
    #[test]
    fn a_busy_helper_is_tried_again() {
        assert!(helper_busy("ERROR:  pg-extension: busy: another change of this database is running (an open transaction or another extension change); try again\nCONTEXT:  x\n"));
        assert!(!helper_busy("ERROR:  pg-extension: refused: the database has prepared transactions\n"));
        assert!(!helper_busy("NOTICE:  pg-extension: busy: x\n"));
        assert!(BUSY_ATTEMPTS >= 2);
    }

    #[test]
    fn restore_list_drops_postgis_entries_only() {
        let toc = ";\n; Archive created at 2026-10-27\n;\n2; 3079 16385 EXTENSION - postgis \n4321; 0 0 COMMENT - EXTENSION postgis \n5; 3079 1 EXTENSION - pgcrypto \n220; 1259 16400 TABLE public places usr_admin_maps\n";
        let (found, kept) = split_helper_extensions(toc);
        assert_eq!(found, vec!["postgis".to_owned()]);
        assert!(!kept.contains("EXTENSION - postgis"));
        assert!(!kept.contains("COMMENT - EXTENSION postgis"));
        assert!(kept.contains("EXTENSION - pgcrypto"));
        assert!(kept.contains("TABLE public places"));
        let (none, same) = split_helper_extensions("220; 1259 16400 TABLE public t o\n");
        assert!(none.is_empty());
        assert_eq!(same, "220; 1259 16400 TABLE public t o\n");
    }

    #[test]
    fn plain_dump_statements_are_recognised() {
        assert_eq!(helper_extension_statement("CREATE EXTENSION IF NOT EXISTS postgis WITH SCHEMA public;"), Some(("postgis", true)));
        assert_eq!(helper_extension_statement("CREATE EXTENSION postgis_topology;"), Some(("postgis_topology", true)));
        assert_eq!(helper_extension_statement("COMMENT ON EXTENSION postgis IS 'PostGIS geometry';"), Some(("postgis", false)));
        assert_eq!(helper_extension_statement("CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;"), None);
        assert_eq!(helper_extension_statement("INSERT INTO t VALUES ('CREATE EXTENSION postgis');"), None);
    }

    /// The in-database statements run as an admin role
    /// like production's (CREATEDB CREATEROLE, not a superuser). Against a
    /// scratch cluster: PGU_TEST_HOST (a socket folder works), PGU_TEST_PORT,
    /// PGU_TEST_SUPERUSER (default postgres, trust or PGPASSWORD).
    #[tokio::test]
    #[ignore = "needs PGU_TEST_HOST / PGU_TEST_PORT"]
    async fn db_pg_exec_db_works_for_a_non_superuser_admin() {
        let host = std::env::var("PGU_TEST_HOST").expect("PGU_TEST_HOST");
        let port: u16 = std::env::var("PGU_TEST_PORT").expect("PGU_TEST_PORT").parse().unwrap();
        let su = std::env::var("PGU_TEST_SUPERUSER").unwrap_or_else(|_| "postgres".to_owned());
        let run = |user: &str, db: &str, sql: &str| {
            let o = std::process::Command::new("psql")
                .args(["-h", &host, "-p", &port.to_string(), "-U", user, "-d", db, "-v", "ON_ERROR_STOP=1", "-Atc", sql])
                .output()
                .unwrap();
            (o.status.success(), String::from_utf8_lossy(&o.stdout).trim().to_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
        };
        let psql = |sql: &str| {
            let (ok, _, err) = run(&su, "postgres", sql);
            assert!(ok, "{sql}: {err}");
        };
        let q = |db: &str, sql: &str| run(&su, db, sql).1;
        for d in ["c01_db", "c01_db2", "c01_pw"] {
            psql(&format!("DROP DATABASE IF EXISTS {d}"));
        }
        for r in run(&su, "postgres", "SELECT rolname FROM pg_roles WHERE rolname LIKE 'amira\\_gone\\_%' OR rolname LIKE 'c01\\_pin%' OR rolname = 'c01_pwo'").1.lines() {
            psql(&format!("DROP ROLE IF EXISTS {r}"));
        }
        for r in ["c01_user", "c01_user2", "c01_user3", "c01_owner", "c01_owner2", "c01_admin"] {
            psql(&format!("DROP ROLE IF EXISTS {r}"));
        }
        psql("CREATE ROLE c01_admin LOGIN CREATEDB CREATEROLE PASSWORD 'pw'");
        let config = PostgresUserConfig { host: host.clone(), port, admin_user: "c01_admin".to_owned(), admin_password: "pw".to_owned() };
        // Two accounts, each with a wizard database; PostGIS on in the second.
        let wz1 = create_database(&config, "c01_db", "c01_owner", "pw", 5).await;
        let wz2 = create_database(&config, "c01_db2", "c01_owner2", "pw", 5).await;
        let postgis = run(&su, "c01_db2", "CREATE EXTENSION postgis;");
        let owners = || (q("postgres", "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'c01_db'"), q("postgres", "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'c01_db2'"));
        run(&su, "c01_db", "SET ROLE c01_owner; CREATE TABLE t (a int); INSERT INTO t VALUES (1);");
        let r = pg_exec_db(&config, "c01_db", "SELECT 1;").await;
        let made = pg_exec(&config, "CREATE ROLE c01_user LOGIN;").await;
        // The 1.29.0 model: CREATE is refused (422) before anything changes.
        let create = grant_privileges(&config, "c01_db", "c01_owner", "c01_user", &["SELECT".to_owned(), "CREATE".to_owned()]).await;
        let connect_after_create = q("c01_db", "SELECT has_database_privilege('c01_user','c01_db','CONNECT')");
        let granted = grant_privileges(&config, "c01_db", "c01_owner", "c01_user", &["SELECT".to_owned(), "INSERT".to_owned()]).await;
        let rights = q("c01_db", "SELECT has_table_privilege('c01_user','t','SELECT'), has_table_privilege('c01_user','t','INSERT'), has_table_privilege('c01_user','t','UPDATE'), has_schema_privilege('c01_user','public','CREATE'), has_database_privilege('c01_user','c01_db','CONNECT')");
        let bad = grant_privileges(&config, "c01_db", "c01_owner", "c01_user", &["SELECT".to_owned(), "DROP".to_owned()]).await;
        // PostGIS on: CONNECT only, then SELECT, for the same user in the
        // second account's database (spatial_ref_sys belongs to postgres).
        let gis_connect = grant_privileges(&config, "c01_db2", "c01_owner2", "c01_user", &["CONNECT".to_owned()]).await;
        let gis_select = grant_privileges(&config, "c01_db2", "c01_owner2", "c01_user", &["SELECT".to_owned()]).await;
        let gis_revoke = revoke_all_privileges(&config, "c01_db2", "c01_owner2", "c01_user").await;
        let gis_regrant = grant_privileges(&config, "c01_db2", "c01_owner2", "c01_user", &["CONNECT".to_owned()]).await;
        // The tenant gives CREATE by hand; the user makes a table of its own.
        run(&su, "c01_db", "SET ROLE c01_owner; GRANT CREATE ON SCHEMA public TO c01_user;");
        let own = run("c01_user", "c01_db", "CREATE TABLE mine (a int); INSERT INTO mine SELECT pg_catalog.generate_series(1, 1000);");
        let both = ["c01_db".to_owned(), "c01_db2".to_owned()];
        let attrs = || q("postgres", "SELECT rolcanlogin::text || '|' || (rolpassword IS NULL)::text || '|' || rolconnlimit::text FROM pg_authid WHERE rolname = 'c01_user'");
        let state = || (q("c01_db", "SELECT tableowner FROM pg_tables WHERE tablename = 'mine'"), q("c01_db", "SELECT count(*) FROM mine"), q("c01_db", "SELECT has_table_privilege('c01_user','t','SELECT')"), q("c01_db2", "SELECT has_database_privilege('c01_user','c01_db2','CONNECT')"), owners());
        let before = state();
        let refused = drop_user(&config, "c01_user", &both).await;
        let after_refusal = state();
        // A revoke keeps the user's objects, and says so.
        let revoke = revoke_all_privileges(&config, "c01_db", "c01_owner", "c01_user").await;
        let after_revoke = state();
        // TEMPORARY: the session below makes a temporary table.
        let regrant = grant_privileges(&config, "c01_db", "c01_owner", "c01_user", &["SELECT".to_owned(), "TEMPORARY".to_owned()]).await;
        // A temporary table of an open session is owned too: refused.
        let mut temp = std::process::Command::new("psql")
            .args(["-h", &host, "-p", &port.to_string(), "-U", "c01_user", "-d", "c01_db", "-c", "CREATE TEMP TABLE tt (a int); SELECT pg_sleep(4); DROP TABLE tt; DROP TABLE mine;"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let with_temp = drop_user(&config, "c01_user", &both).await;
        let temp_ok = temp.wait().map(|s| s.success()).unwrap_or(false);
        // The server drops a session's temporary table just after the client
        // has gone.
        for _ in 0..50 {
            if owned_objects(&config, "c01_user").await.map(|o| o.is_empty()).unwrap_or(false) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        // Owning nothing but still granted, the delete
        // revokes nothing: DROP ROLE is refused (privileges) and every
        // privilege, attribute and row stays.
        let privs = || (q("c01_db", "SELECT has_table_privilege('c01_user','t','SELECT'), has_database_privilege('c01_user','c01_db','CONNECT')"), q("c01_db2", "SELECT has_database_privilege('c01_user','c01_db2','CONNECT')"), attrs());
        let privs_before = privs();
        let granted_refusal = drop_user(&config, "c01_user", &both).await;
        let privs_after = privs();
        // Revoked first (its own action), then the delete works.
        let rev1 = revoke_all_privileges(&config, "c01_db", "c01_owner", "c01_user").await;
        let rev2 = revoke_all_privileges(&config, "c01_db2", "c01_owner2", "c01_user").await;
        let dropped = drop_user(&config, "c01_user", &both).await;
        let role_left = q("postgres", "SELECT count(*) FROM pg_roles WHERE rolname = 'c01_user'");
        // PostGIS on: a second user granted SELECT, then deleted.
        let u2 = pg_exec(&config, "CREATE ROLE c01_user2 LOGIN;").await;
        let u2_select = grant_privileges(&config, "c01_db2", "c01_owner2", "c01_user2", &["SELECT".to_owned()]).await;
        let u2_revoked = revoke_all_privileges(&config, "c01_db2", "c01_owner2", "c01_user2").await;
        let u2_dropped = drop_user(&config, "c01_user2", &both).await;
        // The wizard's own user (owner == grantee): SELECT only, then ALL.
        let wiz_revoke = revoke_all_privileges(&config, "c01_db2", "c01_owner2", "c01_owner2").await;
        let wiz_select = grant_privileges(&config, "c01_db2", "c01_owner2", "c01_owner2", &["SELECT".to_owned(), "CREATE".to_owned()]).await;
        // The owner's table rights revoked as 1.29.0 did,
        // then granted again: its queries work.
        run(&su, "c01_db2", "SET ROLE c01_owner2; CREATE TABLE w (a int); REVOKE ALL ON ALL TABLES IN SCHEMA public FROM c01_owner2; ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM c01_owner2;");
        let owner_select_before = q("c01_db2", "SELECT has_table_privilege('c01_owner2','w','SELECT')");
        let owner_select = grant_privileges(&config, "c01_db2", "c01_owner2", "c01_owner2", &["SELECT".to_owned()]).await;
        let owner_select_after = q("c01_db2", "SELECT has_table_privilege('c01_owner2','w','SELECT'), has_table_privilege('c01_owner2','w','INSERT')");
        let owner_all = grant_privileges(&config, "c01_db2", "c01_owner2", "c01_owner2", &["ALL PRIVILEGES".to_owned()]).await;
        let owner_insert = run(&su, "c01_db2", "SET ROLE c01_owner2; INSERT INTO w VALUES (1); SELECT count(*) FROM w;");
        let owner_refused = drop_user(&config, "c01_owner2", &both).await;
        // Account 2's
        // owner pins another account's role in its own database, each way;
        // the delete is refused with PostgreSQL's reason and changes
        // nothing, account 2 is unchanged.
        let mut pins = Vec::new();
        for (i, pin) in [
            "GRANT CONNECT ON DATABASE c01_db2 TO {r}",
            "GRANT SELECT ON w TO {r}",
            "CREATE POLICY p_{r} ON w TO {r} USING (true)",
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO {r}",
        ]
        .iter()
        .enumerate()
        {
            let r = format!("c01_pin{i}");
            let made = pg_exec(&config, &format!("CREATE ROLE {r} LOGIN;")).await.is_ok();
            let pinned = run(&su, "c01_db2", &format!("SET ROLE c01_owner2; {};", pin.replace("{r}", &r)));
            let dropped = drop_user(&config, &r, &[]).await;
            let refused = match &dropped {
                Err(AppError::Conflict(m)) => m.contains("Another database still has privileges or policies") && m.contains("c01_db2"),
                _ => false,
            };
            let left = q("postgres", &format!("SELECT rolcanlogin FROM pg_roles WHERE rolname = '{r}'"));
            pins.push((r, made, pinned.0, refused, left));
        }
        // A wizard database whose owner role another tenant pinned.
        let pw = create_database(&config, "c01_pw", "c01_pwo", "pw", 5).await;
        let pw_pin = run(&su, "c01_db2", "SET ROLE c01_owner2; GRANT SELECT ON w TO c01_pwo;");
        let pw_drop = drop_database(&config, "c01_pw", "c01_pwo").await;
        let pw_left = (q("postgres", "SELECT count(*) FROM pg_database WHERE datname = 'c01_pw'"), q("postgres", "SELECT count(*) FROM pg_roles WHERE rolname = 'c01_pwo'"));
        let w_rows_kept = q("c01_db2", "SELECT count(*) FROM w");
        let final_owners = owners();
        // A wizard database deleted, then its user.
        let wz_drop = drop_database(&config, "c01_db2", "c01_owner2").await;
        // Account 2's database is gone: the pinned users can be deleted now.
        let mut after = Vec::new();
        for (r, ..) in &pins {
            after.push(drop_user(&config, r, &[]).await.is_ok());
        }
        let pwo_after = drop_user(&config, "c01_pwo", &[]).await.is_ok();
        let wz_user = drop_user(&config, "c01_owner2", &[]).await;
        // Account deletion order: the database first, then a user that owned
        // a table in it.
        let u3 = pg_exec(&config, "CREATE ROLE c01_user3 LOGIN;").await;
        let u3_grant = grant_privileges(&config, "c01_db", "c01_owner", "c01_user3", &["SELECT".to_owned()]).await;
        run(&su, "c01_db", "SET ROLE c01_owner; GRANT CREATE ON SCHEMA public TO c01_user3;");
        let u3_table = run("c01_user3", "c01_db", "CREATE TABLE u3t (a int);");
        let db_first = drop_database(&config, "c01_db", "c01_owner").await;
        let u3_dropped = drop_user(&config, "c01_user3", &[]).await;
        psql("DROP DATABASE IF EXISTS c01_db");
        for r in ["c01_user", "c01_user2", "c01_user3", "c01_owner", "c01_owner2", "c01_admin"] {
            psql(&format!("DROP ROLE IF EXISTS {r}"));
        }
        wz1.expect("wizard database of account 1");
        wz2.expect("wizard database of account 2");
        assert!(postgis.0, "PostGIS: {}", postgis.2);
        r.expect("pg_exec_db as a CREATEDB CREATEROLE admin");
        made.expect("the admin creates the user");
        assert!(matches!(create, Err(AppError::Validation(_))), "CREATE is a 422: {create:?}");
        assert_eq!(connect_after_create, "f", "nothing granted by the refused request");
        granted.expect("SELECT, INSERT granted");
        assert_eq!(rights, "t|t|f|f|t", "table SELECT/INSERT, no UPDATE, no schema CREATE, CONNECT");
        assert!(matches!(bad, Err(AppError::Validation(_))), "an unknown privilege is a 422: {bad:?}");
        gis_connect.expect("CONNECT only with PostGIS");
        gis_select.expect("SELECT with PostGIS");
        gis_revoke.expect("revoke with PostGIS");
        gis_regrant.expect("CONNECT again with PostGIS");
        assert!(own.0, "the user creates its own table: {}", own.2);
        let expected = ("c01_user".to_owned(), "1000".to_owned(), "t".to_owned(), "t".to_owned(), ("c01_owner".to_owned(), "c01_owner2".to_owned()));
        assert_eq!(before, expected);
        match refused {
            Err(AppError::Conflict(m)) => assert!(m.contains("in the database c01_db") && m.contains("reassign or drop"), "{m}"),
            other => panic!("a user owning a table is refused: {other:?}"),
        }
        assert_eq!(after_refusal, expected, "the refusal changed nothing");
        let note = revoke.expect("revoke with a table the user owns");
        assert!(note.as_deref().is_some_and(|n| n.contains("still owns")), "{note:?}");
        assert_eq!((&after_revoke.0, &after_revoke.1, &after_revoke.2), (&"c01_user".to_owned(), &"1000".to_owned(), &"f".to_owned()), "the revoke keeps the user's table, rows and owner; the grant is gone");
        regrant.expect("granted again");
        assert!(temp_ok, "the temporary-table session ran");
        assert!(matches!(with_temp, Err(AppError::Conflict(_))), "an open temporary table refuses: {with_temp:?}");
        match &granted_refusal {
            Err(AppError::Conflict(m)) => assert!(m.contains("Another database still has privileges"), "{m}"),
            other => panic!("a granted user's delete is refused: {other:?}"),
        }
        assert_eq!(privs_before, privs_after, "the refusal changed no privilege and no attribute");
        rev1.expect("revoke 1");
        rev2.expect("revoke 2");
        dropped.expect("the user deleted once it owns nothing");
        assert_eq!(role_left, "0");
        u2.expect("a second user");
        u2_select.expect("SELECT with PostGIS for a second user");
        u2_revoked.expect("revoked with PostGIS on");
        u2_dropped.expect("the second user deleted with PostGIS on");
        wiz_revoke.expect("the wizard's revoke on its own user");
        wiz_select.expect("the wizard's own user may keep CREATE");
        assert_eq!(owner_select_before, "f", "revoked as 1.29.0 did");
        owner_select.expect("SELECT for the owner itself");
        assert_eq!(owner_select_after, "t|f", "SELECT restored");
        owner_all.expect("ALL for the owner itself");
        assert!(owner_insert.0 && owner_insert.1.lines().last() == Some("1"), "the owner's queries work again: {} {}", owner_insert.1, owner_insert.2);
        assert!(matches!(owner_refused, Err(AppError::Conflict(_))), "a database's owner is not deleted: {owner_refused:?}");
        assert_eq!(final_owners, ("c01_owner".to_owned(), "c01_owner2".to_owned()), "every database keeps its owner");
        assert!(wz_drop.expect("the wizard database's deletion"), "its role went with it");
        wz_user.expect("its user can be deleted afterwards");
        u3.expect("a third user");
        u3_grant.expect("its grant");
        assert!(u3_table.0, "{}", u3_table.2);
        db_first.expect("the database deleted first");
        u3_dropped.expect("then the user that owned a table in it");
        for (r, made, pinned, refused, left) in &pins {
            assert!(*made && *pinned, "{r}: made and pinned");
            assert!(*refused, "{r}: refused (409) with PostgreSQL's reason naming the database");
            assert_eq!(left, "t", "{r}: unchanged (still can log in)");
        }
        pw.expect("a wizard database to pin");
        assert!(pw_pin.0, "{}", pw_pin.2);
        assert!(!pw_drop.expect("its deletion works"), "its role stays (still referred to)");
        assert_eq!(pw_left, ("0".to_owned(), "1".to_owned()), "the database is gone, the role stays");
        assert_eq!(w_rows_kept, "1", "account 2's table unchanged");
        assert!(after.iter().all(|ok| *ok) && pwo_after, "deletable once the referring database is gone: {after:?} {pwo_after}");
    }

    /// Each privilege to its object; an unknown one,
    /// or CREATE for an additional user, refuses everything.
    #[test]
    fn grants_go_to_their_objects() {
        let p = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let sql = grant_statements("usr_a_db", "usr_a", "usr_a_u", &p(&["select", "INSERT"])).unwrap();
        assert!(sql.starts_with("GRANT CONNECT ON DATABASE usr_a_db TO usr_a_u; GRANT USAGE ON SCHEMA public TO usr_a_u; DO $amira$"), "{sql}");
        assert!(sql.contains("c.relowner = 'usr_a'::pg_catalog.regrole") && sql.contains("'GRANT SELECT, INSERT ON %s TO %I', r.o, 'usr_a_u'"), "{sql}");
        assert!(sql.ends_with("ALTER DEFAULT PRIVILEGES FOR ROLE usr_a IN SCHEMA public GRANT SELECT, INSERT ON TABLES TO usr_a_u;"), "{sql}");
        assert!(!sql.contains("ON ALL TABLES"), "{sql}");
        let sql = grant_statements("d", "o", "u", &p(&["TEMPORARY", "CONNECT"])).unwrap();
        assert_eq!(sql, "GRANT CONNECT, TEMPORARY ON DATABASE d TO u; GRANT USAGE ON SCHEMA public TO u;");
        let sql = grant_statements("d", "o", "u", &p(&["SELECT", "ALL PRIVILEGES", "UPDATE"])).unwrap();
        assert!(sql.contains("'GRANT ALL PRIVILEGES ON %s") && !sql.contains("ALL PRIVILEGES, "), "{sql}");
        assert!(matches!(grant_statements("d", "o", "u", &p(&["SELECT", "CREATE"])), Err(AppError::Validation(_))));
        let own = grant_statements("d", "o", "o", &p(&["SELECT", "CREATE"])).unwrap();
        assert!(own.contains("'GRANT SELECT ON %s TO %I', r.o, 'o'") && own.contains("FOR ROLE o IN SCHEMA public GRANT SELECT ON TABLES TO o"), "the owner itself: {own}");
        assert!(grant_statements("d", "o", "u", &p(&["SELECT", "DROP"])).is_err());
        assert!(grant_statements("d", "o", "u", &p(&["ALL"])).is_err());
    }

    /// A user that owns anything is refused with where; a
    /// database of another account is not named.
    #[test]
    fn owned_objects_refuse_with_where() {
        let g = ["usr_a_db".to_owned()];
        assert_eq!(owned_refusal("u", &[], &g), None);
        let m = owned_refusal("u", &[(Some("usr_a_db".to_owned()), 3), (Some("usr_b_db".to_owned()), 1), (None, 1)], &g).unwrap();
        assert!(m.contains("3 in the database usr_a_db") && m.contains("1 in another database") && !m.contains("usr_b_db") && m.contains("reassign or drop"), "{m}");
        assert_eq!(revoke_sql("d", "o", "o"), "REVOKE ALL ON SCHEMA public FROM o; ALTER DEFAULT PRIVILEGES FOR ROLE o IN SCHEMA public REVOKE ALL ON TABLES FROM o;");
        let r = revoke_sql("d", "o", "u");
        let t = role_still_referred_text("psql command failed: ERROR:  role \"u\" cannot be dropped because some objects depend on it\nDETAIL:  privileges for database usr_b_db");
        assert!(t.starts_with("Another database still has privileges or policies") && t.contains("privileges for database usr_b_db"), "{t}");
        assert!(r.contains("'REVOKE ALL ON %s FROM %I'") && r.ends_with("REVOKE ALL PRIVILEGES ON DATABASE d FROM u;") && !r.contains("OWNER") && !r.contains("DROP OWNED"), "{r}");
    }
}