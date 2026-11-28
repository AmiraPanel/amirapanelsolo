//! Database management orchestration.
//!
//! Coordinates between the panel's PostgreSQL tracking table and the actual
//! MySQL server to manage client databases.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{MysqlConfig, PostgresUserConfig};
use crate::error::AppError;
use crate::models::database::{
    CreateDatabaseRequest, DatabaseUser, DatabaseUserGrant, DatabaseWizardRequest, ManagedDatabase,
    UpdateDatabaseRequest,
};
use crate::services::{mysql_db, pg_user_db};

/// Default database limit for accounts without a plan.
const DEFAULT_MAX_DATABASES: i32 = 1;
/// Default MySQL connections for accounts without a plan.
const DEFAULT_MAX_MYSQL_CONNECTIONS: i32 = 15;

/// Helper to clean up a database and user on the target server after a failure.
async fn cleanup_target_db(
    db_type: &str,
    db_name: &str,
    db_user: &str,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) {
    match db_type {
        "mysql" => {
            if let Some(cfg) = mysql_config {
                let _ = mysql_db::drop_database(cfg, db_name, db_user).await;
            }
        }
        "postgresql" => {
            if let Some(cfg) = pg_user_config {
                let _ = pg_user_db::drop_database(cfg, db_name, db_user).await;
            }
        }
        _ => {}
    }
}

/// List databases. Admins see all; regular users see only their own.
pub async fn list_databases(
    db: &PgPool,
    account_id: Uuid,
    is_admin: bool,
) -> Result<Vec<ManagedDatabase>, AppError> {
    let databases = if is_admin {
        sqlx::query_as::<_, ManagedDatabase>("SELECT * FROM databases ORDER BY name")
            .fetch_all(db)
            .await?
    } else {
        sqlx::query_as::<_, ManagedDatabase>(
            "SELECT * FROM databases WHERE account_id = $1 ORDER BY name",
        )
        .bind(account_id)
        .fetch_all(db)
        .await?
    };
    Ok(databases)
}

/// Get a single database by ID, scoped to account.
pub async fn get_database(
    db: &PgPool,
    db_id: Uuid,
    account_id: Uuid,
) -> Result<ManagedDatabase, AppError> {
    sqlx::query_as::<_, ManagedDatabase>(
        "SELECT * FROM databases WHERE id = $1 AND account_id = $2",
    )
    .bind(db_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)
}

/// Validate a database name: alphanumeric + underscore, 1-48 chars, must start with letter.
/// Capped at 48 so the derived `{name}_usr` (max 52) fits MySQL's 32-char user limit
/// after potential system_username prefix.
fn validate_db_name(name: &str, db_type: &str) -> Result<(), AppError> {
    if name.is_empty() || name.len() > 48 {
        return Err(AppError::Validation(
            "Database name must be 1-48 characters".to_owned(),
        ));
    }
    if !name.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return Err(AppError::Validation(
            "Database name must start with a letter".to_owned(),
        ));
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(AppError::Validation(
            "Database name may only contain letters, digits, and underscores".to_owned(),
        ));
    }
    // Reject reserved names based on database type
    let lower = name.to_lowercase();
    let mysql_reserved = [
        "mysql",
        "information_schema",
        "performance_schema",
        "sys",
        "test",
    ];
    let pg_reserved = ["postgres", "template0", "template1"];
    if mysql_reserved.contains(&lower.as_str())
        || (db_type == "postgresql" && pg_reserved.contains(&lower.as_str()))
    {
        return Err(AppError::Validation(format!(
            "'{name}' is a reserved database name"
        )));
    }
    Ok(())
}

/// Validate a password for database use (public for db_users module).
pub fn validate_password_pub(password: &str) -> Result<(), AppError> {
    validate_password(password)
}

/// Validate a password for database use.
fn validate_password(password: &str) -> Result<(), AppError> {
    if password.len() < 8 {
        return Err(AppError::Validation(
            "Password must be at least 8 characters".to_owned(),
        ));
    }
    if password.len() > 128 {
        return Err(AppError::Validation(
            "Password must be at most 128 characters".to_owned(),
        ));
    }
    if password.contains('\0') {
        return Err(AppError::Validation(
            "Password must not contain null bytes".to_owned(),
        ));
    }
    Ok(())
}

/// The plan's database quota for `account_id`: refuses (409) when the
/// account already has `max_databases`, else returns the MySQL connection
/// limit its new database users get (as Pro). For code that creates a
/// database itself (WordPress, Toolkit copies, Laravel, Drupal, PrestaShop,
/// Bagisto) instead of going through [`create_database`], so the plan's
/// limits apply there too.
pub async fn ensure_database_quota(db: &PgPool, account_id: Uuid) -> Result<i32, AppError> {
    let plan_id: Option<Uuid> = sqlx::query_scalar("SELECT plan_id FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_optional(db)
        .await?
        .flatten();
    let plan = match plan_id {
        Some(id) => Some(crate::services::plans::get_plan(db, id).await?),
        None => None,
    };
    let max_databases = plan.as_ref().map_or(DEFAULT_MAX_DATABASES, |p| p.max_databases);
    let max_connections = plan.as_ref().map_or(DEFAULT_MAX_MYSQL_CONNECTIONS, |p| p.max_mysql_connections);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM databases WHERE account_id = $1")
        .bind(account_id)
        .fetch_one(db)
        .await?;
    if max_databases > 0 && count >= i64::from(max_databases) {
        return Err(AppError::Conflict(format!("Database limit reached ({count} of {max_databases})")));
    }
    Ok(max_connections)
}

/// Create a new database (MySQL or PostgreSQL).
pub async fn create_database(
    db: &PgPool,
    account_id: Uuid,
    req: CreateDatabaseRequest,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<ManagedDatabase, AppError> {
    let db_name_raw = req.name.trim().to_lowercase();
    let db_type = req.db_type.trim().to_lowercase();
    let want_postgis = postgis_requested(req.postgis, &db_type)?;

    // Validate type
    match db_type.as_str() {
        "mysql" => {
            if mysql_config.is_none() {
                return Err(AppError::Internal("MySQL configuration not set".to_owned()));
            }
        }
        "postgresql" => {
            if pg_user_config.is_none() {
                return Err(AppError::Internal(
                    "PostgreSQL user instance not configured".to_owned(),
                ));
            }
        }
        _ => {
            return Err(AppError::Validation(
                "Database type must be 'mysql' or 'postgresql'".to_owned(),
            ));
        }
    }

    // Validate suffix and password
    validate_db_name(&db_name_raw, &db_type)?;
    validate_password(&req.password)?;

    // Get account and plan in a single lookup
    let account = crate::services::accounts::get_account(db, account_id).await?;
    let plan = if let Some(plan_id) = account.plan_id {
        Some(crate::services::plans::get_plan(db, plan_id).await?)
    } else {
        None
    };

    // Prefix database name with system_username for global uniqueness
    let prefix = account.system_username.as_deref().unwrap_or("usr");
    let db_name = format!("{prefix}_{db_name_raw}");
    if db_name.len() > 64 {
        return Err(AppError::Validation(
            "Full database name exceeds 64 characters".to_owned(),
        ));
    }
    if db_type == "mysql" {
        mysql_db::check_grant_name_length(&db_name)?;
    }

    // Check plan limits (enforce default for planless accounts)
    let max_databases = plan
        .as_ref()
        .map_or(DEFAULT_MAX_DATABASES, |p| p.max_databases);
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM databases WHERE account_id = $1")
        .bind(account_id)
        .fetch_one(db)
        .await?;
    if max_databases > 0 && count.0 >= max_databases as i64 {
        return Err(AppError::Conflict(format!(
            "Database limit reached ({} of {})",
            count.0, max_databases
        )));
    }

    // Derive db_user — same prefix for global uniqueness
    // Truncate to stay within MySQL's 32-char user limit (PG allows 63 but we keep consistent)
    let db_user = format!("{prefix}_{db_name_raw}");
    let db_user = if db_user.len() > 32 {
        db_user[..32].to_owned()
    } else {
        db_user
    };

    // Get max connections from plan
    let max_connections = plan
        .as_ref()
        .map_or(DEFAULT_MAX_MYSQL_CONNECTIONS, |p| p.max_mysql_connections);

    // Pre-check uniqueness in panel DB before touching the target DB server
    let existing_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM databases WHERE name = $1 AND db_type = $2")
            .bind(&db_name)
            .bind(&db_type)
            .fetch_one(db)
            .await?;
    if existing_count.0 > 0 {
        return Err(AppError::Conflict(format!(
            "Database '{db_name}' already exists"
        )));
    }

    // Create actual database + user on the target server
    match db_type.as_str() {
        "mysql" => {
            let cfg = mysql_config
                .ok_or_else(|| AppError::Internal("MySQL not configured".to_owned()))?;
            mysql_db::create_database(cfg, &db_name, &db_user, &req.password, max_connections)
                .await?;
        }
        "postgresql" => {
            let cfg = pg_user_config.ok_or_else(|| {
                AppError::Internal("PostgreSQL user cluster not configured".to_owned())
            })?;
            pg_user_db::create_database(cfg, &db_name, &db_user, &req.password, max_connections)
                .await?;
        }
        _ => unreachable!(),
    }

    // Hash the password for panel DB storage
    let pwd_for_hash = req.password.clone();
    let password_hash = tokio::task::spawn_blocking(move || bcrypt::hash(&pwd_for_hash, 10))
        .await
        .map_err(|e| AppError::Internal(format!("bcrypt task error: {e}")))?
        .map_err(|e| AppError::Internal(format!("bcrypt: {e}")))?;

    // Insert into panel tracking table
    let managed = match sqlx::query_as::<_, ManagedDatabase>(
        r#"
        INSERT INTO databases (account_id, name, db_type, db_user, db_password_hash)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING *
        "#,
    )
    .bind(account_id)
    .bind(&db_name)
    .bind(&db_type)
    .bind(&db_user)
    .bind(&password_hash)
    .fetch_one(db)
    .await
    {
        Ok(managed) => managed,
        Err(e) => {
            // Compensating cleanup: drop resources on the target server
            tracing::error!(error = %e, "PG insert failed after DB create, cleaning up");
            match db_type.as_str() {
                "mysql" => {
                    if let Some(cfg) = mysql_config {
                        let _ = mysql_db::drop_database(cfg, &db_name, &db_user).await;
                    }
                }
                "postgresql" => {
                    if let Some(cfg) = pg_user_config {
                        let _ = pg_user_db::drop_database(cfg, &db_name, &db_user).await;
                    }
                }
                _ => {}
            }
            return Err(match e {
                sqlx::Error::Database(ref dbe) if dbe.constraint() == Some("databases_name_key") => {
                    AppError::Conflict(format!("Database '{db_name}' already exists"))
                }
                _ => AppError::Database(e),
            });
        }
    };

    if want_postgis {
        return Ok(enable_postgis_after_create(db, managed).await);
    }
    Ok(managed)
}

/// Update a database (password / remote access).
pub async fn update_database(
    db: &PgPool,
    db_id: Uuid,
    account_id: Uuid,
    req: UpdateDatabaseRequest,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<ManagedDatabase, AppError> {
    let existing = get_database(db, db_id, account_id).await?;

    // Update password on the target server if provided
    if let Some(ref new_password) = req.password {
        validate_password(new_password)?;
        match existing.db_type.as_str() {
            "mysql" => {
                let cfg = mysql_config
                    .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;
                mysql_db::update_password(cfg, &existing.db_user, new_password).await?;
            }
            "postgresql" => {
                let cfg = pg_user_config.ok_or_else(|| {
                    AppError::Internal("PostgreSQL user instance not configured".to_owned())
                })?;
                pg_user_db::update_password(cfg, &existing.db_user, new_password).await?;
            }
            _ => {}
        }
    }

    // Toggle remote access if changed (MySQL only — PG access is via pg_hba.conf)
    if let Some(enable_remote) = req.remote_access {
        if existing.db_type == "postgresql" {
            return Err(AppError::Validation(
                "Remote access toggle is not supported for PostgreSQL databases. Access is controlled via pg_hba.conf.".to_owned(),
            ));
        }
        let current_remote = existing.remote_access.unwrap_or(false);
        if enable_remote != current_remote {
            let cfg = mysql_config
                .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;
            let password = if let Some(ref pwd) = req.password {
                pwd.clone()
            } else if enable_remote {
                return Err(AppError::Validation(
                    "Password is required when enabling remote access".to_owned(),
                ));
            } else {
                String::new() // Not needed for disabling
            };
            mysql_db::set_remote_access(
                cfg,
                &existing.name,
                &existing.db_user,
                &password,
                enable_remote,
            )
            .await?;
        }
    }

    // Update panel DB
    let new_password_hash = if let Some(ref pwd) = req.password {
        let pwd_for_hash = pwd.clone();
        tokio::task::spawn_blocking(move || bcrypt::hash(&pwd_for_hash, 10))
            .await
            .map_err(|e| AppError::Internal(format!("bcrypt task error: {e}")))?
            .map_err(|e| AppError::Internal(format!("bcrypt: {e}")))?
    } else {
        existing.db_password_hash.clone()
    };

    let remote_access = req
        .remote_access
        .unwrap_or(existing.remote_access.unwrap_or(false));

    let updated = sqlx::query_as::<_, ManagedDatabase>(
        r#"
        UPDATE databases SET
            db_password_hash = $2,
            remote_access = $3,
            updated_at = NOW()
        WHERE id = $1 AND account_id = $4
        RETURNING *
        "#,
    )
    .bind(db_id)
    .bind(&new_password_hash)
    .bind(remote_access)
    .bind(account_id)
    .fetch_one(db)
    .await?;

    Ok(updated)
}

/// Delete a database.
pub async fn delete_database(
    db: &PgPool,
    db_id: Uuid,
    account_id: Uuid,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<(), AppError> {
    let existing = get_database(db, db_id, account_id).await?;

    // Drop the actual database and user on the target server
    match existing.db_type.as_str() {
        "mysql" => {
            let cfg = mysql_config
                .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;
            mysql_db::drop_database(cfg, &existing.name, &existing.db_user).await?;
        }
        "postgresql" => {
            let cfg = pg_user_config.ok_or_else(|| {
                AppError::Internal("PostgreSQL user instance not configured".to_owned())
            })?;
            if pg_user_db::drop_database(cfg, &existing.name, &existing.db_user).await? {
                // Its owner role went with it, so does the owner's user row
                // (a row without its role cannot be deleted later and would
                // block the account's deletion).
                sqlx::query("DELETE FROM database_users WHERE account_id = $1 AND username = $2 AND db_type = 'postgresql'")
                    .bind(account_id)
                    .bind(&existing.db_user)
                    .execute(db)
                    .await?;
            }
        }
        _ => {
            return Err(AppError::Internal(format!(
                "Unknown database type: {}",
                existing.db_type
            )));
        }
    }

    // Remove from panel tracking table
    let result = sqlx::query("DELETE FROM databases WHERE id = $1 AND account_id = $2")
        .bind(db_id)
        .bind(account_id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        tracing::warn!(db_id = %db_id, "Database PG row not found after drop");
    }

    Ok(())
}

/// Get fresh size stats for a database (queries the target server directly).
pub async fn refresh_size(
    db: &PgPool,
    db_id: Uuid,
    account_id: Uuid,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<ManagedDatabase, AppError> {
    let existing = get_database(db, db_id, account_id).await?;

    let size_mb = match existing.db_type.as_str() {
        "mysql" => {
            let cfg = mysql_config
                .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;
            mysql_db::get_database_size(cfg, &existing.name).await?
        }
        "postgresql" => {
            let cfg = pg_user_config.ok_or_else(|| {
                AppError::Internal("PostgreSQL user instance not configured".to_owned())
            })?;
            pg_user_db::get_database_size(cfg, &existing.name).await?
        }
        _ => {
            return Err(AppError::Internal(format!(
                "Unknown database type: {}",
                existing.db_type
            )));
        }
    };

    let updated = sqlx::query_as::<_, ManagedDatabase>(
        "UPDATE databases SET size_mb = $2, updated_at = NOW() WHERE id = $1 AND account_id = $3 RETURNING *",
    )
    .bind(db_id)
    .bind(size_mb)
    .bind(account_id)
    .fetch_one(db)
    .await?;

    Ok(updated)
}

/// All-in-one wizard: create database + create user + grant privileges.
///
/// Uses compensating cleanup on partial failure.
pub async fn wizard_create(
    db: &PgPool,
    account_id: Uuid,
    req: DatabaseWizardRequest,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<serde_json::Value, AppError> {
    let db_name_raw = req.db_name.trim().to_lowercase();
    let username_suffix = req.username.trim().to_lowercase();
    let db_type = req.db_type.trim().to_lowercase();
    let want_postgis = postgis_requested(req.postgis, &db_type)?;

    // Validate type
    match db_type.as_str() {
        "mysql" => {
            if mysql_config.is_none() {
                return Err(AppError::Internal("MySQL configuration not set".to_owned()));
            }
        }
        "postgresql" => {
            if pg_user_config.is_none() {
                return Err(AppError::Internal(
                    "PostgreSQL user instance not configured".to_owned(),
                ));
            }
        }
        _ => {
            return Err(AppError::Validation(
                "Database type must be 'mysql' or 'postgresql'".to_owned(),
            ));
        }
    }

    validate_db_name(&db_name_raw, &db_type)?;
    validate_password(&req.password)?;

    if username_suffix.is_empty() || username_suffix.len() > 20 {
        return Err(AppError::Validation(
            "Username suffix must be 1-20 characters".to_owned(),
        ));
    }
    if !username_suffix
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(AppError::Validation(
            "Username suffix may only contain letters, digits, and underscores".to_owned(),
        ));
    }

    if req.privileges.is_empty() {
        return Err(AppError::Validation(
            "At least one privilege is required".to_owned(),
        ));
    }

    let account = crate::services::accounts::get_account(db, account_id).await?;
    let prefix = account.system_username.as_deref().unwrap_or("usr");

    let full_db_name = format!("{prefix}_{db_name_raw}");
    let full_username = format!("{prefix}_{username_suffix}");

    if full_db_name.len() > 64 {
        return Err(AppError::Validation(
            "Full database name exceeds 64 characters".to_owned(),
        ));
    }
    if db_type == "mysql" {
        mysql_db::check_grant_name_length(&full_db_name)?;
    }
    if full_username.len() > 32 {
        return Err(AppError::Validation(
            "Full username exceeds 32 characters".to_owned(),
        ));
    }

    let plan = if let Some(plan_id) = account.plan_id {
        Some(crate::services::plans::get_plan(db, plan_id).await?)
    } else {
        None
    };
    let max_databases = plan
        .as_ref()
        .map_or(DEFAULT_MAX_DATABASES, |p| p.max_databases);
    let max_connections = plan
        .as_ref()
        .map_or(DEFAULT_MAX_MYSQL_CONNECTIONS, |p| p.max_mysql_connections);

    // Check DB limit
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM databases WHERE account_id = $1")
        .bind(account_id)
        .fetch_one(db)
        .await?;
    if max_databases > 0 && count.0 >= max_databases as i64 {
        return Err(AppError::Conflict(format!(
            "Database limit reached ({} of {})",
            count.0, max_databases
        )));
    }

    // Step 1: Create database + user on the target server
    match db_type.as_str() {
        "mysql" => {
            let cfg = mysql_config
                .ok_or_else(|| AppError::Internal("MySQL not configured".to_owned()))?;
            mysql_db::create_database(
                cfg,
                &full_db_name,
                &full_username,
                &req.password,
                max_connections,
            )
            .await?;
        }
        "postgresql" => {
            let cfg = pg_user_config.ok_or_else(|| {
                AppError::Internal("PostgreSQL user cluster not configured".to_owned())
            })?;
            pg_user_db::create_database(
                cfg,
                &full_db_name,
                &full_username,
                &req.password,
                max_connections,
            )
            .await?;
        }
        _ => unreachable!(),
    }

    // Step 2: Track in PG databases table
    let pwd_for_hash = req.password.clone();
    let password_hash = tokio::task::spawn_blocking(move || bcrypt::hash(&pwd_for_hash, 10))
        .await
        .map_err(|e| AppError::Internal(format!("bcrypt task error: {e}")))?
        .map_err(|e| AppError::Internal(format!("bcrypt: {e}")))?;

    let managed = match sqlx::query_as::<_, ManagedDatabase>(
        "INSERT INTO databases (account_id, name, db_type, db_user, db_password_hash) \
         VALUES ($1, $2, $3, $4, $5) RETURNING *",
    )
    .bind(account_id)
    .bind(&full_db_name)
    .bind(&db_type)
    .bind(&full_username)
    .bind(&password_hash)
    .fetch_one(db)
    .await
    {
        Ok(m) => m,
        Err(e) => {
            cleanup_target_db(&db_type, &full_db_name, &full_username, mysql_config, pg_user_config).await;
            return Err(AppError::Database(e));
        }
    };

    // Step 3: Track user in PG database_users table
    let db_user = match sqlx::query_as::<_, DatabaseUser>(
        "INSERT INTO database_users (account_id, username, password_hash, max_connections, db_type) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (username, db_type) DO UPDATE SET updated_at = NOW() \
         RETURNING *",
    )
    .bind(account_id)
    .bind(&full_username)
    .bind(&password_hash)
    .bind(max_connections)
    .bind(&db_type)
    .fetch_one(db)
    .await
    {
        Ok(u) => u,
        Err(e) => {
            cleanup_target_db(&db_type, &full_db_name, &full_username, mysql_config, pg_user_config).await;
            let _ = sqlx::query("DELETE FROM databases WHERE id = $1")
                .bind(managed.id).execute(db).await;
            return Err(AppError::Database(e));
        }
    };

    // Step 4: Handle privileges
    let privs_str = if req
        .privileges
        .iter()
        .any(|p| p.to_uppercase() == "ALL PRIVILEGES")
    {
        "ALL PRIVILEGES".to_owned()
    } else {
        req.privileges
            .iter()
            .map(|p| p.to_uppercase())
            .collect::<Vec<_>>()
            .join(", ")
    };

    // If not ALL PRIVILEGES, we need to revoke ALL and grant specific ones
    if !req
        .privileges
        .iter()
        .any(|p| p.to_uppercase() == "ALL PRIVILEGES")
    {
        match db_type.as_str() {
            "mysql" => {
                let cfg = mysql_config
                    .ok_or_else(|| AppError::Internal("MySQL not configured".to_owned()))?;
                if let Err(e) =
                    mysql_db::revoke_all_privileges(cfg, &full_db_name, &full_username, "localhost")
                        .await
                {
                    cleanup_target_db(
                        &db_type,
                        &full_db_name,
                        &full_username,
                        mysql_config,
                        pg_user_config,
                    )
                    .await;
                    let _ = sqlx::query("DELETE FROM databases WHERE id = $1")
                        .bind(managed.id)
                        .execute(db)
                        .await;
                    let _ = sqlx::query("DELETE FROM database_users WHERE id = $1")
                        .bind(db_user.id)
                        .execute(db)
                        .await;
                    return Err(e);
                }
                if let Err(e) = mysql_db::grant_privileges(
                    cfg,
                    &full_db_name,
                    &full_username,
                    "localhost",
                    &req.privileges,
                )
                .await
                {
                    cleanup_target_db(
                        &db_type,
                        &full_db_name,
                        &full_username,
                        mysql_config,
                        pg_user_config,
                    )
                    .await;
                    let _ = sqlx::query("DELETE FROM databases WHERE id = $1")
                        .bind(managed.id)
                        .execute(db)
                        .await;
                    let _ = sqlx::query("DELETE FROM database_users WHERE id = $1")
                        .bind(db_user.id)
                        .execute(db)
                        .await;
                    return Err(e);
                }
            }
            "postgresql" => {
                let cfg = pg_user_config.ok_or_else(|| {
                    AppError::Internal("PostgreSQL user cluster not configured".to_owned())
                })?;
                // PG create_database already granted ALL via OWNER, so revoke and re-grant specific
                // The DB owner is the same as the user for wizard-created PG databases
                let db_owner = &managed.db_user;
                if let Err(e) =
                    pg_user_db::revoke_all_privileges(cfg, &full_db_name, db_owner, &full_username)
                        .await
                        .map(|_| ())
                {
                    cleanup_target_db(
                        &db_type,
                        &full_db_name,
                        &full_username,
                        mysql_config,
                        pg_user_config,
                    )
                    .await;
                    let _ = sqlx::query("DELETE FROM databases WHERE id = $1")
                        .bind(managed.id)
                        .execute(db)
                        .await;
                    let _ = sqlx::query("DELETE FROM database_users WHERE id = $1")
                        .bind(db_user.id)
                        .execute(db)
                        .await;
                    return Err(e);
                }
                if let Err(e) = pg_user_db::grant_privileges(
                    cfg,
                    &full_db_name,
                    db_owner,
                    &full_username,
                    &req.privileges,
                )
                .await
                {
                    cleanup_target_db(
                        &db_type,
                        &full_db_name,
                        &full_username,
                        mysql_config,
                        pg_user_config,
                    )
                    .await;
                    let _ = sqlx::query("DELETE FROM databases WHERE id = $1")
                        .bind(managed.id)
                        .execute(db)
                        .await;
                    let _ = sqlx::query("DELETE FROM database_users WHERE id = $1")
                        .bind(db_user.id)
                        .execute(db)
                        .await;
                    return Err(e);
                }
            }
            _ => unreachable!(),
        }
    }

    // For PostgreSQL, the "host" concept doesn't apply the same way — use "local" as marker
    let host = if db_type == "mysql" {
        "localhost"
    } else {
        "local"
    };

    let grant = match sqlx::query_as::<_, DatabaseUserGrant>(
        "INSERT INTO database_user_grants (database_id, db_user_id, host, privileges) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (database_id, db_user_id, host) DO UPDATE SET privileges = $4 \
         RETURNING *",
    )
    .bind(managed.id)
    .bind(db_user.id)
    .bind(host)
    .bind(&privs_str)
    .fetch_one(db)
    .await
    {
        Ok(g) => g,
        Err(e) => {
            cleanup_target_db(
                &db_type,
                &full_db_name,
                &full_username,
                mysql_config,
                pg_user_config,
            )
            .await;
            let _ = sqlx::query("DELETE FROM databases WHERE id = $1")
                .bind(managed.id)
                .execute(db)
                .await;
            let _ = sqlx::query("DELETE FROM database_users WHERE id = $1")
                .bind(db_user.id)
                .execute(db)
                .await;
            return Err(AppError::Database(e));
        }
    };

    let managed = if want_postgis {
        enable_postgis_after_create(db, managed).await
    } else {
        managed
    };
    Ok(serde_json::json!({
        "database": managed,
        "user": db_user,
        "grant": grant,
    }))
}

// ── PostGIS ─────────────────────────────────────────────────────────

/// PostGIS can only be asked for on a PostgreSQL database.
fn postgis_requested(postgis: bool, db_type: &str) -> Result<bool, AppError> {
    if postgis && db_type != "postgresql" {
        return Err(AppError::Validation(
            "PostGIS is only available for PostgreSQL databases".to_owned(),
        ));
    }
    Ok(postgis)
}

/// Switch PostGIS on right after a database was created. A failure does not
/// undo the new database: it is returned with `postgis: false` (the caller
/// sees that, and can retry from the database's PostGIS switch).
async fn enable_postgis_after_create(db: &PgPool, managed: ManagedDatabase) -> ManagedDatabase {
    match set_postgis_flag(db, &managed, true).await {
        Ok(updated) => updated,
        Err(e) => {
            tracing::warn!(
                database = %managed.name,
                error = %e,
                "new database created, but PostGIS could not be enabled"
            );
            managed
        }
    }
}

async fn set_postgis_flag(
    db: &PgPool,
    managed: &ManagedDatabase,
    enabled: bool,
) -> Result<ManagedDatabase, AppError> {
    pg_user_db::set_extension(&managed.name, "postgis", enabled).await?;
    Ok(sqlx::query_as::<_, ManagedDatabase>(
        "UPDATE databases SET postgis = $2, updated_at = NOW() WHERE id = $1 RETURNING *",
    )
    .bind(managed.id)
    .bind(enabled)
    .fetch_one(db)
    .await?)
}

/// Switch PostGIS (maps) on or off for one of the account's PostgreSQL
/// databases. Turning it off refuses while tables still use PostGIS types.
pub async fn set_postgis(
    db: &PgPool,
    db_id: Uuid,
    account_id: Uuid,
    enabled: bool,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<ManagedDatabase, AppError> {
    let managed = get_database(db, db_id, account_id).await?;
    if managed.db_type != "postgresql" {
        return Err(AppError::Validation(
            "PostGIS is only available for PostgreSQL databases".to_owned(),
        ));
    }
    if pg_user_config.is_none() {
        return Err(AppError::Internal(
            "PostgreSQL user instance not configured".to_owned(),
        ));
    }
    set_postgis_flag(db, &managed, enabled).await
}

/// Refresh the panel's PostGIS flag of PostgreSQL databases from the
/// databases themselves (after a restore loaded a dump that may have switched
/// it on). Best effort.
pub async fn sync_postgis_flags(db: &PgPool, cfg: &PostgresUserConfig, names: &[String]) {
    for name in names {
        match pg_user_db::has_extension(cfg, name, "postgis").await {
            Ok(on) => {
                let _ = sqlx::query(
                    "UPDATE databases SET postgis = $2 WHERE name = $1 AND db_type = 'postgresql'",
                )
                .bind(name)
                .bind(on)
                .execute(db)
                .await;
            }
            Err(e) => tracing::debug!(database = %name, error = %e, "could not read PostGIS state"),
        }
    }
}

#[cfg(test)]
mod postgis_tests {
    use super::postgis_requested;

    #[test]
    fn postgis_only_for_postgresql() {
        assert!(postgis_requested(true, "postgresql").unwrap());
        assert!(!postgis_requested(false, "mysql").unwrap());
        assert!(postgis_requested(true, "mysql").is_err());
    }
}
