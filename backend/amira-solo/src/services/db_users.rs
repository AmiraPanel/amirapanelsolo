//! Database user management — CRUD for MySQL users and grants, independent of databases.

use sqlx::PgPool;
use uuid::Uuid;

use crate::config::{MysqlConfig, PostgresUserConfig};
use crate::error::AppError;
use crate::models::database::{
    CreateDbUserRequest, DatabaseUser, DatabaseUserGrant, GrantUserRequest, UpdateDbUserRequest,
    UserGrant,
};
use crate::services::{mysql_db, pg_user_db};

/// Maximum username suffix length.
const MAX_SUFFIX_LEN: usize = 20;

/// Validate a username suffix (the part the user types).
fn validate_suffix(suffix: &str) -> Result<(), AppError> {
    if suffix.is_empty() || suffix.len() > MAX_SUFFIX_LEN {
        return Err(AppError::Validation(format!(
            "Username suffix must be 1-{MAX_SUFFIX_LEN} characters"
        )));
    }
    if !suffix
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(AppError::Validation(
            "Username suffix may only contain letters, digits, and underscores".to_owned(),
        ));
    }
    if !suffix.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return Err(AppError::Validation(
            "Username suffix must start with a letter".to_owned(),
        ));
    }
    Ok(())
}

/// List database users. Admins see all; regular users see only their own.
pub async fn list_db_users(
    db: &PgPool,
    account_id: Uuid,
    is_admin: bool,
) -> Result<Vec<DatabaseUser>, AppError> {
    let users = if is_admin {
        sqlx::query_as::<_, DatabaseUser>("SELECT * FROM database_users ORDER BY username")
            .fetch_all(db)
            .await?
    } else {
        sqlx::query_as::<_, DatabaseUser>(
            "SELECT * FROM database_users WHERE account_id = $1 ORDER BY username",
        )
        .bind(account_id)
        .fetch_all(db)
        .await?
    };
    Ok(users)
}

/// Create a new database user (MySQL or PostgreSQL + PG tracking).
pub async fn create_db_user(
    db: &PgPool,
    account_id: Uuid,
    req: CreateDbUserRequest,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<DatabaseUser, AppError> {
    validate_suffix(&req.username_suffix)?;
    crate::services::databases::validate_password_pub(&req.password)?;

    let db_type = req.db_type.trim().to_lowercase();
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

    // Get system_username for prefix
    let account = crate::services::accounts::get_account(db, account_id).await?;
    let prefix = account.system_username.as_deref().unwrap_or("usr");

    let username = format!("{prefix}_{}", req.username_suffix.trim().to_lowercase());
    if username.len() > 32 {
        return Err(AppError::Validation(
            "Full username exceeds 32-character limit".to_owned(),
        ));
    }

    // Check uniqueness in PG (per db_type)
    let existing: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM database_users WHERE username = $1 AND db_type = $2")
            .bind(&username)
            .bind(&db_type)
            .fetch_one(db)
            .await?;
    if existing.0 > 0 {
        return Err(AppError::Conflict(format!(
            "Database user '{username}' already exists for {db_type}"
        )));
    }

    // Get plan max_connections
    let plan = if let Some(plan_id) = account.plan_id {
        Some(crate::services::plans::get_plan(db, plan_id).await?)
    } else {
        None
    };
    let max_connections = plan.as_ref().map_or(15, |p| p.max_mysql_connections);

    // Create on the target server
    match db_type.as_str() {
        "mysql" => {
            let cfg = mysql_config
                .ok_or_else(|| AppError::Internal("MySQL not configured".to_owned()))?;
            mysql_db::create_user(cfg, &username, &req.password, max_connections).await?;
        }
        "postgresql" => {
            let cfg = pg_user_config.ok_or_else(|| {
                AppError::Internal("PostgreSQL user cluster not configured".to_owned())
            })?;
            pg_user_db::create_user(cfg, &username, &req.password, max_connections).await?;
        }
        _ => unreachable!(),
    }

    // Hash password and insert into PG
    let pwd_for_hash = req.password.clone();
    let password_hash = tokio::task::spawn_blocking(move || bcrypt::hash(&pwd_for_hash, 10))
        .await
        .map_err(|e| AppError::Internal(format!("bcrypt task error: {e}")))?
        .map_err(|e| AppError::Internal(format!("bcrypt: {e}")))?;

    let user = match sqlx::query_as::<_, DatabaseUser>(
        "INSERT INTO database_users (account_id, username, password_hash, max_connections, db_type) \
         VALUES ($1, $2, $3, $4, $5) RETURNING *",
    )
    .bind(account_id)
    .bind(&username)
    .bind(&password_hash)
    .bind(max_connections)
    .bind(&db_type)
    .fetch_one(db)
    .await
    {
        Ok(u) => u,
        Err(e) => {
            // Compensating cleanup
            match db_type.as_str() {
                "mysql" => {
                    if let Some(cfg) = mysql_config {
                        let _ = mysql_db::drop_user(cfg, &username).await;
                    }
                }
                "postgresql" => {
                    if let Some(cfg) = pg_user_config {
                        let _ = pg_user_db::drop_user(cfg, &username, &[]).await;
                    }
                }
                _ => {}
            }
            return Err(AppError::Database(e));
        }
    };

    Ok(user)
}

/// Update a database user's password.
pub async fn update_db_user_password(
    db: &PgPool,
    user_id: Uuid,
    account_id: Uuid,
    req: UpdateDbUserRequest,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<DatabaseUser, AppError> {
    crate::services::databases::validate_password_pub(&req.password)?;

    let existing = sqlx::query_as::<_, DatabaseUser>(
        "SELECT * FROM database_users WHERE id = $1 AND account_id = $2",
    )
    .bind(user_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // Update on the target server
    match existing.db_type.as_str() {
        "mysql" => {
            let cfg = mysql_config
                .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;
            mysql_db::update_password(cfg, &existing.username, &req.password).await?;
        }
        "postgresql" => {
            let cfg = pg_user_config.ok_or_else(|| {
                AppError::Internal("PostgreSQL user instance not configured".to_owned())
            })?;
            pg_user_db::update_password(cfg, &existing.username, &req.password).await?;
        }
        _ => {}
    }

    // Update in PG
    let pwd_for_hash = req.password.clone();
    let password_hash = tokio::task::spawn_blocking(move || bcrypt::hash(&pwd_for_hash, 10))
        .await
        .map_err(|e| AppError::Internal(format!("bcrypt task error: {e}")))?
        .map_err(|e| AppError::Internal(format!("bcrypt: {e}")))?;

    let updated = sqlx::query_as::<_, DatabaseUser>(
        "UPDATE database_users SET password_hash = $2, updated_at = NOW() \
         WHERE id = $1 RETURNING *",
    )
    .bind(user_id)
    .bind(&password_hash)
    .fetch_one(db)
    .await?;

    Ok(updated)
}

/// Delete a database user (MySQL/PostgreSQL + PG tracking, cascades grants).
pub async fn delete_db_user(
    db: &PgPool,
    user_id: Uuid,
    account_id: Uuid,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<(), AppError> {
    let existing = sqlx::query_as::<_, DatabaseUser>(
        "SELECT * FROM database_users WHERE id = $1 AND account_id = $2",
    )
    .bind(user_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // Drop from target server — propagate errors to prevent orphaned users
    match existing.db_type.as_str() {
        "mysql" => {
            let cfg = mysql_config
                .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;
            mysql_db::drop_user(cfg, &existing.username).await?;
        }
        "postgresql" => {
            let cfg = pg_user_config.ok_or_else(|| {
                AppError::Internal("PostgreSQL user instance not configured".to_owned())
            })?;
            // The recorded owner of a database is not
            // deleted (its database would change hands): delete the database.
            let owner_of: Option<String> = sqlx::query_scalar(
                "SELECT name FROM databases WHERE db_user = $1 AND db_type = 'postgresql' LIMIT 1",
            )
            .bind(&existing.username)
            .fetch_optional(db)
            .await?;
            if let Some(name) = owner_of {
                return Err(AppError::Conflict(format!(
                    "{} is the owner of the database {name}: delete that database first (it removes its owner).",
                    existing.username
                )));
            }
            // A delete revokes nothing. A
            // user with recorded access is refused with where; one without
            // gets the ownership check and DROP ROLE only. Either refusal
            // changes nothing.
            let granted_on: Vec<String> = sqlx::query_scalar(
                "SELECT d.name FROM database_user_grants g \
                 JOIN databases d ON d.id = g.database_id \
                 WHERE g.db_user_id = $1 AND d.db_type = 'postgresql' ORDER BY d.name",
            )
            .bind(user_id)
            .fetch_all(db)
            .await?;
            if let Some(text) = revoke_first_text(&existing.username, &granted_on) {
                return Err(AppError::Conflict(text));
            }
            let account_dbs: Vec<String> = sqlx::query_scalar("SELECT name FROM databases WHERE account_id = $1 AND db_type = 'postgresql'")
                .bind(account_id)
                .fetch_all(db)
                .await?;
            pg_user_db::drop_user(cfg, &existing.username, &account_dbs).await?;
        }
        _ => {}
    }

    // Delete from PG (grants cascade automatically)
    sqlx::query("DELETE FROM database_users WHERE id = $1 AND account_id = $2")
        .bind(user_id)
        .bind(account_id)
        .execute(db)
        .await?;

    Ok(())
}

/// The 409 when a database user still has recorded access, or `None`. Pure.
pub(crate) fn revoke_first_text(username: &str, databases: &[String]) -> Option<String> {
    (!databases.is_empty()).then(|| {
        format!("Revoke {username}'s access to {} first, then delete the user (nothing was changed).", databases.join(", "))
    })
}

/// List grants for a specific database (with usernames joined).
pub async fn list_grants_for_database(
    db: &PgPool,
    database_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<UserGrant>, AppError> {
    // Verify the database belongs to this account
    let _ = crate::services::databases::get_database(db, database_id, account_id).await?;

    let grants = sqlx::query_as::<_, UserGrant>(
        "SELECT g.id AS grant_id, g.db_user_id, du.username, g.privileges, g.host \
         FROM database_user_grants g \
         JOIN database_users du ON du.id = g.db_user_id \
         WHERE g.database_id = $1 \
         ORDER BY du.username, g.host",
    )
    .bind(database_id)
    .fetch_all(db)
    .await?;
    Ok(grants)
}

/// Grant a user access to a database.
pub async fn grant_user_to_database(
    db: &PgPool,
    database_id: Uuid,
    account_id: Uuid,
    req: GrantUserRequest,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<DatabaseUserGrant, AppError> {
    // Verify DB ownership
    let managed_db = crate::services::databases::get_database(db, database_id, account_id).await?;

    // Verify user ownership
    let db_user = sqlx::query_as::<_, DatabaseUser>(
        "SELECT * FROM database_users WHERE id = $1 AND account_id = $2",
    )
    .bind(req.db_user_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // Ensure db_type matches between database and user
    if managed_db.db_type != db_user.db_type {
        return Err(AppError::Validation(format!(
            "Cannot grant a {} user access to a {} database",
            db_user.db_type, managed_db.db_type
        )));
    }

    // Validate privileges
    if req.privileges.is_empty() {
        return Err(AppError::Validation(
            "At least one privilege is required".to_owned(),
        ));
    }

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

    // The row is written only after the server granted (all or nothing on
    // the server); no panel transaction is held across the database client
            // (a pool connection would be held for the whole psql call).
    let host = match managed_db.db_type.as_str() {
        "mysql" => "localhost",
        "postgresql" => "local",
        other => return Err(AppError::Internal(format!("Unknown database type: {other}"))),
    };

    // Grant on the target server
    match managed_db.db_type.as_str() {
        "mysql" => {
            let cfg = mysql_config
                .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;
            mysql_db::grant_privileges(
                cfg,
                &managed_db.name,
                &db_user.username,
                "localhost",
                &req.privileges,
            )
            .await?;
        }
        "postgresql" => {
            let cfg = pg_user_config.ok_or_else(|| {
                AppError::Internal("PostgreSQL user instance not configured".to_owned())
            })?;
            pg_user_db::grant_privileges(
                cfg,
                &managed_db.name,
                &managed_db.db_user,
                &db_user.username,
                &req.privileges,
            )
            .await?;
        }
        _ => {}
    }
    let grant = sqlx::query_as::<_, DatabaseUserGrant>(
        "INSERT INTO database_user_grants (database_id, db_user_id, host, privileges) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (database_id, db_user_id, host) \
         DO UPDATE SET privileges = $4, granted_at = NOW() \
         RETURNING *",
    )
    .bind(database_id)
    .bind(req.db_user_id)
    .bind(host)
    .bind(&privs_str)
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Internal(format!("the privileges were granted, but the panel could not record them (grant them again): {e}")))?;

    Ok(grant)
}

/// Revoke a user's access to a database.
pub async fn revoke_user_from_database(
    db: &PgPool,
    database_id: Uuid,
    grant_id: Uuid,
    account_id: Uuid,
    mysql_config: Option<&MysqlConfig>,
    pg_user_config: Option<&PostgresUserConfig>,
) -> Result<Option<String>, AppError> {
    // Verify DB ownership
    let managed_db = crate::services::databases::get_database(db, database_id, account_id).await?;

    // Get the grant
    let grant = sqlx::query_as::<_, DatabaseUserGrant>(
        "SELECT * FROM database_user_grants WHERE id = $1 AND database_id = $2",
    )
    .bind(grant_id)
    .bind(database_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // Get username
    let db_user = sqlx::query_as::<_, DatabaseUser>("SELECT * FROM database_users WHERE id = $1")
        .bind(grant.db_user_id)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::NotFound)?;

    // The row goes only after the server revoked: a failed revoke keeps it
    // (no panel transaction held across the database client).
    let mut note = None;

    // Revoke on the target server
    match managed_db.db_type.as_str() {
        "mysql" => {
            let cfg = mysql_config
                .ok_or_else(|| AppError::Internal("MySQL configuration not set".to_owned()))?;
            mysql_db::revoke_all_privileges(cfg, &managed_db.name, &db_user.username, &grant.host)
                .await?;
        }
        "postgresql" => {
            let cfg = pg_user_config.ok_or_else(|| {
                AppError::Internal("PostgreSQL user instance not configured".to_owned())
            })?;
            // Privileges only: objects the user owns stay its own, and
            // the answer says so.
            note = pg_user_db::revoke_all_privileges(
                cfg,
                &managed_db.name,
                &managed_db.db_user,
                &db_user.username,
            )
            .await?;
        }
        _ => {}
    }
    sqlx::query("DELETE FROM database_user_grants WHERE id = $1")
        .bind(grant_id)
        .execute(db)
        .await?;

    Ok(note)
}

#[cfg(test)]
mod delete_tests {
    /// A user with recorded access is refused with where.
    #[test]
    fn a_user_with_access_is_revoked_first() {
        assert_eq!(super::revoke_first_text("u", &[]), None);
        let t = super::revoke_first_text("usr_a_u", &["usr_a_db".to_owned(), "usr_a_db2".to_owned()]).unwrap();
        assert!(t.contains("usr_a_db, usr_a_db2") && t.contains("nothing was changed"), "{t}");
    }
}
