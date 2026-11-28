//! Extra database users for AI clients: list, create, grant, revoke, change
//! password, delete.
//!
//! An app often needs more than the one login `create_database` makes — a
//! read-only reporting user, or separate runtime/migration logins. These tools
//! wrap the panel's own database-user service (the same one the Databases →
//! Users screen uses), so every user:
//! - belongs to the caller's account and carries its prefix
//!   (`usr_<account>_<suffix>`),
//! - only reaches databases of that account it was explicitly granted,
//! - never gets superuser, CREATEROLE, CREATEDB or BYPASSRLS.
//!
//! The same file lives in amira-api and amira-solo (Solo's request has no account_id).

use std::sync::Arc;

use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::AppError;
use crate::models::database::{CreateDbUserRequest, GrantUserRequest, UpdateDbUserRequest};
use crate::models::AuthUser;
use crate::services::{databases, db_users};
use crate::state::AppState;

use super::super::protocol::{ToolDef, ToolsCallResult};
use super::{schema, str_type};

fn privileges_type() -> Value {
    json!({"type": "array", "items": {"type": "string"}})
}

pub fn tool_definitions() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "db_user_list".into(),
            description: "List the extra database users of your account and which databases each one may \
                use, with what privileges. The login that create_database made for each database is not \
                listed here (it owns its database)."
                .into(),
            input_schema: schema(&[], &[("database", "Only grants on this database (name or id)", str_type())]),
        },
        ToolDef {
            name: "db_user_create".into(),
            description: "Create an extra MySQL or PostgreSQL user for your account, e.g. a separate runtime \
                login with fewer rights than the migration login, or a read-only reporting user. The \
                username is your account prefix plus `username_suffix` (usr_admin + `app_runtime` → \
                usr_admin_app_runtime). Optionally grant it one of your databases at once. The user can \
                never be superuser or create users/databases, and only reaches databases it was granted. \
                Store the password in the app's secret settings (docker_update_env), not in source or chat."
                .into(),
            input_schema: schema(
                &[
                    ("username_suffix", "Part after the account prefix: letters, digits, _ (max 20)", str_type()),
                    ("db_type", "postgresql or mysql", str_type()),
                    ("password", "Password for the new user (12+ characters)", str_type()),
                ],
                &[
                    ("database", "Grant this database right away (name or id)", str_type()),
                    (
                        "privileges",
                        "Privileges for that grant, default [\"ALL PRIVILEGES\"]. PostgreSQL: SELECT, INSERT, \
                         UPDATE, DELETE, … or ALL PRIVILEGES (on the owner's tables; CREATE is not granted to an \
                         additional user: the database's owner user creates objects).",
                        privileges_type(),
                    ),
                ],
            ),
        },
        ToolDef {
            name: "db_user_grant".into(),
            description: "Give one of your extra database users access to one of your databases. PostgreSQL \
                grants cover the existing tables in the public schema plus tables created later by the \
                database's owner login."
                .into(),
            input_schema: schema(
                &[
                    ("username", "Full username (usr_…) of the extra user", str_type()),
                    ("database", "Database name or id", str_type()),
                ],
                &[("privileges", "Default [\"ALL PRIVILEGES\"], or e.g. [\"SELECT\"] for read-only", privileges_type())],
            ),
        },
        ToolDef {
            name: "db_user_revoke".into(),
            description: "Take a database away from one of your extra database users.".into(),
            input_schema: schema(
                &[
                    ("username", "Full username (usr_…)", str_type()),
                    ("database", "Database name or id", str_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "db_user_password".into(),
            description: "Change the password of one of your extra database users.".into(),
            input_schema: schema(
                &[
                    ("username", "Full username (usr_…)", str_type()),
                    ("password", "New password (12+ characters)", str_type()),
                ],
                &[],
            ),
        },
        ToolDef {
            name: "db_user_delete".into(),
            description: "Delete one of your extra database users. A MySQL user's grants go with it; a PostgreSQL user must have no database access left: revoke it first (db_user_revoke), else the delete is refused and nothing changes.".into(),
            input_schema: schema(&[("username", "Full username (usr_…)", str_type())], &[]),
        },
    ]
}

fn arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, AppError> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest(format!("{key} is required")))
}

fn privileges(args: &Value) -> Vec<String> {
    let list: Vec<String> = args
        .get("privileges")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(|s| s.trim().to_uppercase()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    if list.is_empty() {
        vec!["ALL PRIVILEGES".to_owned()]
    } else {
        list
    }
}

/// One of the caller's own databases, by name or id.
async fn own_database(
    key: &str,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<crate::models::database::ManagedDatabase, AppError> {
    let all = databases::list_databases(&state.db, user.id, false).await?;
    all.into_iter()
        .find(|d| d.name == key || d.id.to_string() == key)
        .ok_or_else(|| AppError::BadRequest(format!("No database '{key}' in your account")))
}

/// One of the caller's own extra database users, by full username.
async fn own_user(
    username: &str,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<crate::models::database::DatabaseUser, AppError> {
    db_users::list_db_users(&state.db, user.id, false)
        .await?
        .into_iter()
        .find(|u| u.username == username || u.id.to_string() == username)
        .ok_or_else(|| {
            AppError::BadRequest(format!(
                "No extra database user '{username}' in your account (db_user_list shows them; the login \
                 create_database made is changed with update_database_password)"
            ))
        })
}

async fn grant(
    db_id: Uuid,
    db_user_id: Uuid,
    privileges: Vec<String>,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<crate::models::database::DatabaseUserGrant, AppError> {
    db_users::grant_user_to_database(
        &state.db,
        db_id,
        user.id,
        GrantUserRequest { db_user_id, privileges },
        state.config.mysql.as_ref(),
        state.config.postgres_user.as_ref(),
    )
    .await
}

pub async fn dispatch(
    name: &str,
    args: Value,
    user: &AuthUser,
    state: &Arc<AppState>,
) -> Result<ToolsCallResult, AppError> {
    match name {
        "db_user_list" => {
            let users = db_users::list_db_users(&state.db, user.id, false).await?;
            let mut dbs = databases::list_databases(&state.db, user.id, false).await?;
            if let Ok(key) = arg(&args, "database") {
                dbs.retain(|d| d.name == key || d.id.to_string() == key);
                if dbs.is_empty() {
                    return Err(AppError::BadRequest(format!("No database '{key}' in your account")));
                }
            }
            let mut grants: Vec<(Uuid, Value)> = Vec::new();
            for d in &dbs {
                for g in db_users::list_grants_for_database(&state.db, d.id, user.id).await? {
                    grants.push((g.db_user_id, json!({"database": d.name, "privileges": g.privileges})));
                }
            }
            let out: Vec<Value> = users
                .iter()
                .map(|u| {
                    let g: Vec<&Value> = grants.iter().filter(|(id, _)| *id == u.id).map(|(_, v)| v).collect();
                    json!({"username": u.username, "db_type": u.db_type, "databases": g, "created_at": u.created_at})
                })
                .collect();
            Ok(ToolsCallResult::json(&json!({ "users": out })))
        }
        "db_user_create" => {
            let db_type = arg(&args, "db_type")?.to_lowercase();
            // Resolve the database first so a typo does not leave a stray user.
            let target = match arg(&args, "database") {
                Ok(key) => Some(own_database(key, user, state).await?),
                Err(_) => None,
            };
            if let Some(d) = &target {
                if d.db_type != db_type {
                    return Err(AppError::Validation(format!(
                        "{} is a {} database; create a {} user for it",
                        d.name, d.db_type, d.db_type
                    )));
                }
            }
            let created = db_users::create_db_user(
                &state.db,
                user.id,
                CreateDbUserRequest {
                    username_suffix: arg(&args, "username_suffix")?.to_owned(),
                    password: arg(&args, "password")?.to_owned(),
                    db_type,
                },
                state.config.mysql.as_ref(),
                state.config.postgres_user.as_ref(),
            )
            .await?;
            let granted = match &target {
                Some(d) => {
                    // A refused grant (a 422) leaves no user behind.
                    let g = match grant(d.id, created.id, privileges(&args), user, state).await {
                        Ok(g) => g,
                        Err(e) => {
                            let _ = db_users::delete_db_user(&state.db, created.id, user.id, state.config.mysql.as_ref(), state.config.postgres_user.as_ref()).await;
                            return Err(e);
                        }
                    };
                    Some(json!({"database": d.name, "privileges": g.privileges}))
                }
                None => None,
            };
            Ok(ToolsCallResult::json(&json!({
                "status": "created",
                "username": created.username,
                "db_type": created.db_type,
                "granted": granted,
                "note": "The password is not stored readably; put it in the app's secret settings now."
            })))
        }
        "db_user_grant" => {
            let u = own_user(arg(&args, "username")?, user, state).await?;
            let d = own_database(arg(&args, "database")?, user, state).await?;
            let g = grant(d.id, u.id, privileges(&args), user, state).await?;
            Ok(ToolsCallResult::json(&json!({
                "status": "granted", "username": u.username, "database": d.name, "privileges": g.privileges
            })))
        }
        "db_user_revoke" => {
            let u = own_user(arg(&args, "username")?, user, state).await?;
            let d = own_database(arg(&args, "database")?, user, state).await?;
            let g = db_users::list_grants_for_database(&state.db, d.id, user.id)
                .await?
                .into_iter()
                .find(|g| g.db_user_id == u.id)
                .ok_or_else(|| AppError::BadRequest(format!("{} has no access to {}", u.username, d.name)))?;
            let note = db_users::revoke_user_from_database(
                &state.db,
                d.id,
                g.grant_id,
                user.id,
                state.config.mysql.as_ref(),
                state.config.postgres_user.as_ref(),
            )
            .await?;
            Ok(ToolsCallResult::json(&json!({"status": "revoked", "username": u.username, "database": d.name, "note": note})))
        }
        "db_user_password" => {
            let u = own_user(arg(&args, "username")?, user, state).await?;
            db_users::update_db_user_password(
                &state.db,
                u.id,
                user.id,
                UpdateDbUserRequest { password: arg(&args, "password")?.to_owned() },
                state.config.mysql.as_ref(),
                state.config.postgres_user.as_ref(),
            )
            .await?;
            Ok(ToolsCallResult::json(&json!({"status": "password_changed", "username": u.username})))
        }
        "db_user_delete" => {
            let u = own_user(arg(&args, "username")?, user, state).await?;
            db_users::delete_db_user(
                &state.db,
                u.id,
                user.id,
                state.config.mysql.as_ref(),
                state.config.postgres_user.as_ref(),
            )
            .await?;
            Ok(ToolsCallResult::json(&json!({"status": "deleted", "username": u.username})))
        }
        other => Err(AppError::BadRequest(format!("unknown tool {other}"))),
    }
}
