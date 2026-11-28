use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::database::{
    CreateDatabaseRequest, CreateDbUserRequest, DatabaseUser, DatabaseUserGrant,
    DatabaseWizardRequest, GrantUserRequest, ManagedDatabase, SetPostgisRequest,
    UpdateDatabaseRequest, UpdateDbUserRequest, UserGrant,
};
use crate::models::AuthUser;
use crate::services::{databases, db_client, db_users};
use crate::state::AppState;

// ── Database CRUD ───────────────────────────────────────────────────

/// GET /api/v1/databases — list current user's databases
pub async fn list_databases(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<ManagedDatabase>>, AppError> {
    let dbs = databases::list_databases(&state.db, user.id, user.role == "admin").await?;
    Ok(Json(dbs))
}

/// POST /api/v1/databases — create a database
pub async fn create_database(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateDatabaseRequest>,
) -> Result<Json<ManagedDatabase>, AppError> {
    let mysql_config = state.config.mysql.as_ref();
    let pg_user_config = state.config.postgres_user.as_ref();

    let db = databases::create_database(
        &state.db,
        user.id,
        req,
        mysql_config,
        pg_user_config,
    )
    .await?;
    Ok(Json(db))
}

/// GET /api/v1/databases/{db_id} — get database details
pub async fn get_database(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(db_id): Path<Uuid>,
) -> Result<Json<ManagedDatabase>, AppError> {
    let db = databases::get_database(&state.db, db_id, user.id).await?;
    Ok(Json(db))
}

/// PUT /api/v1/databases/{db_id} — update database
pub async fn update_database(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(db_id): Path<Uuid>,
    Json(req): Json<UpdateDatabaseRequest>,
) -> Result<Json<ManagedDatabase>, AppError> {
    let mysql_config = state.config.mysql.as_ref();
    let pg_user_config = state.config.postgres_user.as_ref();

    let db = databases::update_database(
        &state.db,
        db_id,
        user.id,
        req,
        mysql_config,
        pg_user_config,
    )
    .await?;
    Ok(Json(db))
}

/// DELETE /api/v1/databases/{db_id} — delete database
pub async fn delete_database(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(db_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let mysql_config = state.config.mysql.as_ref();
    let pg_user_config = state.config.postgres_user.as_ref();

    // Close the database client's connections and revoke its helper login
    // first: PostgreSQL refuses DROP DATABASE while sessions are open, and a
    // MySQL grant would otherwise outlive the database.
    let existing = databases::get_database(&state.db, db_id, user.id).await?;
    db_client::forget_database(&state, &existing).await;

    databases::delete_database(&state.db, db_id, user.id, mysql_config, pg_user_config).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// POST /api/v1/databases/{db_id}/refresh-size — refresh database size
pub async fn refresh_size(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(db_id): Path<Uuid>,
) -> Result<Json<ManagedDatabase>, AppError> {
    let mysql_config = state.config.mysql.as_ref();
    let pg_user_config = state.config.postgres_user.as_ref();

    let db =
        databases::refresh_size(&state.db, db_id, user.id, mysql_config, pg_user_config).await?;
    Ok(Json(db))
}

/// POST /api/v1/databases/{db_id}/postgis — switch PostGIS (maps) on or off
pub async fn set_postgis(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(db_id): Path<Uuid>,
    Json(req): Json<SetPostgisRequest>,
) -> Result<Json<ManagedDatabase>, AppError> {
    let db = databases::set_postgis(
        &state.db,
        db_id,
        user.id,
        req.enabled,
        state.config.postgres_user.as_ref(),
    )
    .await?;
    Ok(Json(db))
}

// ── Wizard ──────────────────────────────────────────────────────────

/// POST /api/v1/databases/wizard — create DB + user + grant in one step
pub async fn wizard_create(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<DatabaseWizardRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let mysql_config = state.config.mysql.as_ref();
    let pg_user_config = state.config.postgres_user.as_ref();

    let result = databases::wizard_create(
        &state.db,
        user.id,
        req,
        mysql_config,
        pg_user_config,
    )
    .await?;
    Ok(Json(result))
}

// ── Database Users (grants per database) ────────────────────────────

/// GET /api/v1/databases/{db_id}/users — list users with access to this database
pub async fn list_db_grants(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(db_id): Path<Uuid>,
) -> Result<Json<Vec<UserGrant>>, AppError> {
    let grants = db_users::list_grants_for_database(&state.db, db_id, user.id).await?;
    Ok(Json(grants))
}

/// POST /api/v1/databases/{db_id}/users — grant a user access to this database
pub async fn grant_user(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(db_id): Path<Uuid>,
    Json(req): Json<GrantUserRequest>,
) -> Result<Json<DatabaseUserGrant>, AppError> {
    let mysql_config = state.config.mysql.as_ref();
    let pg_user_config = state.config.postgres_user.as_ref();

    let grant = db_users::grant_user_to_database(
        &state.db,
        db_id,
        user.id,
        req,
        mysql_config,
        pg_user_config,
    )
    .await?;
    Ok(Json(grant))
}

/// DELETE /api/v1/databases/{db_id}/users/{grant_id} — revoke user access
pub async fn revoke_user(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((db_id, grant_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let mysql_config = state.config.mysql.as_ref();
    let pg_user_config = state.config.postgres_user.as_ref();

    let note = db_users::revoke_user_from_database(
        &state.db,
        db_id,
        grant_id,
        user.id,
        mysql_config,
        pg_user_config,
    )
    .await?;
    Ok(Json(serde_json::json!({ "revoked": true, "note": note })))
}

// ── Standalone Database Users ───────────────────────────────────────

/// GET /api/v1/database-users — list all database users for the account
pub async fn list_db_users(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<DatabaseUser>>, AppError> {
    let users = db_users::list_db_users(&state.db, user.id, user.role == "admin").await?;
    Ok(Json(users))
}

/// POST /api/v1/database-users — create a new database user
pub async fn create_db_user(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateDbUserRequest>,
) -> Result<Json<DatabaseUser>, AppError> {
    let mysql_config = state.config.mysql.as_ref();
    let pg_user_config = state.config.postgres_user.as_ref();

    let db_user = db_users::create_db_user(
        &state.db,
        user.id,
        req,
        mysql_config,
        pg_user_config,
    )
    .await?;
    Ok(Json(db_user))
}

/// PUT /api/v1/database-users/{user_id} — update a database user's password
pub async fn update_db_user(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    Json(req): Json<UpdateDbUserRequest>,
) -> Result<Json<DatabaseUser>, AppError> {
    let mysql_config = state.config.mysql.as_ref();
    let pg_user_config = state.config.postgres_user.as_ref();

    let db_user = db_users::update_db_user_password(
        &state.db,
        user_id,
        user.id,
        req,
        mysql_config,
        pg_user_config,
    )
    .await?;
    Ok(Json(db_user))
}

/// DELETE /api/v1/database-users/{user_id} — delete a database user
pub async fn delete_db_user(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let mysql_config = state.config.mysql.as_ref();
    let pg_user_config = state.config.postgres_user.as_ref();

    db_users::delete_db_user(&state.db, user_id, user.id, mysql_config, pg_user_config).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}
