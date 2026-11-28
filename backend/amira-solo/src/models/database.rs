use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A client-managed database tracked by the panel.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct ManagedDatabase {
    pub id: Uuid,
    pub account_id: Uuid,
    pub name: String,
    pub db_type: String,
    pub db_user: String,
    #[serde(skip_serializing)]
    pub db_password_hash: String,
    pub size_mb: Option<i32>,
    pub remote_access: Option<bool>,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    /// PostgreSQL only: the PostGIS extension is switched on.
    #[sqlx(default)]
    pub postgis: bool,
}

/// Request body for creating a database.
#[derive(Deserialize)]
pub struct CreateDatabaseRequest {
    pub name: String,
    pub password: String,
    /// "mysql" (default) or "postgresql"
    #[serde(default = "default_db_type")]
    pub db_type: String,
    /// PostgreSQL only: switch PostGIS (maps) on in the new database.
    #[serde(default)]
    pub postgis: bool,
}

/// Request body for switching PostGIS on or off.
#[derive(Deserialize)]
pub struct SetPostgisRequest {
    pub enabled: bool,
}

fn default_db_type() -> String {
    "mysql".to_owned()
}

/// Request body for updating a database.
#[derive(Deserialize)]
pub struct UpdateDatabaseRequest {
    pub password: Option<String>,
    pub remote_access: Option<bool>,
}

// ── Database Users ──────────────────────────────────────────────────

/// A database user (MySQL or PostgreSQL) tracked independently from databases.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DatabaseUser {
    pub id: Uuid,
    pub account_id: Uuid,
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub max_connections: Option<i32>,
    pub db_type: String,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// A grant linking a database user to a database with specific privileges.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct DatabaseUserGrant {
    pub id: Uuid,
    pub database_id: Uuid,
    pub db_user_id: Uuid,
    pub host: String,
    pub privileges: String,
    pub granted_at: Option<DateTime<Utc>>,
}

/// Request body for creating a database user.
#[derive(Deserialize)]
pub struct CreateDbUserRequest {
    /// Suffix to append after system_username prefix (e.g. "myuser" → "usr_admin_myuser")
    pub username_suffix: String,
    pub password: String,
    /// "mysql" (default) or "postgresql"
    #[serde(default = "default_db_type")]
    pub db_type: String,
}

/// Request body for updating a database user's password.
#[derive(Deserialize)]
pub struct UpdateDbUserRequest {
    pub password: String,
}

/// Request body for granting a user access to a database.
#[derive(Deserialize)]
pub struct GrantUserRequest {
    pub db_user_id: Uuid,
    pub privileges: Vec<String>,
}

/// All-in-one wizard request: create DB + user + grant.
#[derive(Deserialize)]
pub struct DatabaseWizardRequest {
    pub db_name: String,
    pub username: String,
    pub password: String,
    pub privileges: Vec<String>,
    /// "mysql" (default) or "postgresql"
    #[serde(default = "default_db_type")]
    pub db_type: String,
    /// PostgreSQL only: switch PostGIS (maps) on in the new database.
    #[serde(default)]
    pub postgis: bool,
}

/// Enriched database response with granted users.
#[derive(Debug, Serialize)]
pub struct DatabaseWithUsers {
    #[serde(flatten)]
    pub database: ManagedDatabase,
    pub users: Vec<UserGrant>,
}

/// A user-grant pair for display in the database users list.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct UserGrant {
    pub grant_id: Uuid,
    pub db_user_id: Uuid,
    pub username: String,
    pub privileges: String,
    pub host: String,
}
