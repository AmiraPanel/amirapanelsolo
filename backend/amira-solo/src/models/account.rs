use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A panel user account (full model with all fields).
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct Account {
    pub id: Uuid,
    pub email: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: String,
    pub username: String,
    pub plan_id: Option<Uuid>,
    pub parent_id: Option<Uuid>,
    pub status: String,
    pub provisioning_error: Option<String>,
    #[serde(skip_serializing)]
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub system_username: Option<String>,
    pub home_directory: Option<String>,
    pub disk_usage_mb: i64,
    pub bandwidth_usage_mb: i64,
    pub failed_login_attempts: i32,
    pub locked_until: Option<DateTime<Utc>>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub last_login_ip: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Lightweight account summary for list views.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct AccountSummary {
    pub id: Uuid,
    pub email: String,
    pub username: String,
    pub role: String,
    pub plan_id: Option<Uuid>,
    pub parent_id: Option<Uuid>,
    pub plan_name: Option<String>,
    pub status: String,
    pub system_username: Option<String>,
    pub disk_usage_mb: i64,
    pub bandwidth_usage_mb: i64,
    pub domain_count: Option<i64>,
    pub created_at: DateTime<Utc>,
}

/// Generic paginated response wrapper.
#[derive(Debug, Serialize)]
pub struct PaginatedResponse<T: Serialize> {
    pub data: Vec<T>,
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
    pub total_pages: i64,
}

/// Request body for creating a hosting account.
#[derive(Debug, Deserialize)]
pub struct CreateAccountRequest {
    pub email: String,
    pub username: String,
    pub password: String,
    pub plan_id: Option<Uuid>,
    pub parent_id: Option<Uuid>,
    pub role: Option<String>,
}

/// Request body for updating an account.
#[derive(Debug, Deserialize)]
pub struct UpdateAccountRequest {
    pub email: Option<String>,
    pub password: Option<String>,
    pub plan_id: Option<Uuid>,
    pub role: Option<String>,
}
