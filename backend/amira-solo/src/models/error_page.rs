use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A custom error page configuration.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct CustomErrorPage {
    pub id: Uuid,
    pub account_id: Uuid,
    pub domain_id: Uuid,
    pub error_code: i32,
    pub page_path: String,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateErrorPageRequest {
    pub error_code: i32,
    pub page_path: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateErrorPageRequest {
    #[serde(default)]
    pub page_path: Option<String>,
    #[serde(default)]
    pub is_active: Option<bool>,
}
