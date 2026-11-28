//! Terminal and code-server session models.

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

/// A terminal or code-server session tracked in the panel DB.
#[derive(Debug, Clone, sqlx::FromRow, Serialize)]
pub struct TerminalSession {
    pub id: Uuid,
    pub account_id: Uuid,
    pub session_token: String,
    pub session_type: String,
    pub port: i32,
    pub pid: Option<i32>,
    pub status: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}
