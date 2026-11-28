use axum::extract::{Path, Query, State};
use axum::routing::{delete, get};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::AuthUser;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Route builders
// ---------------------------------------------------------------------------

/// User-facing session routes (mounted under `/api/v1/auth/sessions`).
pub fn user_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_sessions).delete(revoke_all_sessions))
        .route("/{token_id}", delete(revoke_session))
}

/// Admin session routes (mounted under `/api/v1/admin/sessions`).
pub fn admin_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(admin_list_sessions))
        .route("/{token_id}", delete(admin_revoke_session))
}

// ---------------------------------------------------------------------------
// Response types
// ---------------------------------------------------------------------------

/// A single session as returned to the user.
#[derive(Debug, Serialize)]
struct SessionInfo {
    id: Uuid,
    ip_address: Option<String>,
    user_agent: Option<String>,
    created_at: DateTime<Utc>,
    last_active_at: Option<DateTime<Utc>>,
}

/// A single session as returned to admins (includes account email).
#[derive(Debug, Serialize)]
struct AdminSessionInfo {
    id: Uuid,
    account_id: Uuid,
    email: String,
    ip_address: Option<String>,
    user_agent: Option<String>,
    created_at: DateTime<Utc>,
    last_active_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
}

/// Paginated response for admin session listing.
#[derive(Debug, Serialize)]
struct PaginatedSessions {
    data: Vec<AdminSessionInfo>,
    total: i64,
    page: i64,
    per_page: i64,
    total_pages: i64,
}

/// Query parameters for admin session listing.
#[derive(Debug, Deserialize)]
struct AdminListQuery {
    page: Option<i64>,
    per_page: Option<i64>,
}

// ---------------------------------------------------------------------------
// User handlers
// ---------------------------------------------------------------------------

/// `GET /api/v1/auth/sessions`
///
/// Returns all active (non-expired) sessions for the authenticated user.
async fn list_sessions(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<SessionInfo>>, AppError> {
    let rows = sqlx::query_as::<
        _,
        (
            Uuid,
            Option<String>,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        ),
    >(
        "SELECT id, ip_address, user_agent, created_at, last_active_at \
         FROM refresh_tokens \
         WHERE account_id = $1 AND expires_at > NOW() \
         ORDER BY last_active_at DESC NULLS LAST, created_at DESC",
    )
    .bind(user.id)
    .fetch_all(&state.db)
    .await?;

    let sessions: Vec<SessionInfo> = rows
        .into_iter()
        .map(
            |(id, ip_address, user_agent, created_at, last_active_at)| SessionInfo {
                id,
                ip_address,
                user_agent,
                created_at,
                last_active_at,
            },
        )
        .collect();

    Ok(Json(sessions))
}

/// `DELETE /api/v1/auth/sessions/{token_id}`
///
/// Revokes a specific session belonging to the authenticated user.
/// Returns 404 if the session does not exist or does not belong to the user.
async fn revoke_session(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(token_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    super::auth::require_interactive(&user)?;
    let result = sqlx::query("DELETE FROM refresh_tokens WHERE id = $1 AND account_id = $2")
        .bind(token_id)
        .bind(user.id)
        .execute(&state.db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(Json(serde_json::json!({ "message": "session revoked" })))
}

/// `DELETE /api/v1/auth/sessions`
///
/// Revokes all sessions for the authenticated user. The caller's current
/// session will also be revoked (the frontend should re-authenticate).
async fn revoke_all_sessions(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<serde_json::Value>, AppError> {
    super::auth::require_interactive(&user)?;
    let result = sqlx::query("DELETE FROM refresh_tokens WHERE account_id = $1")
        .bind(user.id)
        .execute(&state.db)
        .await?;

    Ok(Json(serde_json::json!({
        "message": "all sessions revoked",
        "revoked_count": result.rows_affected(),
    })))
}

// ---------------------------------------------------------------------------
// Admin handlers
// ---------------------------------------------------------------------------

/// `GET /api/v1/admin/sessions`
///
/// Returns a paginated list of all active sessions across all accounts.
/// Joins with the accounts table to include the account email.
async fn admin_list_sessions(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<AdminListQuery>,
) -> Result<Json<PaginatedSessions>, AppError> {
    let page = q.page.unwrap_or(1).max(1);
    let per_page = q.per_page.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * per_page;

    let (total,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM refresh_tokens WHERE expires_at > NOW()")
            .fetch_one(&state.db)
            .await?;

    let total_pages = if total == 0 {
        1
    } else {
        (total + per_page - 1) / per_page
    };

    let rows = sqlx::query_as::<
        _,
        (
            Uuid,
            Uuid,
            String,
            Option<String>,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
        ),
    >(
        "SELECT rt.id, rt.account_id, a.email, rt.ip_address, rt.user_agent, \
                rt.created_at, rt.last_active_at, rt.expires_at \
         FROM refresh_tokens rt \
         JOIN accounts a ON a.id = rt.account_id \
         WHERE rt.expires_at > NOW() \
         ORDER BY rt.last_active_at DESC NULLS LAST, rt.created_at DESC \
         LIMIT $1 OFFSET $2",
    )
    .bind(per_page)
    .bind(offset)
    .fetch_all(&state.db)
    .await?;

    let data: Vec<AdminSessionInfo> = rows
        .into_iter()
        .map(
            |(
                id,
                account_id,
                email,
                ip_address,
                user_agent,
                created_at,
                last_active_at,
                expires_at,
            )| {
                AdminSessionInfo {
                    id,
                    account_id,
                    email,
                    ip_address,
                    user_agent,
                    created_at,
                    last_active_at,
                    expires_at,
                }
            },
        )
        .collect();

    Ok(Json(PaginatedSessions {
        data,
        total,
        page,
        per_page,
        total_pages,
    }))
}

/// `DELETE /api/v1/admin/sessions/{token_id}`
///
/// Revokes any session by its token ID. Admins can revoke sessions belonging
/// to any account.
async fn admin_revoke_session(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(token_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let result = sqlx::query("DELETE FROM refresh_tokens WHERE id = $1")
        .bind(token_id)
        .execute(&state.db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    Ok(Json(serde_json::json!({ "message": "session revoked" })))
}
