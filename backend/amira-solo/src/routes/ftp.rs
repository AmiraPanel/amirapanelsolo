use axum::extract::{Path, State};
use axum::routing::get;
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::ftp::{CreateFtpAccountRequest, FtpAccount, UpdateFtpAccountRequest};
use crate::models::AuthUser;
use crate::services::{accounts, ftp};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_ftp_accounts).post(create_ftp_account))
        .route(
            "/{id}",
            get(get_ftp_account)
                .put(update_ftp_account)
                .delete(delete_ftp_account),
        )
}

async fn list_ftp_accounts(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<FtpAccount>>, AppError> {
    let accounts = ftp::list_ftp_accounts(&state.db, user.id).await?;
    Ok(Json(accounts))
}

async fn get_ftp_account(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<FtpAccount>, AppError> {
    let acct = ftp::get_ftp_account(&state.db, id, user.id).await?;
    Ok(Json(acct))
}

async fn create_ftp_account(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateFtpAccountRequest>,
) -> Result<Json<FtpAccount>, AppError> {
    let account = accounts::get_account(&state.db, user.id).await?;
    let home_dir = account
        .home_directory
        .as_deref()
        .ok_or_else(|| AppError::Internal("Account has no home directory".to_owned()))?;
    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Internal("Account has no system user".to_owned()))?;

    let acct = ftp::create_ftp_account(&state.db, user.id, home_dir, system_username, &req).await?;
    Ok(Json(acct))
}

async fn update_ftp_account(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateFtpAccountRequest>,
) -> Result<Json<FtpAccount>, AppError> {
    let existing = ftp::get_ftp_account(&state.db, id, user.id).await?;

    let account = accounts::get_account(&state.db, existing.account_id).await?;
    let home_dir = account
        .home_directory
        .as_deref()
        .ok_or_else(|| AppError::Internal("Account has no home directory".to_owned()))?;
    let system_username = account
        .system_username
        .as_deref()
        .ok_or_else(|| AppError::Internal("Account has no system user".to_owned()))?;

    let acct = ftp::update_ftp_account(
        &state.db,
        id,
        existing.account_id,
        home_dir,
        system_username,
        &req,
    )
    .await?;
    Ok(Json(acct))
}

async fn delete_ftp_account(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let existing = ftp::get_ftp_account(&state.db, id, user.id).await?;

    ftp::delete_ftp_account(&state.db, id, existing.account_id).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}
