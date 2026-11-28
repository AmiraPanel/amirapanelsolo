use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::account::{
    Account, AccountSummary, CreateAccountRequest, PaginatedResponse, UpdateAccountRequest,
};
use crate::services::{accounts, plans};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(list_accounts).post(create_account))
        .route(
            "/{id}",
            get(get_account).put(update_account).delete(delete_account),
        )
        .route("/{id}/suspend", post(suspend_account))
        .route("/{id}/unsuspend", post(unsuspend_account))
        .route("/{id}/resume-provisioning", post(resume_provisioning))
        .route("/{id}/domains", get(list_account_domains))
        .route("/{id}/databases", get(list_account_databases))
        .route("/{id}/email", get(list_account_email))
        .route("/{id}/backups", get(list_account_backups))
        .route("/{id}/apps", get(list_account_apps))
        .route("/{id}/wordpress", get(list_account_wordpress))
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    page: Option<i64>,
    per_page: Option<i64>,
    search: Option<String>,
    status: Option<String>,
}

async fn list_accounts(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<ListQuery>,
) -> Result<Json<PaginatedResponse<AccountSummary>>, AppError> {
    let result = accounts::list_accounts(
        &state.db,
        q.page.unwrap_or(1),
        q.per_page.unwrap_or(20),
        q.search.as_deref(),
        q.status.as_deref(),
        None,
    )
    .await?;
    Ok(Json(result))
}

async fn get_account(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Account>, AppError> {
    let account = accounts::get_account(&state.db, id).await?;
    Ok(Json(account))
}

async fn create_account(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateAccountRequest>,
) -> Result<Json<Account>, AppError> {
    let plan_id = req.plan_id.ok_or_else(|| {
        AppError::Validation("A plan must be selected for account creation".to_owned())
    })?;
    let plan = plans::get_plan(&state.db, plan_id).await?;
    let account = accounts::create_account(&state.db, req, &plan, &state.config.paths).await?;
    Ok(Json(account))
}

async fn update_account(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateAccountRequest>,
) -> Result<Json<Account>, AppError> {
    let account = accounts::update_account(&state.db, id, req).await?;
    Ok(Json(account))
}

async fn delete_account(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let enc_key = state
        .config
        .backups
        .as_ref()
        .and_then(|b| b.encryption_key.as_ref())
        .and_then(|k| crate::services::crypto::parse_encryption_key(k).ok());
    accounts::delete_account(
        &state.db,
        id,
        &state.config.paths,
        state.config.ssl.as_ref(),
        state.config.dns.as_ref(),
        Some(&state.http_client),
        enc_key.as_ref(),
    )
    .await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

async fn suspend_account(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let outcome = accounts::suspend_account(&state.db, id, &state.config.paths).await?;
    // The account as before, and what could not be stopped.
    let mut body = serde_json::to_value(&outcome.account).map_err(|e| AppError::Internal(format!("serialize: {e}")))?;
    if let Some(obj) = body.as_object_mut() {
        obj.insert("stacks_still_running".to_owned(), serde_json::json!(outcome.stacks_still_running));
        obj.insert("note".to_owned(), serde_json::json!(outcome.note()));
    }
    Ok(Json(body))
}

async fn unsuspend_account(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Account>, AppError> {
    let account = accounts::unsuspend_account(&state.db, id, &state.config.paths).await?;
    Ok(Json(account))
}

async fn resume_provisioning(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Account>, AppError> {
    let account = accounts::get_account(&state.db, id).await?;
    if account.status != "provisioning" {
        return Err(AppError::Conflict(
            "account is not awaiting provisioning".to_owned(),
        ));
    }
    let plan_id = account
        .plan_id
        .ok_or_else(|| AppError::Validation("account has no hosting plan".to_owned()))?;
    let plan = plans::get_plan(&state.db, plan_id).await?;
    let account =
        accounts::resume_account_provisioning(&state.db, id, &plan, &state.config.paths).await?;
    Ok(Json(account))
}

// ---------------------------------------------------------------------------
// Account-scoped resource listing (admin only)
// ---------------------------------------------------------------------------

async fn list_account_domains(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<crate::models::domain::Domain>>, AppError> {
    accounts::get_account(&state.db, id).await?;
    let domains = crate::services::domains::list_account_domains(&state.db, id).await?;
    Ok(Json(domains))
}

async fn list_account_databases(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<crate::models::database::ManagedDatabase>>, AppError> {
    accounts::get_account(&state.db, id).await?;
    let databases = sqlx::query_as::<_, crate::models::database::ManagedDatabase>(
        "SELECT * FROM databases WHERE account_id = $1 ORDER BY created_at DESC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(databases))
}

async fn list_account_email(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<crate::models::email::EmailAccount>>, AppError> {
    accounts::get_account(&state.db, id).await?;
    let email_accounts = sqlx::query_as::<_, crate::models::email::EmailAccount>(
        "SELECT * FROM email_accounts WHERE account_id = $1 ORDER BY created_at DESC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(email_accounts))
}

async fn list_account_backups(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<crate::models::backup::Backup>>, AppError> {
    accounts::get_account(&state.db, id).await?;
    let backups = sqlx::query_as::<_, crate::models::backup::Backup>(
        "SELECT * FROM backups WHERE account_id = $1 ORDER BY created_at DESC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(backups))
}

async fn list_account_apps(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<crate::models::app::App>>, AppError> {
    accounts::get_account(&state.db, id).await?;
    let apps = sqlx::query_as::<_, crate::models::app::App>(
        "SELECT * FROM apps WHERE account_id = $1 ORDER BY created_at DESC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(apps))
}

async fn list_account_wordpress(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<crate::models::wordpress::WordPressInstall>>, AppError> {
    accounts::get_account(&state.db, id).await?;
    let installs = sqlx::query_as::<_, crate::models::wordpress::WordPressInstall>(
        "SELECT w.* FROM wordpress_installs w \
         JOIN domains d ON w.domain_id = d.id \
         WHERE d.account_id = $1 \
         ORDER BY w.installed_at DESC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(installs))
}
