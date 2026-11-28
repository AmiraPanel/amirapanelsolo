//! Hacked-mailbox defence (admin): Sending Limits and Login Protection,
//! merged into the `/admin/email` router. Ported from Amira Pro 1.25.0
//! (routes/email_admin.rs, routes/email.rs); the logic is in
//! `services::mail_limits` and `services::mail_login_guard`.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::services::{audit, mail_limits, mail_login_guard as guard, mail_shared_ip};
use crate::state::AppState;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // Sending Limits
        .route("/sending", get(sending_status))
        .route("/sending/settings", put(sending_settings))
        .route("/sending/limits", put(set_limit).delete(remove_limit))
        .route("/sending/pause", post(set_paused))
        .route("/sending/held", post(act_on_held))
        // Login Protection
        .route("/login-security", get(login_list))
        .route("/login-security/settings", put(login_settings))
        .route("/login-security/shared-addresses", get(shared_addresses))
        .route("/login-security/shared-addresses/settings", put(shared_settings))
        .route("/login-security/address-locks", axum::routing::delete(address_unlock))
        .route("/login-security/{id}", get(login_detail))
        .route("/login-security/{id}/check-password", post(check_password))
        .route("/login-security/{id}/lock", post(set_lock))
}

async fn log(state: &AppState, user: &crate::models::AuthUser, action: &str, id: Option<Uuid>, details: Value) {
    audit::log_action(&state.db, Some(user.id), action, Some("email"), id, Some(details), None, None).await;
}

// ── Sending Limits ──────────────────────────────────────────────────

async fn sending_status(_admin: RequireAdmin, State(state): State<Arc<AppState>>) -> Result<Json<Value>, AppError> {
    Ok(Json(mail_limits::status(&state.db).await?))
}

async fn sending_settings(
    RequireAdmin(user): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(s): Json<mail_limits::Settings>,
) -> Result<Json<mail_limits::Settings>, AppError> {
    let saved = mail_limits::save_settings(&state.db, &s).await?;
    log(&state, &user, "mail_sending_settings", None, json!(saved)).await;
    Ok(Json(saved))
}

async fn set_limit(
    RequireAdmin(user): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(l): Json<mail_limits::Limit>,
) -> Result<Json<mail_limits::Limit>, AppError> {
    let row = mail_limits::set_limit(&state.db, &l).await?;
    log(&state, &user, "mail_sending_set_limit", None, json!(row)).await;
    Ok(Json(row))
}

#[derive(Deserialize)]
struct EmailQuery {
    email: String,
}

async fn remove_limit(
    RequireAdmin(user): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<EmailQuery>,
) -> Result<Json<Value>, AppError> {
    mail_limits::remove_limit(&state.db, &q.email).await?;
    log(&state, &user, "mail_sending_remove_limit", None, json!({ "email": q.email })).await;
    Ok(Json(json!({ "removed": true })))
}

#[derive(Deserialize)]
struct PauseRequest {
    email: String,
    paused: bool,
    reason: Option<String>,
}

async fn set_paused(
    RequireAdmin(user): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(r): Json<PauseRequest>,
) -> Result<Json<Value>, AppError> {
    let reason = r
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("{} by {}", if r.paused { "Paused" } else { "Resumed" }, user.email), str::to_owned);
    mail_limits::set_paused(&state.db, &r.email, r.paused, &reason).await?;
    log(&state, &user, if r.paused { "mail_sending_pause" } else { "mail_sending_resume" }, None, json!({ "email": r.email })).await;
    Ok(Json(json!({ "paused": r.paused })))
}

#[derive(Deserialize)]
struct HeldRequest {
    sender: String,
    /// `release` or `delete`.
    action: String,
}

async fn act_on_held(
    RequireAdmin(user): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(r): Json<HeldRequest>,
) -> Result<Json<Value>, AppError> {
    let release = match r.action.as_str() {
        "release" => true,
        "delete" => false,
        _ => return Err(AppError::Validation("action must be release or delete".to_owned())),
    };
    let n = mail_limits::act_on_held(&r.sender, release).await?;
    log(&state, &user, if release { "mail_sending_release_held" } else { "mail_sending_delete_held" }, None,
        json!({ "sender": r.sender, "messages": n })).await;
    Ok(Json(json!({ "messages": n })))
}

// ── Login Protection ────────────────────────────────────────────────

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    all: bool,
}

async fn login_list(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, AppError> {
    let rows = guard::list(&state.db, q.all).await?;
    Ok(Json(json!({
        "under_attack": rows.iter().filter(|r| r.under_attack).count(),
        "locked": rows.iter().filter(|r| r.login_lock.is_some()).count(),
        "mailboxes": rows,
        "settings": guard::settings(&state.db).await,
    })))
}

async fn login_settings(
    RequireAdmin(user): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(s): Json<guard::Settings>,
) -> Result<Json<guard::Settings>, AppError> {
    let saved = guard::save_settings(&state.db, &s).await?;
    log(&state, &user, "mail_login_settings", None, json!(saved)).await;
    Ok(Json(saved))
}

// ── Shared addresses (services::mail_shared_ip) ─────────────────────

async fn shared_addresses(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<mail_shared_ip::Status>, AppError> {
    Ok(Json(mail_shared_ip::status(&state.db).await?))
}

async fn shared_settings(
    RequireAdmin(user): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(s): Json<mail_shared_ip::Settings>,
) -> Result<Json<mail_shared_ip::Settings>, AppError> {
    let saved = mail_shared_ip::save_settings(&state.db, &s).await?;
    log(&state, &user, "mail_shared_address_settings", None, json!(saved)).await;
    Ok(Json(saved))
}

#[derive(Deserialize)]
struct AddressUnlockQuery {
    email: String,
    /// Empty: every address the mailbox is locked for.
    ip: Option<String>,
}

async fn address_unlock(
    RequireAdmin(user): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<AddressUnlockQuery>,
) -> Result<Json<Value>, AppError> {
    let ip = q.ip.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let lifted = mail_shared_ip::unlock(&state.db, state.config.email.as_ref(), &q.email, ip).await?;
    log(&state, &user, "mail_address_unlocked", None, json!({ "email": q.email, "ip": ip, "lifted": lifted })).await;
    Ok(Json(json!({ "lifted": lifted })))
}

async fn login_detail(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<guard::MailboxDetail>, AppError> {
    Ok(Json(guard::detail(&state.db, id).await?))
}

async fn check_password(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    let weak = guard::check_password(&state.db, id).await?;
    Ok(Json(json!({ "password_weak": weak })))
}

#[derive(Deserialize)]
struct LockRequest {
    /// `known_ips`, `webmail_only`, or null/absent to unlock.
    mode: Option<String>,
    hours: Option<i64>,
}

async fn set_lock(
    RequireAdmin(user): RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(r): Json<LockRequest>,
) -> Result<Json<guard::MailboxDetail>, AppError> {
    let mode = r.mode.as_deref().filter(|m| !m.is_empty() && *m != "unlock");
    guard::set_lock(&state.db, state.config.email.as_ref(), id, mode, r.hours, &format!("Locked by {}", user.email))
        .await?;
    log(&state, &user, if mode.is_some() { "email_login_locked" } else { "email_login_unlocked" }, Some(id),
        json!({ "mode": mode, "hours": r.hours })).await;
    Ok(Json(guard::detail(&state.db, id).await?))
}
