use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::email::{
    CreateEmailAccountRequest, CreateForwarderRequest, EmailAccount, EmailForwarder,
    UpdateEmailAccountRequest,
};
use crate::models::AuthUser;
use crate::services::{domains, email};
use crate::state::AppState;

/// GET /api/v1/domains/{id}/email/accounts — list email accounts
pub async fn list_accounts(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<EmailAccount>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let mail_base_dir = state
        .config
        .email
        .as_ref()
        .map(|e| e.mail_base_dir.as_str())
        .unwrap_or("/var/mail/vhosts");
    let accounts = email::list_accounts_with_usage(&state.db, id, mail_base_dir).await?;
    Ok(Json(accounts))
}

/// POST /api/v1/domains/{id}/email/accounts — create email account
pub async fn create_account(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<CreateEmailAccountRequest>,
) -> Result<Json<EmailAccount>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email configuration not set".to_owned()))?;

    let account =
        email::create_account(&state.db, domain.account_id, id, req, email_config).await?;
    // Publish the domain's MX/SPF/DKIM/DMARC when the panel manages its DNS
    // (never overwriting other records). In the background: the mailbox is
    // ready either way, and Cloudflare/DNS lookups can take a few seconds.
    let bg_state = state.clone();
    tokio::spawn(async move {
        if let Some(report) = crate::services::mail_dns::after_mailbox_created(&bg_state, &domain).await {
            tracing::info!(domain = %report.domain, dns = report.dns, all_published = report.all_published, applied = ?report.applied, "Mail DNS after mailbox creation");
        }
    });
    Ok(Json(account))
}

/// GET /api/v1/domains/{id}/email/accounts/{email_id} — get email account
pub async fn get_account(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, email_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<EmailAccount>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let account = email::get_account(&state.db, email_id, id).await?;
    Ok(Json(account))
}

/// PUT /api/v1/domains/{id}/email/accounts/{email_id} — update email account
pub async fn update_account(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, email_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateEmailAccountRequest>,
) -> Result<Json<EmailAccount>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email configuration not set".to_owned()))?;

    let account = email::update_account(&state.db, email_id, id, req, email_config).await?;
    Ok(Json(account))
}

/// DELETE /api/v1/domains/{id}/email/accounts/{email_id} — delete email account
pub async fn delete_account(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, email_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email configuration not set".to_owned()))?;

    email::delete_account(&state.db, email_id, id, email_config).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// GET /api/v1/domains/{id}/email/forwarders — list forwarders
pub async fn list_forwarders(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<EmailForwarder>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let fwds = email::list_forwarders(&state.db, id).await?;
    Ok(Json(fwds))
}

/// POST /api/v1/domains/{id}/email/forwarders — create forwarder
pub async fn create_forwarder(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<CreateForwarderRequest>,
) -> Result<Json<EmailForwarder>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email configuration not set".to_owned()))?;

    let fwd = email::create_forwarder(&state.db, domain.account_id, id, req, email_config).await?;
    Ok(Json(fwd))
}

/// DELETE /api/v1/domains/{id}/email/forwarders/{fwd_id} — delete forwarder
pub async fn delete_forwarder(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, fwd_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email configuration not set".to_owned()))?;

    email::delete_forwarder(&state.db, fwd_id, id, email_config).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

/// POST /api/v1/domains/{id}/email/dkim — generate DKIM
pub async fn generate_dkim(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let email_config = state
        .config
        .email
        .as_ref()
        .ok_or_else(|| AppError::Internal("Email configuration not set".to_owned()))?;

    let dns_config = state.config.dns.as_ref();

    // Encryption key unlocks stored Cloudflare tokens so the DKIM/DMARC
    // records are published to Cloudflare-managed zones as well.
    let enc_key = state
        .config
        .backups
        .as_ref()
        .and_then(|b| b.encryption_key.as_ref())
        .and_then(|k| crate::services::crypto::parse_encryption_key(k).ok());

    let key = email::generate_dkim(
        &state.db,
        id,
        &domain.domain,
        email_config,
        dns_config,
        Some(&state.http_client),
        enc_key.as_ref(),
    )
    .await?;

    // Return DkimStatus shape to match frontend expectations
    Ok(Json(serde_json::json!({
        "has_dkim": true,
        "selector": key.selector,
        "public_key": key.public_key,
        "dns_record": key.dns_record,
        "created_at": key.created_at,
    })))
}

/// GET /api/v1/domains/{id}/email/dkim — get DKIM status
pub async fn get_dkim(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let dkim = email::get_dkim(&state.db, id).await?;
    match dkim {
        Some(key) => Ok(Json(serde_json::json!({
            "has_dkim": true,
            "selector": key.selector,
            "public_key": key.public_key,
            "dns_record": key.dns_record,
            "created_at": key.created_at,
        }))),
        None => Ok(Json(serde_json::json!({
            "has_dkim": false,
        }))),
    }
}

/// POST /api/v1/domains/{id}/email/accounts/{email_id}/webmail-login —
/// one-click "Open webmail" for a mailbox (no password).
///
/// Returns `{"url": "https://webmail.<apex>/webmail/sso#<token>"}`; the
/// single-use token (60 s) is in the URL fragment. Browser sessions only
/// (API keys → 403; OAuth/MCP tokens never reach this route). A disabled
/// mailbox is 409.
pub async fn webmail_login(
    user: AuthUser,
    oauth: Option<axum::Extension<crate::middleware::auth::OAuthTokensAllowed>>,
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    peer: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    Path((id, email_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    use crate::services::webmail::sso;
    if oauth.is_some() {
        return Err(AppError::Forbidden);
    }
    let domain = domains::get_domain(&state.db, id).await?;
    match sso::access(user.id, &user.role, user.is_api_key, domain.account_id, None) {
        sso::Access::Allowed => {}
        sso::Access::NotABrowserSession | sso::Access::NotYours => return Err(AppError::Forbidden),
    }
    let account = email::get_account(&state.db, email_id, id).await?;
    if account.is_active == Some(false) {
        return Err(AppError::Conflict(
            "This mailbox is disabled; enable it to open webmail".to_owned(),
        ));
    }
    if state.webmail.is_none() {
        return Err(AppError::Conflict(
            "Webmail is not configured on this server ([webmail] is missing in solo.toml); run amira-solo-upgrade".to_owned(),
        ));
    }
    let token = sso::issue(&state.db, &account.email, user.id, None).await?;
    let base = crate::routes::settings::webmail_base_url(&state.db).await?;

    let ip = Some(crate::services::real_ip::client_ip(&headers, peer.map(|p| p.0 .0)))
        .filter(|ip| ip != "unknown");
    let ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(300).collect::<String>());
    crate::services::audit::log_action(
        &state.db,
        Some(user.id),
        "webmail_sso",
        Some("email_accounts"),
        Some(account.id),
        Some(serde_json::json!({
            "mailbox": account.email.to_lowercase(),
            "actor_email": user.email,
            "via": "session",
        })),
        ip.as_deref(),
        ua.as_deref(),
    )
    .await;
    tracing::info!(mailbox = %account.email, actor = %user.email, "webmail one-click login issued");
    Ok(Json(serde_json::json!({ "url": sso::sso_url(&base, &token) })))
}
