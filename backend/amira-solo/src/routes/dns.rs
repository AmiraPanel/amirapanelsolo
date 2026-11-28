use axum::extract::{Path, State};
use axum::Json;
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::dns::{CreateDnsRecordRequest, DnsRecord, UpdateDnsRecordRequest};
use crate::models::AuthUser;
use crate::services::{crypto, dns, domains};
use crate::state::AppState;

/// Helper to get the backup encryption key (shared with CF token encryption).
fn get_encryption_key(state: &AppState) -> Option<[u8; 32]> {
    state
        .config
        .backups
        .as_ref()
        .and_then(|b| b.encryption_key.as_ref())
        .and_then(|k| crypto::parse_encryption_key(k).ok())
}

/// GET /api/v1/domains/{id}/dns — list DNS records
pub async fn list_records(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<DnsRecord>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let records = dns::list_records(&state.db, id).await?;
    Ok(Json(records))
}

/// POST /api/v1/domains/{id}/dns/records — create DNS record
pub async fn create_record(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<CreateDnsRecordRequest>,
) -> Result<Json<dns::DnsRecordCreated>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS configuration not set".to_owned()))?;

    let enc_key = get_encryption_key(&state);
    let record = dns::create_record(
        &state.db,
        id,
        req,
        dns_config,
        &state.http_client,
        enc_key.as_ref(), user.role == "admin")
    .await?;
    Ok(Json(record))
}

/// PUT /api/v1/domains/{id}/dns/records/{record_id} — update DNS record
pub async fn update_record(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, record_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateDnsRecordRequest>,
) -> Result<Json<dns::DnsUpdateResult>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS configuration not set".to_owned()))?;

    let enc_key = get_encryption_key(&state);
    let record = dns::update_record(
        &state.db,
        id,
        record_id,
        req,
        dns_config,
        &state.http_client,
        enc_key.as_ref(),
        user.role == "admin",
    )
    .await?;
    Ok(Json(record))
}

/// DELETE /api/v1/domains/{id}/dns/records/{record_id} — delete DNS record
pub async fn delete_record(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path((id, record_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<serde_json::Value>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS configuration not set".to_owned()))?;

    let enc_key = get_encryption_key(&state);
    let result = dns::delete_record(
        &state.db,
        id,
        record_id,
        dns_config,
        &state.http_client,
        enc_key.as_ref(),
        user.role == "admin",
    )
    .await?;
    Ok(Json(serde_json::to_value(result).unwrap_or_default()))
}

// ── Server Infrastructure DNS (admin-only) ───────────────────────────────

/// GET /api/v1/admin/dns/server — list infrastructure DNS records
pub async fn list_server_records(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<DnsRecord>>, AppError> {
    let records = dns::list_server_records(&state.db).await?;
    Ok(Json(records))
}

/// GET /api/v1/admin/dns/server/hostname — get server hostname
pub async fn get_server_hostname(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS configuration not set".to_owned()))?;

    let hostname = dns::get_server_hostname(&state.db, dns_config).await?;
    Ok(Json(serde_json::json!({ "hostname": hostname })))
}

/// POST /api/v1/admin/dns/server/records — create infrastructure DNS record
pub async fn create_server_record(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateDnsRecordRequest>,
) -> Result<Json<DnsRecord>, AppError> {
    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS configuration not set".to_owned()))?;

    let record = dns::create_server_record(&state.db, req, dns_config, &state.http_client).await?;
    Ok(Json(record))
}

/// PUT /api/v1/admin/dns/server/records/{record_id} — update infrastructure DNS record
pub async fn update_server_record(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(record_id): Path<Uuid>,
    Json(req): Json<UpdateDnsRecordRequest>,
) -> Result<Json<DnsRecord>, AppError> {
    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS configuration not set".to_owned()))?;

    let record =
        dns::update_server_record(&state.db, record_id, req, dns_config, &state.http_client)
            .await?;
    Ok(Json(record))
}

/// DELETE /api/v1/admin/dns/server/records/{record_id} — delete infrastructure DNS record
pub async fn delete_server_record(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(record_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    let dns_config = state
        .config
        .dns
        .as_ref()
        .ok_or_else(|| AppError::Internal("DNS configuration not set".to_owned()))?;

    dns::delete_server_record(&state.db, record_id, dns_config, &state.http_client).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}
