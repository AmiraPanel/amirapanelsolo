//! Admin-only email management endpoints — mail queue, delivery logs, Rspamd,
//! DKIM overview, relayers, sent summary, statistics, domain/country filters,
//! greylisting, mailbox permissions, and troubleshooter.

use axum::extract::{Path, Query, State};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::services::{
    mail_country_filter, mail_domain_filter, mail_greylisting, mail_logs, mail_permissions,
    mail_queue, mail_relayers, mail_sent_summary, mail_stats, mail_troubleshooter, rspamd,
};
use crate::state::AppState;

/// Build the `/admin/email` router tree.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // Queue
        .route("/queue", get(list_queue))
        .route("/queue/flush", post(flush_queue))
        .route("/queue/{queue_id}", delete(delete_queue_entry))
        .route("/queue/purge", post(purge_queue))
        // Logs
        .route("/logs", get(search_logs))
        // Spam
        .route("/spam/stats", get(rspamd_stats))
        .route("/spam/greylisting", get(greylisting_status))
        // DKIM
        .route("/dkim", get(list_dkim))
        // Relayers
        .route("/relayers", get(list_relayers))
        // Sent Summary
        .route("/sent-summary", get(sent_summary))
        // Statistics
        .route("/stats", get(mail_statistics))
        // Domain Filters
        .route(
            "/filters/domains",
            get(list_domain_filters).post(create_domain_filter),
        )
        .route("/filters/domains/{id}", delete(delete_domain_filter))
        // Country Filters
        .route(
            "/filters/countries",
            get(list_country_filters).post(create_country_filter),
        )
        .route("/filters/countries/codes", get(country_codes))
        .route("/filters/countries/{id}", delete(delete_country_filter))
        // Greylisting
        .route(
            "/greylisting/config",
            get(get_greylist_config).put(update_greylist_config),
        )
        .route(
            "/greylisting/whitelist",
            get(list_greylist_whitelist).post(add_greylist_whitelist),
        )
        .route(
            "/greylisting/whitelist/{id}",
            delete(remove_greylist_whitelist),
        )
        // Mailbox Permissions
        .route("/mailbox/permissions/scan", post(scan_permissions))
        .route("/mailbox/permissions/repair", post(repair_permissions))
        // Troubleshooter
        .route("/troubleshoot", post(troubleshoot))
}

// ── Queue handlers ──────────────────────────────────────────────────

async fn list_queue(_admin: RequireAdmin) -> Result<Json<Vec<mail_queue::QueueEntry>>, AppError> {
    let entries = mail_queue::list_queue().await?;
    Ok(Json(entries))
}

async fn flush_queue(_admin: RequireAdmin) -> Result<Json<serde_json::Value>, AppError> {
    mail_queue::flush_queue().await?;
    Ok(Json(serde_json::json!({"flushed": true})))
}

async fn delete_queue_entry(
    _admin: RequireAdmin,
    axum::extract::Path(queue_id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    mail_queue::delete_entry(&queue_id).await?;
    Ok(Json(serde_json::json!({"deleted": true})))
}

async fn purge_queue(_admin: RequireAdmin) -> Result<Json<serde_json::Value>, AppError> {
    mail_queue::purge_queue().await?;
    Ok(Json(serde_json::json!({"purged": true})))
}

// ── Log handlers ────────────────────────────────────────────────────

async fn search_logs(
    _admin: RequireAdmin,
    Query(query): Query<mail_logs::LogQuery>,
) -> Result<Json<mail_logs::LogSearchResponse>, AppError> {
    Ok(Json(mail_logs::search_response(&query).await?))
}

// ── Rspamd handlers ────────────────────────────────────────────────

async fn rspamd_stats(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<rspamd::RspamdStats>, AppError> {
    let stats = rspamd::get_stats(&state.http_client).await?;
    Ok(Json(stats))
}

async fn greylisting_status(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let status = rspamd::get_greylisting(&state.http_client).await?;
    Ok(Json(status))
}

// ── DKIM handler ────────────────────────────────────────────────────

/// List DKIM status for all domains in the panel.
async fn list_dkim(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<serde_json::Value>>, AppError> {
    // Get all domains
    let domains = crate::services::domains::list_all_domains(&state.db).await?;

    let mut results = Vec::new();
    for domain in &domains {
        let dkim = crate::services::email::get_dkim(&state.db, domain.id).await?;
        results.push(match dkim {
            Some(key) => serde_json::json!({
                "domain_id": domain.id,
                "domain": domain.domain,
                "has_dkim": true,
                "selector": key.selector,
                "public_key": key.public_key,
                "dns_record": key.dns_record,
                "created_at": key.created_at,
            }),
            None => serde_json::json!({
                "domain_id": domain.id,
                "domain": domain.domain,
                "has_dkim": false,
            }),
        });
    }

    Ok(Json(results))
}

// ── Relayer handlers ──────────────────────────────────────────────

async fn list_relayers(
    _admin: RequireAdmin,
    Query(query): Query<mail_relayers::RelayerQuery>,
) -> Result<Json<Vec<mail_relayers::RelayerEntry>>, AppError> {
    let entries = mail_relayers::list_relayers(&query).await?;
    Ok(Json(entries))
}

// ── Sent Summary handlers ─────────────────────────────────────────

async fn sent_summary(
    _admin: RequireAdmin,
    Query(query): Query<mail_sent_summary::SentSummaryQuery>,
) -> Result<Json<Vec<mail_sent_summary::SentSummary>>, AppError> {
    let entries = mail_sent_summary::get_sent_summary(&query).await?;
    Ok(Json(entries))
}

// ── Statistics handlers ───────────────────────────────────────────

async fn mail_statistics(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<mail_stats::StatsQuery>,
) -> Result<Json<mail_stats::MailStatistics>, AppError> {
    let stats = mail_stats::get_statistics(&query, &state.http_client).await?;
    Ok(Json(stats))
}

// ── Domain Filter handlers ────────────────────────────────────────

async fn list_domain_filters(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<mail_domain_filter::DomainFilter>>, AppError> {
    let filters = mail_domain_filter::list_filters(&state.db).await?;
    Ok(Json(filters))
}

async fn create_domain_filter(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(input): Json<mail_domain_filter::CreateDomainFilter>,
) -> Result<Json<mail_domain_filter::DomainFilter>, AppError> {
    let filter = mail_domain_filter::create_filter(&state.db, &input).await?;
    Ok(Json(filter))
}

async fn delete_domain_filter(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    mail_domain_filter::delete_filter(&state.db, id).await?;
    Ok(Json(serde_json::json!({"deleted": true})))
}

// ── Country Filter handlers ───────────────────────────────────────

async fn list_country_filters(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<mail_country_filter::CountryFilter>>, AppError> {
    let filters = mail_country_filter::list_filters(&state.db).await?;
    Ok(Json(filters))
}

async fn create_country_filter(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(input): Json<mail_country_filter::CreateCountryFilter>,
) -> Result<Json<mail_country_filter::CountryFilter>, AppError> {
    let filter = mail_country_filter::create_filter(&state.db, &input).await?;
    Ok(Json(filter))
}

async fn delete_country_filter(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    mail_country_filter::delete_filter(&state.db, id).await?;
    Ok(Json(serde_json::json!({"deleted": true})))
}

async fn country_codes(
    _admin: RequireAdmin,
) -> Result<Json<Vec<mail_country_filter::CountryCode>>, AppError> {
    Ok(Json(mail_country_filter::get_country_codes()))
}

// ── Greylisting handlers ──────────────────────────────────────────

async fn get_greylist_config(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<mail_greylisting::GreylistConfig>, AppError> {
    let config = mail_greylisting::get_config(&state.db).await?;
    Ok(Json(config))
}

async fn update_greylist_config(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(input): Json<mail_greylisting::UpdateGreylistConfig>,
) -> Result<Json<mail_greylisting::GreylistConfig>, AppError> {
    let config = mail_greylisting::update_config(&state.db, &input).await?;
    Ok(Json(config))
}

async fn list_greylist_whitelist(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<mail_greylisting::WhitelistEntry>>, AppError> {
    let entries = mail_greylisting::list_whitelist(&state.db).await?;
    Ok(Json(entries))
}

async fn add_greylist_whitelist(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(input): Json<mail_greylisting::AddWhitelistEntry>,
) -> Result<Json<mail_greylisting::WhitelistEntry>, AppError> {
    let entry = mail_greylisting::add_whitelist(&state.db, &input).await?;
    Ok(Json(entry))
}

async fn remove_greylist_whitelist(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, AppError> {
    mail_greylisting::remove_whitelist(&state.db, id).await?;
    Ok(Json(serde_json::json!({"deleted": true})))
}

// ── Mailbox Permission handlers ───────────────────────────────────

async fn scan_permissions(
    _admin: RequireAdmin,
) -> Result<Json<mail_permissions::PermissionScanResult>, AppError> {
    let result = mail_permissions::scan_permissions().await?;
    Ok(Json(result))
}

async fn repair_permissions(
    _admin: RequireAdmin,
) -> Result<Json<mail_permissions::RepairResult>, AppError> {
    let result = mail_permissions::repair_permissions().await?;
    Ok(Json(result))
}

// ── Troubleshooter handlers ───────────────────────────────────────

async fn troubleshoot(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(input): Json<mail_troubleshooter::TroubleshootRequest>,
) -> Result<Json<mail_troubleshooter::TroubleshootResult>, AppError> {
    let result = mail_troubleshooter::troubleshoot(&state.db, &input).await?;
    Ok(Json(result))
}
