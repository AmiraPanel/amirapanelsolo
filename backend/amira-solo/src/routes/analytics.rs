//! Web traffic analytics route handlers.
//!
//! Admin routes: server-wide overview, per-account breakdown.
//! User routes: per-domain analytics summary, daily/hourly data, GoAccess report.

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use crate::error::AppError;
use crate::middleware::auth::RequireAdmin;
use crate::models::analytics::{
    AccountAnalyticsSummary, AnalyticsOverview, AnalyticsQuery, DomainAnalytics,
    DomainDailyStats, DomainHourlyStats, ServerAnalyticsOverview,
};
use crate::models::AuthUser;
use crate::services::analytics_live::{self, LiveMessage};
use crate::services::{analytics, analytics_export, audit, domains};
use crate::state::AppState;

/// The range of a request: a preset or a custom from–to, clamped.
fn range_of(query: &AnalyticsQuery) -> Result<(analytics::Range, Vec<String>), AppError> {
    analytics::Range::from_query(
        query.range.as_deref(),
        query.from.as_deref(),
        query.to.as_deref(),
        chrono::Utc::now().date_naive(),
    )
}

/// A CSV download.
fn csv_response(file_name: &str, body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{file_name}\"")),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        body,
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Admin routes
// ---------------------------------------------------------------------------

/// Build admin analytics routes: /api/v1/admin/analytics/...
pub fn admin_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(admin_overview))
        .route("/accounts", get(admin_by_account))
        .route("/overview", get(admin_sites_overview))
        .route("/overview/export.csv", get(admin_sites_overview_csv))
        .route("/live/stream", get(live_stream))
        .route("/live/recent", get(live_recent))
        .route("/live/reveal", post(live_reveal))
}

/// GET /api/v1/admin/analytics/overview?range=24h|7d|30d|90d — every site
/// with visitors, page views, change, response time, error rate, bot share.
async fn admin_sites_overview(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<AnalyticsQuery>,
) -> Result<Json<AnalyticsOverview>, AppError> {
    let (range, notes) = range_of(&query)?;
    let mut o = analytics::get_analytics_overview(&state.db, range, None).await?;
    o.notes = notes;
    Ok(Json(o))
}

/// GET /api/v1/admin/analytics/overview/export.csv?… — the same as CSV.
async fn admin_sites_overview_csv(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<AnalyticsQuery>,
) -> Result<Response, AppError> {
    let (range, notes) = range_of(&query)?;
    let mut o = analytics::get_analytics_overview(&state.db, range, None).await?;
    o.notes = notes;
    let body = analytics_export::overview_csv("All sites", &o, chrono::Utc::now());
    Ok(csv_response(&analytics_export::file_name("all-sites", &o.from, &o.to), body))
}

// ---------------------------------------------------------------------------
// Live (owner): tail the access logs while someone watches
// ---------------------------------------------------------------------------

/// GET /api/v1/admin/analytics/live/stream — Server-Sent Events: `hello`
/// (server location, the last five minutes), then `events` (new requests,
/// addresses masked) and `stats` (requests/s). The first viewer starts the
/// log tailer; it stops shortly after the last one leaves. Nothing is
/// stored.
async fn live_stream(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, AppError> {
    let viewer = analytics_live::subscribe(state.db.clone());
    let server_ip = state.config.dns.as_ref().map(|d| d.server_ipv4.clone());
    let hello = analytics_live::hello(server_ip.as_deref());
    let first = Event::default()
        .event("hello")
        .data(serde_json::to_string(&hello).unwrap_or_else(|_| "{}".to_owned()));
    let stream = futures_util::stream::unfold((Some(first), viewer), |(first, mut viewer)| async move {
        if let Some(ev) = first {
            return Some((Ok(ev), (None, viewer)));
        }
        let ev = match viewer.rx.recv().await {
            Ok(msg) => match msg.as_ref() {
                LiveMessage::Events(list) => Event::default()
                    .event("events")
                    .data(serde_json::to_string(list).unwrap_or_else(|_| "[]".to_owned())),
                LiveMessage::Stats(s) => Event::default()
                    .event("stats")
                    .data(serde_json::to_string(s).unwrap_or_else(|_| "{}".to_owned())),
            },
            Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                Event::default().event("lagged").data(format!("{{\"missed\":{missed}}}"))
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
        };
        Some((Ok(ev), (None, viewer)))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping")))
}

#[derive(serde::Serialize)]
struct LiveRecent {
    events: Vec<Arc<analytics_live::LiveEvent>>,
    truncated: bool,
}

/// GET /api/v1/admin/analytics/live/recent — every request still held (the
/// last 15 minutes) for the replay.
async fn live_recent(_admin: RequireAdmin) -> Json<LiveRecent> {
    let (events, truncated) = analytics_live::recent();
    Json(LiveRecent { events, truncated })
}

#[derive(serde::Deserialize)]
struct RevealRequest {
    id: u64,
}

/// POST /api/v1/admin/analytics/live/reveal {id} — the full address of a
/// request still held. Audited (who, which site and request; the audit log
/// keeps the masked address only).
async fn live_reveal(
    RequireAdmin(user): RequireAdmin,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RevealRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ev = analytics_live::reveal_or_gone(req.id)?;
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok());
    audit::log_action(
        &state.db,
        Some(user.id),
        "analytics.live.reveal_ip",
        Some("domain"),
        Some(ev.domain_id),
        Some(analytics_live::reveal_audit_details(&ev)),
        crate::services::real_ip::client_ip_behind_proxy(&headers).as_deref(),
        ua,
    )
    .await;
    Ok(Json(serde_json::json!({ "id": ev.id, "ip": ev.ip })))
}

/// GET /api/v1/admin/analytics — server-wide analytics overview.
async fn admin_overview(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<ServerAnalyticsOverview>, AppError> {
    let overview = analytics::get_server_analytics_overview(&state.db).await?;
    Ok(Json(overview))
}

/// GET /api/v1/admin/analytics/accounts — per-account analytics breakdown.
async fn admin_by_account(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<AccountAnalyticsSummary>>, AppError> {
    let data = analytics::get_analytics_by_account(&state.db).await?;
    Ok(Json(data))
}

// ---------------------------------------------------------------------------
// User routes (per-domain)
// ---------------------------------------------------------------------------

/// GET /api/v1/domains/{id}/analytics?range=24h|7d|30d|90d — the site's
/// analytics (owner or admin).
pub async fn get_domain_analytics(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Query(query): Query<AnalyticsQuery>,
) -> Result<Json<DomainAnalytics>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let (range, notes) = range_of(&query)?;
    let mut data = analytics::get_domain_analytics(&state.db, id, &domain.domain, range).await?;
    data.notes = notes;
    Ok(Json(data))
}

/// GET /api/v1/domains/{id}/analytics/export.csv?range=… (or `from`/`to`)
/// — the site's analytics as CSV (UTF-8 with BOM, opens in Excel with Lao
/// intact). Same visibility as the analytics.
pub async fn get_domain_analytics_csv(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Query(query): Query<AnalyticsQuery>,
) -> Result<Response, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }
    let (range, notes) = range_of(&query)?;
    let mut data = analytics::get_domain_analytics(&state.db, id, &domain.domain, range).await?;
    data.notes = notes;
    let body = analytics_export::domain_report_csv(&domain.domain, &data, chrono::Utc::now());
    Ok(csv_response(&analytics_export::file_name(&domain.domain, &data.from, &data.to), body))
}

/// GET /api/v1/domains/{id}/analytics/daily — daily stats rows for chart.
pub async fn get_domain_daily(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Query(query): Query<AnalyticsQuery>,
) -> Result<Json<Vec<DomainDailyStats>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let days = match query.range.as_deref() {
        Some("7d") => 6,
        Some("today") => 0,
        Some("30d") | None => 29,
        Some("90d") => 89,
        Some(other) => {
            return Err(AppError::BadRequest(format!(
                "Invalid range '{}'. Valid values: today, 7d, 30d, 90d",
                other
            )));
        }
    };

    let rows = analytics::get_domain_daily_stats(&state.db, id, days).await?;
    Ok(Json(rows))
}

/// GET /api/v1/domains/{id}/analytics/hourly — today's hourly stats.
pub async fn get_domain_hourly(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<DomainHourlyStats>>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let rows = analytics::get_domain_hourly_stats(&state.db, id).await?;
    Ok(Json(rows))
}

/// GET /api/v1/domains/{id}/analytics/report — GoAccess HTML report.
pub async fn get_domain_goaccess_report(
    user: AuthUser,
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Html<String>, AppError> {
    let domain = domains::get_domain(&state.db, id).await?;
    if user.role != "admin" && domain.account_id != user.id {
        return Err(AppError::NotFound);
    }

    let system_username: Option<String> =
        sqlx::query_scalar("SELECT system_username FROM accounts WHERE id = $1")
            .bind(domain.account_id)
            .fetch_one(&state.db)
            .await?;

    let username = system_username
        .ok_or_else(|| AppError::Internal("Account has no system user".to_owned()))?;

    let html =
        analytics::generate_goaccess_report(&domain.domain, &username, &state.goaccess_semaphore)
            .await?;

    Ok(Html(html))
}
