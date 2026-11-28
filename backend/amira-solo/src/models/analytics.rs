//! Domain web traffic analytics model types.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Daily analytics point for a single domain (charts, MCP).
#[derive(Debug, Clone, Serialize)]
pub struct DomainDailyStats {
    pub stat_date: NaiveDate,
    /// Exact unique visitors of that UTC day (bots excluded); `None` for
    /// days counted before analytics v2 (their numbers were wrong).
    pub unique_visitors: Option<i32>,
    pub pageviews: Option<i32>,
    pub total_requests: i32,
    pub bot_requests: i32,
    pub total_bandwidth: i64,
    pub requests_2xx: i32,
    pub requests_3xx: i32,
    pub requests_4xx: i32,
    pub requests_5xx: i32,
    pub avg_response_ms: Option<f64>,
    pub p95_response_ms: Option<f64>,
}

/// Hourly analytics point for a single domain.
#[derive(Debug, Clone, Serialize)]
pub struct DomainHourlyStats {
    pub stat_hour: DateTime<Utc>,
    /// `None` for hours counted before analytics v2.
    pub unique_visitors: Option<i32>,
    pub pageviews: Option<i32>,
    pub total_requests: i32,
    pub bot_requests: i32,
    pub total_bandwidth: i64,
    pub requests_2xx: i32,
    pub requests_3xx: i32,
    pub requests_4xx: i32,
    pub requests_5xx: i32,
    pub avg_response_ms: Option<f64>,
    pub p95_response_ms: Option<f64>,
}

// ---------------------------------------------------------------------------
// v2: GET /api/v1/domains/{id}/analytics?range=…
// ---------------------------------------------------------------------------

/// One entry of a top list.
#[derive(Debug, Clone, Serialize)]
pub struct KeyCount {
    pub key: String,
    pub count: i64,
}

/// Totals of a period.
#[derive(Debug, Clone, Serialize, Default)]
pub struct AnalyticsSummary {
    /// 24h: distinct visitors of the window; longer ranges: unique visitors
    /// per day, added up.
    pub visitors: i64,
    pub pageviews: i64,
    pub requests: i64,
    pub bot_requests: i64,
    pub bandwidth_bytes: i64,
    pub avg_response_ms: Option<f64>,
    pub p95_response_ms: Option<f64>,
    /// Share of requests answered with a server error (5xx), 0..1.
    pub error_rate: f64,
}

/// The same-length period before, for the % change. Visitors and page
/// views are `None` when that period starts before visitor counting began
/// (`visitors_since`): there is nothing fair to compare with.
#[derive(Debug, Clone, Serialize, Default)]
pub struct PreviousPeriod {
    pub visitors: Option<i64>,
    pub pageviews: Option<i64>,
    pub avg_response_ms: Option<f64>,
    pub error_rate: f64,
}

/// One chart point (an hour for 24h, a day otherwise).
#[derive(Debug, Clone, Serialize)]
pub struct SeriesPoint {
    pub t: String,
    /// `None` = no data (before visitor counting began).
    pub visitors: Option<i64>,
    pub pageviews: Option<i64>,
    pub requests: i64,
    pub bot_requests: i64,
    /// Server errors (5xx).
    pub errors: i64,
    pub avg_response_ms: Option<f64>,
}

/// Requests by status class.
#[derive(Debug, Clone, Serialize, Default)]
pub struct StatusSplit {
    #[serde(rename = "2xx")]
    pub s2xx: i64,
    #[serde(rename = "3xx")]
    pub s3xx: i64,
    #[serde(rename = "4xx")]
    pub s4xx: i64,
    #[serde(rename = "5xx")]
    pub s5xx: i64,
}

/// Analytics of one site over a range.
#[derive(Debug, Clone, Serialize)]
pub struct DomainAnalytics {
    pub domain_id: Uuid,
    pub domain: String,
    pub range: String,
    pub summary: AnalyticsSummary,
    pub previous: PreviousPeriod,
    pub series: Vec<SeriesPoint>,
    pub top_pages: Vec<KeyCount>,
    /// Visits by external referrer host; `(direct)` = no referrer.
    pub referrers: Vec<KeyCount>,
    pub browsers: Vec<KeyCount>,
    pub os: Vec<KeyCount>,
    pub devices: Vec<KeyCount>,
    /// Page views by visitor country: ISO alpha-2 code, or "(unknown)".
    pub countries: Vec<KeyCount>,
    pub status: StatusSplit,
    /// When the newest data in the range was aggregated.
    pub updated_at: Option<DateTime<Utc>>,
    /// First day (24h range: first hour, RFC 3339) with v2 visitor counts
    /// for this site; `None` before the first counted visit.
    pub visitors_since: Option<String>,
    /// First and last day of the period (UTC days).
    pub from: String,
    pub to: String,
    /// "hour" or "day": the chart's points.
    pub granularity: &'static str,
    /// How a custom range was adjusted to the data that is kept.
    pub notes: Vec<String>,
}

/// One site in the analytics overview.
#[derive(Debug, Clone, Serialize)]
pub struct SiteOverview {
    pub domain_id: Uuid,
    pub domain: String,
    pub visitors: i64,
    pub pageviews: i64,
    pub requests: i64,
    pub bot_requests: i64,
    pub bandwidth_bytes: i64,
    /// Visitors compared with the previous period, in percent (`None` when
    /// the previous period had none).
    pub change_pct: Option<f64>,
    pub avg_response_ms: Option<f64>,
    pub error_rate: f64,
    /// Share of requests made by bots, 0..1.
    pub bot_share: f64,
}

/// Server totals of the analytics overview.
#[derive(Debug, Clone, Serialize, Default)]
pub struct OverviewTotals {
    pub visitors: i64,
    pub pageviews: i64,
    pub requests: i64,
    pub bot_requests: i64,
    pub bandwidth_bytes: i64,
    pub avg_response_ms: Option<f64>,
    pub error_rate: f64,
    pub bot_share: f64,
    pub previous: PreviousPeriod,
    pub change_pct: Option<f64>,
}

/// GET /api/v1/admin/analytics/overview
#[derive(Debug, Clone, Serialize)]
pub struct AnalyticsOverview {
    pub range: String,
    /// First day with v2 visitor counts on this server (`None`: none yet).
    pub visitors_since: Option<NaiveDate>,
    pub totals: OverviewTotals,
    pub sites: Vec<SiteOverview>,
    /// First and last day of the period (UTC days).
    pub from: String,
    pub to: String,
    /// How a custom range was adjusted to the data that is kept.
    pub notes: Vec<String>,
}

/// Aggregated summary for a period (today, 7d, 30d).
#[derive(Debug, Clone, Serialize, Default, sqlx::FromRow)]
pub struct PeriodSummary {
    pub unique_visitors: i64,
    pub total_requests: i64,
    pub total_bandwidth: i64,
    pub requests_2xx: i64,
    pub requests_3xx: i64,
    pub requests_4xx: i64,
    pub requests_5xx: i64,
}

/// Server-wide analytics overview (admin).
#[derive(Debug, Clone, Serialize)]
pub struct ServerAnalyticsOverview {
    pub today: PeriodSummary,
    pub last_7d: PeriodSummary,
    pub last_30d: PeriodSummary,
    pub top_domains: Vec<DomainTrafficEntry>,
}

/// A single domain's traffic summary (used in top domains list).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct DomainTrafficEntry {
    pub domain_id: Uuid,
    pub domain: String,
    pub total_requests: i64,
    pub total_bandwidth: i64,
    pub unique_visitors: i64,
}

/// Per-account analytics summary (admin).
#[derive(Debug, Clone, Serialize)]
pub struct AccountAnalyticsSummary {
    pub account_id: Uuid,
    pub username: String,
    pub total_requests: i64,
    pub total_bandwidth: i64,
    pub unique_visitors: i64,
    pub domains: Vec<DomainTrafficEntry>,
}

/// Query parameters for analytics endpoints.
#[derive(Debug, Deserialize)]
pub struct AnalyticsQuery {
    /// v2 endpoint: "24h", "7d" (default), "30d", "90d". The daily-rows
    /// endpoint also takes "today". "custom" with `from`/`to`.
    pub range: Option<String>,
    /// Custom range: first and last day (YYYY-MM-DD, UTC days, inclusive).
    pub from: Option<String>,
    pub to: Option<String>,
}
