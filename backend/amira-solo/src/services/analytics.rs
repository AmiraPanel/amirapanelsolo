//! Domain web traffic analytics service.
//!
//! Queries the rows `tasks::log_aggregator` writes into
//! `domain_analytics_daily` / `domain_analytics_hourly` /
//! `analytics_visitor_seen`, and generates on-demand GoAccess HTML reports.

use std::collections::HashMap;

use chrono::{DateTime, Duration, DurationRound, NaiveDate, Utc};
use sqlx::PgPool;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::analytics::{
    AccountAnalyticsSummary, AnalyticsOverview, AnalyticsSummary, DomainAnalytics,
    DomainDailyStats, DomainHourlyStats, DomainTrafficEntry, KeyCount, OverviewTotals,
    PeriodSummary, PreviousPeriod, SeriesPoint, ServerAnalyticsOverview, SiteOverview,
    StatusSplit,
};
use crate::services::analytics_classify::{self as ac, RT_BUCKETS};

// ---------------------------------------------------------------------------
// Ranges
// ---------------------------------------------------------------------------

/// Daily rows are kept this many days (`tasks::log_aggregator` cleanup).
pub const DAILY_RETENTION_DAYS: i64 = 400;

/// Hourly rows are kept this many days.
pub const HOURLY_RETENTION_DAYS: i64 = 14;

/// A custom range of at most this many days is shown by hour (when its
/// hours are still kept).
const HOURLY_MAX_DAYS: i64 = 2;

/// Key of the countries map for page views whose country is unknown
/// (private or unlisted address, no GeoIP database).
pub const UNKNOWN_COUNTRY: &str = "(unknown)";

/// A from–to range of UTC days (inclusive), already clamped to the data
/// that is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustomRange {
    pub from: NaiveDate,
    pub to: NaiveDate,
    /// Shown by hour: at most two days, all within the hourly retention.
    pub hourly: bool,
}

impl CustomRange {
    /// Number of days in the range.
    pub fn days(&self) -> i64 {
        (self.to - self.from).num_days() + 1
    }
}

fn parse_day(s: &str, what: &str) -> Result<NaiveDate, AppError> {
    NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").map_err(|_| {
        AppError::BadRequest(format!("Invalid {what} date '{s}'. Use YYYY-MM-DD."))
    })
}

fn long_day(d: NaiveDate) -> String {
    d.format("%b %-d, %Y").to_string()
}

/// Clamp a chosen from–to range to the days that are kept (daily rows 400
/// days, hourly rows 14 days, nothing after today). Returns the range and a
/// plain-language note for every adjustment, for the page to show.
pub fn clamp_custom(
    from: NaiveDate,
    to: NaiveDate,
    today: NaiveDate,
) -> Result<(CustomRange, Vec<String>), AppError> {
    if from > to {
        return Err(AppError::BadRequest("The start date is after the end date.".to_owned()));
    }
    if from > today {
        return Err(AppError::BadRequest(
            "The range is in the future: there is no data yet.".to_owned(),
        ));
    }
    let earliest = today - Duration::days(DAILY_RETENTION_DAYS - 1);
    if to < earliest {
        return Err(AppError::BadRequest(format!(
            "Daily numbers are kept for {DAILY_RETENTION_DAYS} days: the oldest day with data is {}.",
            long_day(earliest)
        )));
    }
    let mut notes = Vec::new();
    let mut r = CustomRange { from, to, hourly: false };
    if r.from < earliest {
        notes.push(format!(
            "Daily numbers are kept for {DAILY_RETENTION_DAYS} days, so the range starts on {} instead of {}.",
            long_day(earliest),
            long_day(r.from)
        ));
        r.from = earliest;
    }
    if r.to > today {
        notes.push(format!("The range ends today ({}): later days have no data yet.", long_day(today)));
        r.to = today;
    }
    if r.days() <= HOURLY_MAX_DAYS {
        let hourly_earliest = today - Duration::days(HOURLY_RETENTION_DAYS - 1);
        if r.from >= hourly_earliest {
            r.hourly = true;
        } else {
            notes.push(format!(
                "Hour-by-hour numbers are kept for {HOURLY_RETENTION_DAYS} days, so this range is shown by day."
            ));
        }
    }
    Ok((r, notes))
}

/// A range of the v2 endpoints: the last 24 hours (hourly rows), the last
/// N UTC days including today (daily rows), or chosen days (daily rows, or
/// hourly rows for one or two recent days).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Hours24,
    Days(i64),
    Custom(CustomRange),
}

impl Range {
    /// `24h`, `7d`, `30d`, `90d` (`today` means `24h`).
    pub fn parse(s: Option<&str>) -> Result<Self, AppError> {
        match s.unwrap_or("7d") {
            "24h" | "today" => Ok(Range::Hours24),
            "7d" => Ok(Range::Days(7)),
            "30d" => Ok(Range::Days(30)),
            "90d" => Ok(Range::Days(90)),
            other => Err(AppError::BadRequest(format!(
                "Invalid range '{other}'. Valid values: 24h, 7d, 30d, 90d, custom (with from and to)"
            ))),
        }
    }

    /// A preset (`range`) or, when `from`/`to` are given (or
    /// `range=custom`), a custom range clamped with [`clamp_custom`].
    /// Returns the range and the notes about clamping.
    pub fn from_query(
        range: Option<&str>,
        from: Option<&str>,
        to: Option<&str>,
        today: NaiveDate,
    ) -> Result<(Self, Vec<String>), AppError> {
        let from = from.map(str::trim).filter(|s| !s.is_empty());
        let to = to.map(str::trim).filter(|s| !s.is_empty());
        if from.is_none() && to.is_none() && range != Some("custom") {
            return Ok((Self::parse(range)?, Vec::new()));
        }
        let (Some(from), Some(to)) = (from, to) else {
            return Err(AppError::BadRequest(
                "A custom range needs both from and to (YYYY-MM-DD).".to_owned(),
            ));
        };
        let (custom, notes) = clamp_custom(parse_day(from, "start")?, parse_day(to, "end")?, today)?;
        Ok((Self::Custom(custom), notes))
    }

    pub fn label(self) -> String {
        match self {
            Range::Hours24 => "24h".to_owned(),
            Range::Days(n) => format!("{n}d"),
            Range::Custom(_) => "custom".to_owned(),
        }
    }

    /// Whether the chart is by hour.
    pub fn hourly(self) -> bool {
        match self {
            Range::Hours24 => true,
            Range::Days(_) => false,
            Range::Custom(c) => c.hourly,
        }
    }

    /// Like [`Range::windows`], but a custom range always by whole days
    /// (daily rows: totals, visitors, the previous period).
    fn day_windows(self, now: DateTime<Utc>) -> (Window, Window) {
        match self {
            Range::Custom(c) => {
                let start = midnight(c.from);
                (
                    Window { start, end: midnight(c.to + Duration::days(1)) },
                    Window { start: midnight(c.from - Duration::days(c.days())), end: start },
                )
            }
            _ => self.windows(now),
        }
    }

    /// `[start, end)` of this period and of the one before, as instants
    /// (for days: UTC midnights; a custom range by hour ends at the current
    /// hour).
    fn windows(self, now: DateTime<Utc>) -> (Window, Window) {
        match self {
            Range::Custom(c) => {
                let (cur, prev) = self.day_windows(now);
                if !c.hourly {
                    return (cur, prev);
                }
                let next_hour = now.duration_trunc(Duration::hours(1)).unwrap_or(now) + Duration::hours(1);
                (Window { start: cur.start, end: cur.end.min(next_hour) }, prev)
            }
            Range::Hours24 => {
                let end = now
                    .duration_trunc(Duration::hours(1))
                    .unwrap_or(now)
                    + Duration::hours(1);
                let start = end - Duration::hours(24);
                (
                    Window { start, end },
                    Window { start: start - Duration::hours(24), end: start },
                )
            }
            Range::Days(n) => {
                let today = now.date_naive();
                let first = today - Duration::days(n - 1);
                let end = midnight(today + Duration::days(1));
                let start = midnight(first);
                (
                    Window { start, end },
                    Window { start: midnight(first - Duration::days(n)), end: start },
                )
            }
        }
    }
}

fn midnight(d: NaiveDate) -> DateTime<Utc> {
    d.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc()
}

#[derive(Debug, Clone, Copy)]
struct Window {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

impl Window {
    fn first_day(self) -> NaiveDate {
        self.start.date_naive()
    }
    /// Last day included.
    fn last_day(self) -> NaiveDate {
        (self.end - Duration::days(1)).date_naive()
    }
}

/// Percent change, `None` when there is nothing to compare with.
pub fn change_pct(now: i64, before: i64) -> Option<f64> {
    if before <= 0 {
        return None;
    }
    Some(((now - before) as f64 / before as f64 * 1000.0).round() / 10.0)
}

fn ratio(part: i64, whole: i64) -> f64 {
    if whole <= 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

fn avg_ms(sum: i64, count: i64) -> Option<f64> {
    (count > 0).then(|| (sum as f64 / count as f64 * 10.0).round() / 10.0)
}

fn round1(v: Option<f64>) -> Option<f64> {
    v.map(|x| (x * 10.0).round() / 10.0)
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

/// A daily or hourly row, normalised (`t` = the day's midnight or the hour).
#[derive(sqlx::FromRow)]
struct StatRow {
    t: DateTime<Utc>,
    /// Written by the v2 aggregator (v1 visitor counts are not shown).
    v2: bool,
    unique_visitors: i32,
    pageviews: i32,
    total_requests: i32,
    bot_requests: i32,
    total_bandwidth: i64,
    requests_2xx: i32,
    requests_3xx: i32,
    requests_4xx: i32,
    requests_5xx: i32,
    rt_sum_ms: i64,
    rt_count: i32,
    rt_buckets: serde_json::Value,
    pages: serde_json::Value,
    referrers: serde_json::Value,
    browsers: serde_json::Value,
    os: serde_json::Value,
    devices: serde_json::Value,
    countries: serde_json::Value,
    updated_at: DateTime<Utc>,
}

const ROW_COLUMNS: &str = "v2, unique_visitors, pageviews, total_requests, bot_requests, \
    total_bandwidth, requests_2xx, requests_3xx, requests_4xx, requests_5xx, rt_sum_ms, \
    rt_count, rt_buckets, pages, referrers, browsers, os, devices, countries";

async fn daily_rows(db: &PgPool, domain_id: Uuid, w: Window) -> Result<Vec<StatRow>, AppError> {
    let sql = format!(
        "SELECT (stat_date::timestamp AT TIME ZONE 'UTC') AS t, {ROW_COLUMNS}, updated_at \
         FROM domain_analytics_daily \
         WHERE domain_id = $1 AND stat_date >= $2 AND stat_date <= $3 ORDER BY stat_date"
    );
    Ok(sqlx::query_as::<_, StatRow>(&sql)
        .bind(domain_id)
        .bind(w.first_day())
        .bind(w.last_day())
        .fetch_all(db)
        .await?)
}

async fn hourly_rows(db: &PgPool, domain_id: Uuid, w: Window) -> Result<Vec<StatRow>, AppError> {
    let sql = format!(
        "SELECT stat_hour AS t, {ROW_COLUMNS}, updated_at \
         FROM domain_analytics_hourly \
         WHERE domain_id = $1 AND stat_hour >= $2 AND stat_hour < $3 ORDER BY stat_hour"
    );
    Ok(sqlx::query_as::<_, StatRow>(&sql)
        .bind(domain_id)
        .bind(w.start)
        .bind(w.end)
        .fetch_all(db)
        .await?)
}

/// Distinct visitors per site over an hour window (hashes are kept 50 h).
async fn distinct_visitors(
    db: &PgPool,
    w: Window,
    domain_id: Option<Uuid>,
) -> Result<HashMap<Uuid, i64>, AppError> {
    let rows: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT domain_id, COUNT(DISTINCT visitor_hash)::BIGINT FROM analytics_visitor_seen \
         WHERE stat_hour >= $1 AND stat_hour < $2 AND ($3::uuid IS NULL OR domain_id = $3) \
         GROUP BY domain_id",
    )
    .bind(w.start)
    .bind(w.end)
    .bind(domain_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().collect())
}

fn top_list(rows: &[StatRow], f: fn(&StatRow) -> &serde_json::Value, n: usize) -> Vec<KeyCount> {
    let mut m: HashMap<String, i64> = HashMap::new();
    for r in rows {
        ac::add_json_map(&mut m, f(r));
    }
    ac::top_n(&m, n)
        .into_iter()
        .map(|(key, count)| KeyCount { key, count })
        .collect()
}

// ---------------------------------------------------------------------------
// Domain-level queries
// ---------------------------------------------------------------------------

/// Entries returned per top list.
const TOP_LIST: usize = 20;

/// First v2 day and first v2 hour of a site (`None`: no v2 row yet).
async fn visitors_since(
    db: &PgPool,
    domain_id: Uuid,
) -> Result<(Option<NaiveDate>, Option<DateTime<Utc>>), AppError> {
    let day: Option<NaiveDate> = sqlx::query_scalar(
        "SELECT MIN(stat_date) FROM domain_analytics_daily WHERE domain_id = $1 AND v2",
    )
    .bind(domain_id)
    .fetch_one(db)
    .await?;
    let hour: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT MIN(stat_hour) FROM domain_analytics_hourly WHERE domain_id = $1 AND v2",
    )
    .bind(domain_id)
    .fetch_one(db)
    .await?;
    Ok((day, hour))
}

/// Whether a window can be compared: visitor counting had begun by its
/// start (for days: the first v2 day is not after the window's first day).
fn comparable(range: Range, w: Window, day: Option<NaiveDate>, hour: Option<DateTime<Utc>>) -> bool {
    match range {
        Range::Hours24 => hour.is_some_and(|h| h <= w.start),
        Range::Days(_) | Range::Custom(_) => day.is_some_and(|d| d <= w.first_day()),
    }
}

/// Analytics of one site over `range` (GET /api/v1/domains/{id}/analytics).
///
/// Rows written before analytics v2 keep their requests, bandwidth and
/// status counts, but their visitors and page views are "no data" (`None`
/// in the series, left out of the totals).
pub async fn get_domain_analytics(
    db: &PgPool,
    domain_id: Uuid,
    domain: &str,
    range: Range,
) -> Result<DomainAnalytics, AppError> {
    let now = Utc::now();
    let (cur, prev) = range.windows(now);
    let (rows, prev_rows) = match range {
        Range::Hours24 => (hourly_rows(db, domain_id, cur).await?, hourly_rows(db, domain_id, prev).await?),
        // By hour for the chart; the previous period from the daily rows
        // (its hours may be gone).
        Range::Custom(c) if c.hourly => (hourly_rows(db, domain_id, cur).await?, daily_rows(db, domain_id, prev).await?),
        Range::Days(_) | Range::Custom(_) => (daily_rows(db, domain_id, cur).await?, daily_rows(db, domain_id, prev).await?),
    };
    let (since_day, since_hour) = visitors_since(db, domain_id).await?;
    // Start of visitor counting for this range's granularity.
    let since: Option<DateTime<Utc>> = if range.hourly() { since_hour } else { since_day.map(midnight) };

    let sum = |rs: &[StatRow], f: fn(&StatRow) -> i64| rs.iter().map(f).sum::<i64>();
    let sum_v2 = |rs: &[StatRow], f: fn(&StatRow) -> i64| rs.iter().filter(|r| r.v2).map(f).sum::<i64>();
    let requests = sum(&rows, |r| r.total_requests as i64);
    let s5xx = sum(&rows, |r| r.requests_5xx as i64);
    let mut buckets = [0i64; RT_BUCKETS];
    for r in &rows {
        ac::add_buckets(&mut buckets, &ac::buckets_from_json(&r.rt_buckets));
    }

    let prev_ok = comparable(range, prev, since_day, since_hour);
    let (visitors, prev_visitors) = match range {
        Range::Hours24 => (
            distinct_visitors(db, cur, Some(domain_id)).await?.get(&domain_id).copied().unwrap_or(0),
            distinct_visitors(db, prev, Some(domain_id)).await?.get(&domain_id).copied().unwrap_or(0),
        ),
        // Unique visitors per day, added up (like every range longer than
        // 24 hours), from the days' rows.
        Range::Custom(c) if c.hourly => {
            let days = daily_rows(db, domain_id, range.day_windows(now).0).await?;
            (sum_v2(&days, |r| r.unique_visitors as i64), sum_v2(&prev_rows, |r| r.unique_visitors as i64))
        }
        Range::Days(_) | Range::Custom(_) => (
            sum_v2(&rows, |r| r.unique_visitors as i64),
            sum_v2(&prev_rows, |r| r.unique_visitors as i64),
        ),
    };

    let summary = AnalyticsSummary {
        visitors,
        pageviews: sum_v2(&rows, |r| r.pageviews as i64),
        requests,
        bot_requests: sum(&rows, |r| r.bot_requests as i64),
        bandwidth_bytes: sum(&rows, |r| r.total_bandwidth),
        avg_response_ms: avg_ms(sum(&rows, |r| r.rt_sum_ms), sum(&rows, |r| r.rt_count as i64)),
        p95_response_ms: round1(ac::p95_from_buckets(&buckets)),
        error_rate: ratio(s5xx, requests),
    };
    let previous = PreviousPeriod {
        visitors: prev_ok.then_some(prev_visitors),
        pageviews: prev_ok.then(|| sum_v2(&prev_rows, |r| r.pageviews as i64)),
        avg_response_ms: avg_ms(
            sum(&prev_rows, |r| r.rt_sum_ms),
            sum(&prev_rows, |r| r.rt_count as i64),
        ),
        error_rate: ratio(
            sum(&prev_rows, |r| r.requests_5xx as i64),
            sum(&prev_rows, |r| r.total_requests as i64),
        ),
    };

    // One point per hour/day of the range. Before visitor counting began
    // (or on a v1 row) visitors/page views are None ("no data"); after it,
    // an hour/day without a row is 0.
    let by_t: HashMap<DateTime<Utc>, &StatRow> = rows.iter().map(|r| (r.t, r)).collect();
    let counted = |t: DateTime<Utc>| since.is_some_and(|s| t >= s);
    let mut series = Vec::new();
    let (step, label): (Duration, fn(DateTime<Utc>) -> String) = if range.hourly() {
        (Duration::hours(1), |t| t.format("%Y-%m-%dT%H:00:00Z").to_string())
    } else {
        (Duration::days(1), |t| t.format("%Y-%m-%d").to_string())
    };
    let mut t = cur.start;
    while t < cur.end {
        let p = match by_t.get(&t) {
            Some(r) => {
                let v2 = r.v2 && counted(t);
                SeriesPoint {
                    t: label(t),
                    visitors: v2.then_some(r.unique_visitors as i64),
                    pageviews: v2.then_some(r.pageviews as i64),
                    requests: r.total_requests as i64,
                    bot_requests: r.bot_requests as i64,
                    errors: r.requests_5xx as i64,
                    avg_response_ms: avg_ms(r.rt_sum_ms, r.rt_count as i64),
                }
            }
            None => SeriesPoint {
                t: label(t),
                visitors: counted(t).then_some(0),
                pageviews: counted(t).then_some(0),
                requests: 0,
                bot_requests: 0,
                errors: 0,
                avg_response_ms: None,
            },
        };
        series.push(p);
        t += step;
    }

    let visitors_since = if range.hourly() {
        since_hour.map(|h| h.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    } else {
        since_day.map(|d| d.to_string())
    };

    Ok(DomainAnalytics {
        domain_id,
        domain: domain.to_owned(),
        range: range.label(),
        summary,
        previous,
        series,
        top_pages: top_list(&rows, |r| &r.pages, TOP_LIST),
        referrers: top_list(&rows, |r| &r.referrers, TOP_LIST),
        browsers: top_list(&rows, |r| &r.browsers, TOP_LIST),
        os: top_list(&rows, |r| &r.os, TOP_LIST),
        devices: top_list(&rows, |r| &r.devices, TOP_LIST),
        countries: top_list(&rows, |r| &r.countries, 30),
        status: StatusSplit {
            s2xx: sum(&rows, |r| r.requests_2xx as i64),
            s3xx: sum(&rows, |r| r.requests_3xx as i64),
            s4xx: sum(&rows, |r| r.requests_4xx as i64),
            s5xx,
        },
        updated_at: rows.iter().map(|r| r.updated_at).max(),
        visitors_since,
        from: cur.first_day().to_string(),
        to: last_day_of(cur).to_string(),
        granularity: if range.hourly() { "hour" } else { "day" },
        notes: Vec::new(),
    })
}

/// The last UTC day a window touches (its end is exclusive; a window by
/// hour can end inside a day).
fn last_day_of(w: Window) -> NaiveDate {
    (w.end - Duration::seconds(1)).date_naive()
}

/// Daily points of the last `days` + 1 UTC days (`days` = 0: today).
pub async fn get_domain_daily_stats(
    db: &PgPool,
    domain_id: Uuid,
    days: i32,
) -> Result<Vec<DomainDailyStats>, AppError> {
    let today = Utc::now().date_naive();
    let w = Window {
        start: midnight(today - Duration::days(days as i64)),
        end: midnight(today + Duration::days(1)),
    };
    let rows = daily_rows(db, domain_id, w).await?;
    Ok(rows
        .into_iter()
        .map(|r| DomainDailyStats {
            stat_date: r.t.date_naive(),
            unique_visitors: r.v2.then_some(r.unique_visitors),
            pageviews: r.v2.then_some(r.pageviews),
            total_requests: r.total_requests,
            bot_requests: r.bot_requests,
            total_bandwidth: r.total_bandwidth,
            requests_2xx: r.requests_2xx,
            requests_3xx: r.requests_3xx,
            requests_4xx: r.requests_4xx,
            requests_5xx: r.requests_5xx,
            avg_response_ms: avg_ms(r.rt_sum_ms, r.rt_count as i64),
            p95_response_ms: round1(ac::p95_from_buckets(&ac::buckets_from_json(&r.rt_buckets))),
        })
        .collect())
}

/// Today's (UTC) hourly points.
pub async fn get_domain_hourly_stats(
    db: &PgPool,
    domain_id: Uuid,
) -> Result<Vec<DomainHourlyStats>, AppError> {
    let today = Utc::now().date_naive();
    let w = Window {
        start: midnight(today),
        end: midnight(today + Duration::days(1)),
    };
    let rows = hourly_rows(db, domain_id, w).await?;
    Ok(rows
        .into_iter()
        .map(|r| DomainHourlyStats {
            stat_hour: r.t,
            unique_visitors: r.v2.then_some(r.unique_visitors),
            pageviews: r.v2.then_some(r.pageviews),
            total_requests: r.total_requests,
            bot_requests: r.bot_requests,
            total_bandwidth: r.total_bandwidth,
            requests_2xx: r.requests_2xx,
            requests_3xx: r.requests_3xx,
            requests_4xx: r.requests_4xx,
            requests_5xx: r.requests_5xx,
            avg_response_ms: avg_ms(r.rt_sum_ms, r.rt_count as i64),
            p95_response_ms: round1(ac::p95_from_buckets(&ac::buckets_from_json(&r.rt_buckets))),
        })
        .collect())
}

// ---------------------------------------------------------------------------
// v2 overview (all sites, or one account's)
// ---------------------------------------------------------------------------

/// Per-site totals of a window.
#[derive(sqlx::FromRow, Default, Clone)]
struct SiteTotals {
    domain_id: Uuid,
    visitors: i64,
    pageviews: i64,
    requests: i64,
    bot_requests: i64,
    bandwidth: i64,
    s5xx: i64,
    rt_sum_ms: i64,
    rt_count: i64,
}

async fn site_totals(
    db: &PgPool,
    range: Range,
    w: Window,
    account_id: Option<Uuid>,
) -> Result<HashMap<Uuid, SiteTotals>, AppError> {
    // Visitors and page views only from v2 rows (v1 counts were wrong).
    const AGG: &str = "domain_id, \
        COALESCE(SUM(unique_visitors) FILTER (WHERE v2), 0)::BIGINT AS visitors, \
        COALESCE(SUM(pageviews) FILTER (WHERE v2), 0)::BIGINT AS pageviews, \
        COALESCE(SUM(total_requests), 0)::BIGINT AS requests, \
        COALESCE(SUM(bot_requests), 0)::BIGINT AS bot_requests, \
        COALESCE(SUM(total_bandwidth), 0)::BIGINT AS bandwidth, \
        COALESCE(SUM(requests_5xx), 0)::BIGINT AS s5xx, \
        COALESCE(SUM(rt_sum_ms), 0)::BIGINT AS rt_sum_ms, \
        COALESCE(SUM(rt_count), 0)::BIGINT AS rt_count";
    const ACCOUNT: &str =
        "($3::uuid IS NULL OR domain_id IN (SELECT id FROM domains WHERE account_id = $3))";
    let rows: Vec<SiteTotals> = match range {
        Range::Hours24 => {
            sqlx::query_as(&format!(
                "SELECT {AGG} FROM domain_analytics_hourly \
                 WHERE stat_hour >= $1 AND stat_hour < $2 AND {ACCOUNT} GROUP BY domain_id"
            ))
            .bind(w.start)
            .bind(w.end)
            .bind(account_id)
            .fetch_all(db)
            .await?
        }
        Range::Days(_) | Range::Custom(_) => {
            sqlx::query_as(&format!(
                "SELECT {AGG} FROM domain_analytics_daily \
                 WHERE stat_date >= $1 AND stat_date <= $2 AND {ACCOUNT} GROUP BY domain_id"
            ))
            .bind(w.first_day())
            .bind(w.last_day())
            .bind(account_id)
            .fetch_all(db)
            .await?
        }
    };
    let mut out: HashMap<Uuid, SiteTotals> = rows.into_iter().map(|r| (r.domain_id, r)).collect();
    if range == Range::Hours24 {
        // Hourly unique counts cannot be added up: count the window's hashes.
        for t in out.values_mut() {
            t.visitors = 0;
        }
        for (id, n) in distinct_visitors(db, w, None).await? {
            if let Some(t) = out.get_mut(&id) {
                t.visitors = n;
            }
        }
    }
    Ok(out)
}

/// GET /api/v1/admin/analytics/overview: every site (or one account's)
/// with its totals for `range`, sorted by visitors.
pub async fn get_analytics_overview(
    db: &PgPool,
    range: Range,
    account_id: Option<Uuid>,
) -> Result<AnalyticsOverview, AppError> {
    // A custom range is summed from the daily rows (no chart here).
    let (cur, prev) = range.day_windows(Utc::now());
    let now_t = site_totals(db, range, cur, account_id).await?;
    let prev_t = site_totals(db, range, prev, account_id).await?;

    let domains: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, domain FROM domains WHERE ($1::uuid IS NULL OR account_id = $1) ORDER BY domain",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    // First v2 day / hour per site: the previous period is compared only
    // when visitor counting had begun by its start.
    let since_days: HashMap<Uuid, NaiveDate> = sqlx::query_as::<_, (Uuid, NaiveDate)>(
        "SELECT domain_id, MIN(stat_date) FROM domain_analytics_daily WHERE v2 GROUP BY domain_id",
    )
    .fetch_all(db)
    .await?
    .into_iter()
    .collect();
    let since_hours: HashMap<Uuid, DateTime<Utc>> = sqlx::query_as::<_, (Uuid, DateTime<Utc>)>(
        "SELECT domain_id, MIN(stat_hour) FROM domain_analytics_hourly WHERE v2 GROUP BY domain_id",
    )
    .fetch_all(db)
    .await?
    .into_iter()
    .collect();

    let mut totals = OverviewTotals::default();
    let (mut s5xx, mut rt_sum, mut rt_count) = (0i64, 0i64, 0i64);
    let (mut p5xx, mut preq, mut prt_sum, mut prt_count) = (0i64, 0i64, 0i64, 0i64);
    // Visitors now/before of the sites that can be compared.
    let (mut cmp_now, mut cmp_prev, mut cmp_prev_pv, mut cmp_any) = (0i64, 0i64, 0i64, false);
    let mut visitors_since: Option<NaiveDate> = None;
    let mut sites = Vec::with_capacity(domains.len());
    for (id, domain) in domains {
        let since_day = since_days.get(&id).copied();
        if let Some(d) = since_day {
            visitors_since = Some(visitors_since.map_or(d, |v| v.min(d)));
        }
        let ok = comparable(range, prev, since_day, since_hours.get(&id).copied());
        let c = now_t.get(&id).cloned().unwrap_or_default();
        let p = prev_t.get(&id).cloned().unwrap_or_default();
        totals.visitors += c.visitors;
        totals.pageviews += c.pageviews;
        totals.requests += c.requests;
        totals.bot_requests += c.bot_requests;
        totals.bandwidth_bytes += c.bandwidth;
        if ok {
            cmp_any = true;
            cmp_now += c.visitors;
            cmp_prev += p.visitors;
            cmp_prev_pv += p.pageviews;
        }
        s5xx += c.s5xx;
        rt_sum += c.rt_sum_ms;
        rt_count += c.rt_count;
        p5xx += p.s5xx;
        preq += p.requests;
        prt_sum += p.rt_sum_ms;
        prt_count += p.rt_count;
        sites.push(SiteOverview {
            domain_id: id,
            domain,
            visitors: c.visitors,
            pageviews: c.pageviews,
            requests: c.requests,
            bot_requests: c.bot_requests,
            bandwidth_bytes: c.bandwidth,
            change_pct: if ok { change_pct(c.visitors, p.visitors) } else { None },
            avg_response_ms: avg_ms(c.rt_sum_ms, c.rt_count),
            error_rate: ratio(c.s5xx, c.requests),
            bot_share: ratio(c.bot_requests, c.requests),
        });
    }
    totals.avg_response_ms = avg_ms(rt_sum, rt_count);
    totals.error_rate = ratio(s5xx, totals.requests);
    totals.bot_share = ratio(totals.bot_requests, totals.requests);
    if cmp_any {
        totals.previous.visitors = Some(cmp_prev);
        totals.previous.pageviews = Some(cmp_prev_pv);
        totals.change_pct = change_pct(cmp_now, cmp_prev);
    }
    totals.previous.avg_response_ms = avg_ms(prt_sum, prt_count);
    totals.previous.error_rate = ratio(p5xx, preq);
    sites.sort_by(|a, b| {
        b.visitors
            .cmp(&a.visitors)
            .then(b.requests.cmp(&a.requests))
            .then_with(|| a.domain.cmp(&b.domain))
    });

    Ok(AnalyticsOverview {
        range: range.label(),
        visitors_since,
        totals,
        sites,
        from: cur.first_day().to_string(),
        to: last_day_of(cur).to_string(),
        notes: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// Admin overview
// ---------------------------------------------------------------------------

/// Get server-wide analytics overview.
pub async fn get_server_analytics_overview(
    db: &PgPool,
) -> Result<ServerAnalyticsOverview, AppError> {
    let today = get_server_period_summary(db, 0).await?;
    let last_7d = get_server_period_summary(db, 6).await?;
    let last_30d = get_server_period_summary(db, 29).await?;

    let top_domains = sqlx::query_as::<_, DomainTrafficEntry>(
        r#"
        SELECT
            d.id AS domain_id,
            d.domain,
            COALESCE(SUM(a.total_requests)::BIGINT, 0) AS total_requests,
            COALESCE(SUM(a.total_bandwidth)::BIGINT, 0) AS total_bandwidth,
            COALESCE(SUM(a.unique_visitors)::BIGINT, 0) AS unique_visitors
        FROM domains d
        LEFT JOIN domain_analytics_daily a
            ON a.domain_id = d.id AND a.stat_date >= CURRENT_DATE - 29
        GROUP BY d.id, d.domain
        HAVING COALESCE(SUM(a.total_requests), 0) > 0
        ORDER BY total_requests DESC
        LIMIT 10
        "#,
    )
    .fetch_all(db)
    .await?;

    Ok(ServerAnalyticsOverview {
        today,
        last_7d,
        last_30d,
        top_domains,
    })
}

/// Get per-account analytics breakdown (admin).
pub async fn get_analytics_by_account(
    db: &PgPool,
) -> Result<Vec<AccountAnalyticsSummary>, AppError> {
    // Get per-domain 30d traffic with account info in a single query
    let rows: Vec<(Uuid, String, Uuid, String, i64, i64, i64)> = sqlx::query_as(
        r#"
        SELECT
            d.id,
            d.domain,
            d.account_id,
            COALESCE(ac.username, ac.email) AS username,
            COALESCE(SUM(a.total_requests)::BIGINT, 0) AS total_requests,
            COALESCE(SUM(a.total_bandwidth)::BIGINT, 0) AS total_bandwidth,
            COALESCE(SUM(a.unique_visitors)::BIGINT, 0) AS unique_visitors
        FROM domains d
        JOIN accounts ac ON ac.id = d.account_id
        LEFT JOIN domain_analytics_daily a
            ON a.domain_id = d.id AND a.stat_date >= CURRENT_DATE - 29
        GROUP BY d.id, d.domain, d.account_id, ac.username, ac.email
        ORDER BY total_requests DESC
        LIMIT 500
        "#,
    )
    .fetch_all(db)
    .await?;

    // Group by account
    let mut by_account: HashMap<Uuid, AccountAnalyticsSummary> = HashMap::new();

    for (
        domain_id,
        domain,
        account_id,
        username,
        total_requests,
        total_bandwidth,
        unique_visitors,
    ) in rows
    {
        let summary = by_account
            .entry(account_id)
            .or_insert_with(|| AccountAnalyticsSummary {
                account_id,
                username: username.clone(),
                total_requests: 0,
                total_bandwidth: 0,
                unique_visitors: 0,
                domains: Vec::new(),
            });

        summary.total_requests += total_requests;
        summary.total_bandwidth += total_bandwidth;
        summary.unique_visitors += unique_visitors;
        summary.domains.push(DomainTrafficEntry {
            domain_id,
            domain,
            total_requests,
            total_bandwidth,
            unique_visitors,
        });
    }

    let mut result: Vec<AccountAnalyticsSummary> = by_account.into_values().collect();
    result.sort_by(|a, b| b.total_requests.cmp(&a.total_requests));

    Ok(result)
}

// ---------------------------------------------------------------------------
// GoAccess report generation
// ---------------------------------------------------------------------------

/// Validate that a domain name contains only safe characters for shell use.
///
/// Domain names may only contain ASCII alphanumeric characters, dots, and hyphens.
/// This prevents any possibility of shell injection when the domain is used in
/// command arguments.
fn validate_domain_for_shell(domain: &str) -> Result<(), AppError> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(AppError::Validation(
            "Invalid domain name length".to_owned(),
        ));
    }
    if !domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::Validation(
            "Domain contains invalid characters".to_owned(),
        ));
    }
    if domain.starts_with('.')
        || domain.starts_with('-')
        || domain.ends_with('.')
        || domain.ends_with('-')
    {
        return Err(AppError::Validation(
            "Invalid domain name format".to_owned(),
        ));
    }
    Ok(())
}

/// Validate that a system username contains only safe characters for shell use.
///
/// System usernames may only contain ASCII alphanumeric characters, underscores,
/// and hyphens.
fn validate_username_for_shell(username: &str) -> Result<(), AppError> {
    if username.is_empty() || username.len() > 32 {
        return Err(AppError::Validation("Invalid username length".to_owned()));
    }
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AppError::Validation(
            "Username contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

/// Generate a GoAccess HTML report for a domain.
pub async fn generate_goaccess_report(
    domain: &str,
    username: &str,
    semaphore: &Semaphore,
) -> Result<String, AppError> {
    // Strict validation: only allow safe characters to prevent shell injection.
    validate_domain_for_shell(domain)?;
    validate_username_for_shell(username)?;

    let _permit = semaphore
        .acquire()
        .await
        .map_err(|e| AppError::Internal(format!("semaphore error: {e}")))?;

    // Solo serves with Nginx, which logs to /var/log/nginx/{domain}.access.log
    // in the `combined` format. The old path (`/home/{user}/logs/…`) and the
    // OLS log format are Pro's layout: on Solo the file never exists, so every
    // report 404'd. `username` is still validated as defence in depth.
    let log_path = crate::services::webserver::site_access_log(domain);
    let log_dir = format!("{}/", crate::services::webserver::site_log_dir());

    // Verify resolved path is within expected directory
    let canonical = tokio::fs::canonicalize(&log_path)
        .await
        .map_err(|_| AppError::NotFound)?;
    let canonical_str = canonical.to_string_lossy().to_string();
    if !canonical_str.starts_with(&log_dir) {
        return Err(AppError::BadRequest("Invalid log path".to_owned()));
    }

    let report_id = uuid::Uuid::new_v4();
    let tmp_path = format!("/tmp/goaccess-{report_id}.html");
    let report_title = format!("Traffic Report: {domain}");

    // Nginx access logs are root-owned, so the bytes come through `sudo cat`
    // and are piped straight into GoAccess — no shell, no sed (Nginx does not
    // wrap lines in quotes the way OLS does), so nothing to quote or escape.
    let mut reader = crate::sudo::Sudo::new()
        .args(["cat", "--", &canonical_str])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            tracing::error!(domain, %e, "Failed to read Nginx access log");
            AppError::Internal("Failed to generate traffic report".to_owned())
        })?;

    let mut log_stream = reader
        .stdout
        .take()
        .ok_or_else(|| AppError::Internal("Failed to generate traffic report".to_owned()))?;

    let mut goaccess = tokio::process::Command::new("goaccess")
        .args([
            "-",
            "--log-format=COMBINED",
            "--no-global-config",
            "-o",
            &tmp_path,
            "--html-report-title",
            &report_title,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            tracing::error!(domain, %e, "Failed to run goaccess");
            AppError::Internal("Failed to generate traffic report".to_owned())
        })?;

    if let Some(mut sink) = goaccess.stdin.take() {
        if let Err(e) = tokio::io::copy(&mut log_stream, &mut sink).await {
            tracing::error!(domain, %e, "Failed to stream access log into goaccess");
        }
    }

    let output = goaccess.wait_with_output().await.map_err(|e| {
        tracing::error!(domain, %e, "Failed to run goaccess");
        AppError::Internal("Failed to generate traffic report".to_owned())
    })?;

    let _ = reader.wait().await;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        tracing::error!(domain, %stderr, "GoAccess report generation failed");
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(AppError::Internal(
            "Failed to generate traffic report".to_owned(),
        ));
    }

    // GoAccess copies raw request bytes from the logs into the report (not
    // always valid UTF-8): read it tolerantly, broken bytes become U+FFFD.
    let html = tokio::fs::read(&tmp_path)
        .await
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .map_err(|e| {
            tracing::error!(domain, %e, "Failed to read GoAccess report");
            AppError::Internal("Failed to generate traffic report".to_owned())
        })?;

    let _ = tokio::fs::remove_file(&tmp_path).await;

    Ok(html)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Aggregate stats server-wide over N days.
async fn get_server_period_summary(db: &PgPool, days: i32) -> Result<PeriodSummary, AppError> {
    let row: PeriodSummary = sqlx::query_as(
        r#"
        SELECT
            COALESCE(SUM(unique_visitors)::BIGINT, 0) AS unique_visitors,
            COALESCE(SUM(total_requests)::BIGINT, 0) AS total_requests,
            COALESCE(SUM(total_bandwidth)::BIGINT, 0) AS total_bandwidth,
            COALESCE(SUM(requests_2xx)::BIGINT, 0) AS requests_2xx,
            COALESCE(SUM(requests_3xx)::BIGINT, 0) AS requests_3xx,
            COALESCE(SUM(requests_4xx)::BIGINT, 0) AS requests_4xx,
            COALESCE(SUM(requests_5xx)::BIGINT, 0) AS requests_5xx
        FROM domain_analytics_daily
        WHERE stat_date >= CURRENT_DATE - $1::integer
        "#,
    )
    .bind(days)
    .fetch_one(db)
    .await?;

    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn ranges_parse_and_windows() {
        assert_eq!(Range::parse(None).unwrap(), Range::Days(7));
        assert_eq!(Range::parse(Some("24h")).unwrap(), Range::Hours24);
        assert_eq!(Range::parse(Some("90d")).unwrap(), Range::Days(90));
        assert!(Range::parse(Some("1y")).is_err());

        let now = Utc.with_ymd_and_hms(2026, 10, 16, 10, 30, 0).unwrap();
        let (c, p) = Range::Hours24.windows(now);
        assert_eq!(c.end, Utc.with_ymd_and_hms(2026, 10, 16, 11, 0, 0).unwrap());
        assert_eq!(c.start, Utc.with_ymd_and_hms(2026, 10, 15, 11, 0, 0).unwrap());
        assert_eq!(p.end, c.start);
        let (c, p) = Range::Days(7).windows(now);
        assert_eq!(c.first_day().to_string(), "2026-10-10");
        assert_eq!(c.last_day().to_string(), "2026-10-16");
        assert_eq!(p.first_day().to_string(), "2026-10-03");
        assert_eq!(p.last_day().to_string(), "2026-10-09");
    }

    #[test]
    fn previous_period_is_compared_only_after_counting_began() {
        let now = Utc.with_ymd_and_hms(2026, 10, 20, 10, 30, 0).unwrap();
        let (_, prev) = Range::Days(7).windows(now); // Oct 7 .. Oct 13
        let d = |s: &str| Some(s.parse::<NaiveDate>().unwrap());
        assert!(comparable(Range::Days(7), prev, d("2026-10-07"), None));
        assert!(!comparable(Range::Days(7), prev, d("2026-10-08"), None));
        assert!(!comparable(Range::Days(7), prev, None, None));
        let (_, prev) = Range::Hours24.windows(now); // starts Oct 18 11:00
        let h = Utc.with_ymd_and_hms(2026, 10, 18, 11, 0, 0).unwrap();
        assert!(comparable(Range::Hours24, prev, None, Some(h)));
        assert!(!comparable(Range::Hours24, prev, None, Some(h + Duration::hours(1))));
    }

    fn day(s: &str) -> NaiveDate {
        s.parse().unwrap()
    }

    #[test]
    fn custom_ranges_are_clamped_to_kept_data() {
        let today = day("2026-10-28");
        let (r, notes) = clamp_custom(day("2026-10-01"), day("2026-10-07"), today).unwrap();
        assert_eq!((r.from, r.to, r.hourly), (day("2026-10-01"), day("2026-10-07"), false));
        assert!(notes.is_empty());
        assert_eq!(r.days(), 7);
        assert!(clamp_custom(today, today, today).unwrap().0.hourly);
        assert!(clamp_custom(day("2026-10-15"), day("2026-10-16"), today).unwrap().0.hourly);
        let (r, notes) = clamp_custom(day("2026-10-10"), day("2026-10-10"), today).unwrap();
        assert!(!r.hourly);
        assert!(notes[0].contains("14 days"));
        let (r, notes) = clamp_custom(day("2025-01-01"), day("2026-01-31"), today).unwrap();
        assert_eq!(r.from, day("2025-09-24"));
        assert!(notes[0].contains("400 days") && notes[0].contains("Sep 24, 2025"));
        let (r, notes) = clamp_custom(day("2026-10-20"), day("2026-11-05"), today).unwrap();
        assert_eq!(r.to, today);
        assert_eq!(notes.len(), 1);
        assert!(clamp_custom(day("2026-10-07"), day("2026-10-01"), today).is_err());
        assert!(clamp_custom(day("2026-11-01"), day("2026-11-02"), today).is_err());
        assert!(clamp_custom(day("2024-01-01"), day("2024-02-01"), today).is_err());
    }

    #[test]
    fn query_picks_preset_or_custom() {
        let today = day("2026-10-28");
        let (r, _) = Range::from_query(Some("30d"), None, None, today).unwrap();
        assert_eq!(r, Range::Days(30));
        let (r, _) = Range::from_query(Some("7d"), Some("2026-10-01"), Some(" 2026-10-03 "), today).unwrap();
        assert!(matches!(r, Range::Custom(c) if c.days() == 3 && !c.hourly));
        assert_eq!(r.label(), "custom");
        assert!(Range::from_query(Some("custom"), None, None, today).is_err());
        assert!(Range::from_query(None, Some("2026-10-01"), None, today).is_err());
        assert!(Range::from_query(None, Some("01/10/2026"), Some("2026-10-02"), today).is_err());
    }

    #[test]
    fn custom_windows_by_day_or_hour() {
        let now = Utc.with_ymd_and_hms(2026, 10, 28, 9, 20, 0).unwrap();
        let c = clamp_custom(day("2026-10-01"), day("2026-10-07"), now.date_naive()).unwrap().0;
        let (cur, prev) = Range::Custom(c).windows(now);
        assert_eq!(cur.first_day(), day("2026-10-01"));
        assert_eq!(last_day_of(cur), day("2026-10-07"));
        assert_eq!(prev.first_day(), day("2026-09-24"));
        assert_eq!(prev.last_day(), day("2026-09-30"));
        // Yesterday and today by hour: ends at the current hour.
        let c = clamp_custom(day("2026-10-27"), day("2026-10-28"), now.date_naive()).unwrap().0;
        let r = Range::Custom(c);
        let (cur, prev) = r.windows(now);
        assert_eq!(cur.start, Utc.with_ymd_and_hms(2026, 10, 27, 0, 0, 0).unwrap());
        assert_eq!(cur.end, Utc.with_ymd_and_hms(2026, 10, 28, 10, 0, 0).unwrap());
        assert_eq!((cur.end - cur.start).num_hours(), 34);
        assert_eq!(last_day_of(cur), day("2026-10-28"));
        assert_eq!(prev.first_day(), day("2026-10-25"));
        assert_eq!(r.day_windows(now).0.last_day(), day("2026-10-28"));
        assert!(r.hourly());
    }

    #[test]
    fn change_and_ratios() {
        assert_eq!(change_pct(150, 100), Some(50.0));
        assert_eq!(change_pct(50, 100), Some(-50.0));
        assert_eq!(change_pct(5, 0), None);
        assert_eq!(ratio(1, 0), 0.0);
        assert_eq!(avg_ms(0, 0), None);
        assert_eq!(avg_ms(300, 4), Some(75.0));
    }
}
