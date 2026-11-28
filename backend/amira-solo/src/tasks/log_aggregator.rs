//! Nginx access log aggregator: the built-in website analytics.
//!
//! Runs every N seconds (default 900 = 15 minutes). For each active domain:
//! 1. Read new lines of `/var/log/nginx/{domain}.access.log` from the saved
//!    offset (reset when the inode changed: log rotation).
//! 2. Classify each line ([`crate::services::analytics_classify`]): bot or
//!    human, page view, referrer, browser/OS/device, response time.
//! 3. In one transaction: add the counts to `domain_analytics_daily` /
//!    `_hourly` (dimension maps merged by adding counts, top 500 kept),
//!    record salted visitor hashes in `analytics_visitor_seen`, rewrite
//!    `unique_visitors` from that table (exact, never a sum of batches),
//!    save the new offset.
//!
//! The same lines feed Bot Protection's per-client hours
//! (`services::bot_tracker`, `bot_clients_hourly`) in that transaction.
//!
//! Then old data is removed: hourly rows after 14 days, daily rows after
//! 400 days, visitor hashes after 50 hours.
//!
//! The visitor key is `sha256(daily_salt || ip || user_agent)`. One random
//! salt per UTC day lives in `panel_settings` (`analytics_salt_YYYY-MM-DD`);
//! today's and yesterday's are kept (lines written just before midnight are
//! often read just after it), older ones are deleted, so visitors cannot be
//! followed across days and hashes cannot be turned back into addresses.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::time::Duration;

use chrono::{DateTime, NaiveDate, NaiveDateTime, Timelike, Utc};
use rand::RngCore;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::services::analytics_classify::{
    self as ac, LogLine, Referrer, RT_BUCKETS,
};
use crate::services::analytics::UNKNOWN_COUNTRY;

/// Maximum bytes to read per domain per run (10 MB).
const MAX_BYTES_PER_RUN: u64 = 10 * 1024 * 1024;

/// Entries kept in the legacy `top_*` JSON arrays.
const LEGACY_TOP: usize = 20;

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

/// Main aggregation loop.
pub async fn run(db: PgPool, interval_secs: u64) {
    let interval = Duration::from_secs(interval_secs);
    tracing::info!(interval_secs, "Log aggregator started");

    // Give services time to start and generate some logs.
    tokio::time::sleep(Duration::from_secs(30)).await;

    loop {
        if let Err(e) = aggregate_all(&db).await {
            tracing::error!(error = %e, "Log aggregation failed");
        }
        if let Err(e) = cleanup_old_data(&db).await {
            tracing::error!(error = %e, "Analytics cleanup failed");
        }
        tokio::time::sleep(interval).await;
    }
}

/// Counters shared by daily and hourly rows.
#[derive(Default)]
struct Accum {
    requests: i32,
    bandwidth: i64,
    s2xx: i32,
    s3xx: i32,
    s4xx: i32,
    s5xx: i32,
    pageviews: i32,
    bot_requests: i32,
    rt_sum_ms: f64,
    rt_count: i32,
    rt_buckets: [i64; RT_BUCKETS],
    pages: HashMap<String, i64>,
    referrers: HashMap<String, i64>,
    browsers: HashMap<String, i64>,
    os: HashMap<String, i64>,
    devices: HashMap<String, i64>,
    /// Page views by visitor country (ISO alpha-2, or UNKNOWN_COUNTRY).
    countries: HashMap<String, i64>,
}

/// What one line contributes, computed once and added to the day and hour.
struct Contribution {
    bot: bool,
    /// Response time counted for the performance stats: only people's
    /// page/API requests (not bots, not static files), as in Pro.
    rt_ms: Option<f64>,
    page: Option<String>,
    referrer: Option<String>,
    ua: Option<ac::UaInfo>,
    /// Country of a page view (set by the caller: the lookup reads the
    /// GeoIP database, `classify` stays pure).
    country: Option<String>,
}

impl Accum {
    fn add(&mut self, l: &LogLine, c: &Contribution) {
        self.requests += 1;
        self.bandwidth += l.bytes;
        match l.status / 100 {
            2 => self.s2xx += 1,
            3 => self.s3xx += 1,
            4 => self.s4xx += 1,
            5 => self.s5xx += 1,
            _ => {}
        }
        if let Some(ms) = c.rt_ms {
            self.rt_sum_ms += ms;
            self.rt_count += 1;
            self.rt_buckets[ac::rt_bucket(ms)] += 1;
        }
        if c.bot {
            self.bot_requests += 1;
        }
        if let Some(page) = &c.page {
            self.pageviews += 1;
            *self.pages.entry(page.clone()).or_insert(0) += 1;
            if let Some(r) = &c.referrer {
                *self.referrers.entry(r.clone()).or_insert(0) += 1;
            }
            if let Some(ua) = &c.ua {
                *self.browsers.entry(ua.browser.to_owned()).or_insert(0) += 1;
                *self.os.entry(ua.os.to_owned()).or_insert(0) += 1;
                *self.devices.entry(ua.device.to_owned()).or_insert(0) += 1;
            }
            let country = c.country.as_deref().unwrap_or(UNKNOWN_COUNTRY);
            *self.countries.entry(country.to_owned()).or_insert(0) += 1;
        }
    }
}

/// Per-day accumulator: shared counters plus the legacy security lists.
#[derive(Default)]
struct DailyAccum {
    base: Accum,
    ips: HashMap<String, i64>,
    user_agents: HashMap<String, i64>,
}

/// Classify one line for the site `site_host`.
fn classify(l: &LogLine, site_host: &str) -> Contribution {
    let bot = ac::is_bot(&l.user_agent);
    let rt_ms = if bot || ac::is_static_asset(&l.url) { None } else { l.rt_ms };
    if bot || !ac::is_pageview(&l.method, &l.url, l.status) {
        return Contribution {
            bot,
            rt_ms,
            page: None,
            referrer: None,
            ua: None,
            country: None,
        };
    }
    let referrer = match ac::classify_referrer(&l.referrer, site_host) {
        Referrer::Direct => Some(ac::DIRECT_KEY.to_owned()),
        Referrer::External(h) => Some(h),
        Referrer::Internal => None,
    };
    Contribution {
        bot,
        rt_ms,
        page: Some(ac::page_key(&l.url)),
        referrer,
        ua: Some(ac::parse_ua(&l.user_agent)),
        country: None,
    }
}

/// Today's and yesterday's salts (UTC), created when missing; older salts
/// are deleted.
async fn daily_salts(db: &PgPool) -> Result<HashMap<NaiveDate, Vec<u8>>, BoxErr> {
    let today = Utc::now().date_naive();
    let yesterday = today.pred_opt().unwrap_or(today);
    let mut out = HashMap::new();
    for day in [yesterday, today] {
        let key = format!("analytics_salt_{day}");
        let mut fresh = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut fresh);
        sqlx::query(
            "INSERT INTO panel_settings (key, value, category) VALUES ($1, $2, 'analytics') \
             ON CONFLICT (key) DO NOTHING",
        )
        .bind(&key)
        .bind(hex::encode(fresh))
        .execute(db)
        .await?;
        let stored: String = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
            .bind(&key)
            .fetch_one(db)
            .await?;
        out.insert(day, hex::decode(stored.trim()).unwrap_or_else(|_| fresh.to_vec()));
    }
    sqlx::query("DELETE FROM panel_settings WHERE key LIKE 'analytics\\_salt\\_%' AND key < $1")
        .bind(format!("analytics_salt_{yesterday}"))
        .execute(db)
        .await?;
    Ok(out)
}

/// Aggregate all active domains.
async fn aggregate_all(db: &PgPool) -> Result<(), BoxErr> {
    let domains: Vec<(Uuid, String)> = sqlx::query_as(
        r#"
        SELECT d.id, d.domain
        FROM domains d
        WHERE d.status IS NULL OR d.status = 'active'
        "#,
    )
    .fetch_all(db)
    .await?;

    if domains.is_empty() {
        return Ok(());
    }

    let salts = std::sync::Arc::new(daily_salts(db).await?);

    // Bounded concurrency (max 4 domains at a time).
    let mut join_set = tokio::task::JoinSet::new();
    let mut pending = domains.into_iter().peekable();

    while pending.peek().is_some() || !join_set.is_empty() {
        while join_set.len() < 4 {
            if let Some((domain_id, domain)) = pending.next() {
                let db = db.clone();
                let salts = salts.clone();
                join_set.spawn(async move {
                    if let Err(e) = process_domain(&db, domain_id, &domain, &salts).await {
                        tracing::warn!(domain = %domain, error = %e, "Failed to process domain logs");
                    }
                });
            } else {
                break;
            }
        }
        if let Some(Err(e)) = join_set.join_next().await {
            tracing::error!(error = %e, "Domain log task panicked");
        }
    }

    Ok(())
}

/// Process a single domain's log file.
async fn process_domain(
    db: &PgPool,
    domain_id: Uuid,
    domain: &str,
    salts: &HashMap<NaiveDate, Vec<u8>>,
) -> Result<(), BoxErr> {
    // Defense-in-depth: reject path traversal characters
    if domain.contains('/') || domain.contains('\0') || domain.contains("..") {
        tracing::warn!(domain, "Skipping domain with suspicious name");
        return Ok(());
    }

    let log_path = crate::services::webserver::site_access_log(domain);
    let metadata = match tokio::fs::metadata(&log_path).await {
        Ok(m) => m,
        Err(_) => return Ok(()), // No log file yet
    };

    use std::os::unix::fs::MetadataExt;
    let current_inode = metadata.ino() as i64;

    let offset_row: Option<(i64, i64)> =
        sqlx::query_as("SELECT byte_offset, inode FROM domain_log_offsets WHERE domain_id = $1")
            .bind(domain_id)
            .fetch_optional(db)
            .await?;

    let (byte_offset, rotated) = match offset_row {
        Some((saved_offset, saved_inode)) if saved_inode == current_inode => (saved_offset, false),
        Some(_) => {
            tracing::info!(domain, "Log file rotated, resetting offset");
            (0, true)
        }
        None => (0, false),
    };

    let file_size = metadata.len() as i64;
    if byte_offset >= file_size {
        if byte_offset > file_size || rotated {
            // Truncated in place (copytruncate), or a fresh empty file after
            // rotation: remember it so the next run starts from the top.
            update_offset(db, domain_id, &log_path, 0, current_inode).await?;
        }
        return Ok(());
    }

    let path = log_path.clone();
    let read_limit = std::cmp::min((file_size - byte_offset) as u64, MAX_BYTES_PER_RUN);
    let (lines, new_offset) =
        tokio::task::spawn_blocking(move || read_log_lines(&path, byte_offset as u64, read_limit))
            .await??;

    if lines.is_empty() {
        update_offset(db, domain_id, &log_path, new_offset as i64, current_inode).await?;
        return Ok(());
    }

    // Aggregate into days and hours (UTC).
    let mut daily: HashMap<NaiveDate, DailyAccum> = HashMap::new();
    let mut hourly: HashMap<NaiveDateTime, Accum> = HashMap::new();
    let mut seen: HashSet<(DateTime<Utc>, Vec<u8>)> = HashSet::new();
    // Country of each address, looked up once per batch (the code is kept,
    // never the address).
    let mut countries: HashMap<&str, Option<String>> = HashMap::new();

    for l in &lines {
        let date = l.datetime.date();
        let hour = date
            .and_hms_opt(l.datetime.time().hour(), 0, 0)
            .unwrap_or(l.datetime);
        let mut c = classify(l, domain);
        if c.page.is_some() {
            c.country = countries
                .entry(l.ip.as_str())
                .or_insert_with(|| crate::services::geoip::country(&l.ip).map(|k| k.code))
                .clone();
        }

        let d = daily.entry(date).or_default();
        d.base.add(l, &c);
        *d.ips.entry(l.ip.clone()).or_insert(0) += 1;
        if !c.bot {
            *d.user_agents.entry(l.user_agent.clone()).or_insert(0) += 1;
        }
        hourly.entry(hour).or_default().add(l, &c);

        if c.page.is_some() {
            if let Some(salt) = salts.get(&date) {
                seen.insert((hour.and_utc(), ac::visitor_hash(salt, &l.ip, &l.user_agent)));
            }
        }
    }



    let mut tx = db.begin().await?;


    for (date, acc) in &daily {
        upsert_daily(&mut tx, domain_id, *date, acc).await?;
    }
    for (hour, acc) in &hourly {
        upsert_hourly(&mut tx, domain_id, hour.and_utc(), acc).await?;
    }

    if !seen.is_empty() {
        let (hours, hashes): (Vec<DateTime<Utc>>, Vec<Vec<u8>>) = seen.into_iter().unzip();
        sqlx::query(
            r#"
            INSERT INTO analytics_visitor_seen (domain_id, stat_hour, visitor_hash)
            SELECT $1, h, v FROM UNNEST($2::timestamptz[], $3::bytea[]) AS t(h, v)
            ON CONFLICT DO NOTHING
            "#,
        )
        .bind(domain_id)
        .bind(&hours)
        .bind(&hashes)
        .execute(&mut *tx)
        .await?;
    }

    // Unique visitors, exact, for the days/hours that have a salt. Hashes
    // are kept 50 hours, so for older hours/days the stored count may only
    // grow (a late line must not shrink it).
    let touched_days: Vec<NaiveDate> = daily.keys().copied().filter(|d| salts.contains_key(d)).collect();
    let touched_hours: Vec<DateTime<Utc>> = hourly
        .keys()
        .filter(|h| salts.contains_key(&h.date()))
        .map(|h| h.and_utc())
        .collect();
    if !touched_hours.is_empty() {
        sqlx::query(
            r#"
            UPDATE domain_analytics_hourly h SET unique_visitors = CASE
                WHEN h.stat_hour >= NOW() - INTERVAL '47 hours' THEN c.n
                ELSE GREATEST(h.unique_visitors, c.n) END
            FROM (
                SELECT x.hr, (SELECT COUNT(*) FROM analytics_visitor_seen s
                              WHERE s.domain_id = $1 AND s.stat_hour = x.hr)::INT AS n
                FROM UNNEST($2::timestamptz[]) AS x(hr)
            ) c
            WHERE h.domain_id = $1 AND h.stat_hour = c.hr
            "#,
        )
        .bind(domain_id)
        .bind(&touched_hours)
        .execute(&mut *tx)
        .await?;
    }
    if !touched_days.is_empty() {
        sqlx::query(
            r#"
            UPDATE domain_analytics_daily d SET unique_visitors = CASE
                WHEN d.stat_date >= (NOW() AT TIME ZONE 'UTC')::date THEN c.n
                ELSE GREATEST(d.unique_visitors, c.n) END
            FROM (
                SELECT x.day, (SELECT COUNT(DISTINCT s.visitor_hash) FROM analytics_visitor_seen s
                               WHERE s.domain_id = $1
                                 AND s.stat_hour >= (x.day::timestamp AT TIME ZONE 'UTC')
                                 AND s.stat_hour < ((x.day + 1)::timestamp AT TIME ZONE 'UTC'))::INT AS n
                FROM UNNEST($2::date[]) AS x(day)
            ) c
            WHERE d.domain_id = $1 AND d.stat_date = c.day
            "#,
        )
        .bind(domain_id)
        .bind(&touched_days)
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        r#"
        INSERT INTO domain_log_offsets (domain_id, file_path, byte_offset, inode, last_parsed_at)
        VALUES ($1, $2, $3, $4, NOW())
        ON CONFLICT (domain_id) DO UPDATE SET
            file_path = EXCLUDED.file_path,
            byte_offset = EXCLUDED.byte_offset,
            inode = EXCLUDED.inode,
            last_parsed_at = NOW()
        "#,
    )
    .bind(domain_id)
    .bind(&log_path)
    .bind(new_offset as i64)
    .bind(current_inode)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    tracing::info!(domain, lines = lines.len(), days = daily.len(), "Parsed domain access log");
    Ok(())
}

/// Existing maps and buckets of one row (for merging).
#[derive(sqlx::FromRow)]
struct ExistingMaps {
    rt_buckets: serde_json::Value,
    pages: serde_json::Value,
    referrers: serde_json::Value,
    browsers: serde_json::Value,
    os: serde_json::Value,
    devices: serde_json::Value,
    countries: serde_json::Value,
}

struct MergedMaps {
    rt_buckets: serde_json::Value,
    pages: serde_json::Value,
    referrers: serde_json::Value,
    browsers: serde_json::Value,
    os: serde_json::Value,
    devices: serde_json::Value,
    countries: serde_json::Value,
}

fn merge_maps(existing: Option<&ExistingMaps>, acc: &Accum) -> MergedMaps {
    let empty = serde_json::json!({});
    let pick = |f: fn(&ExistingMaps) -> &serde_json::Value| existing.map(f).unwrap_or(&empty);
    let mut buckets = existing
        .map(|e| ac::buckets_from_json(&e.rt_buckets))
        .unwrap_or([0; RT_BUCKETS]);
    ac::add_buckets(&mut buckets, &acc.rt_buckets);
    MergedMaps {
        rt_buckets: serde_json::json!(buckets),
        pages: ac::merge_trim(pick(|e| &e.pages), &acc.pages),
        referrers: ac::merge_trim(pick(|e| &e.referrers), &acc.referrers),
        browsers: ac::merge_trim(pick(|e| &e.browsers), &acc.browsers),
        os: ac::merge_trim(pick(|e| &e.os), &acc.os),
        devices: ac::merge_trim(pick(|e| &e.devices), &acc.devices),
        countries: ac::merge_trim(pick(|e| &e.countries), &acc.countries),
    }
}

fn json_map(v: &serde_json::Value) -> HashMap<String, i64> {
    let mut m = HashMap::new();
    ac::add_json_map(&mut m, v);
    m
}

/// Legacy arrays (`[{url,hits,bandwidth}]`, `[{referrer,hits}]`) kept for
/// API compatibility, derived from the merged maps.
fn legacy_top_urls(pages: &serde_json::Value) -> serde_json::Value {
    let v: Vec<serde_json::Value> = ac::top_n(&json_map(pages), LEGACY_TOP)
        .into_iter()
        .map(|(url, hits)| serde_json::json!({ "url": url, "hits": hits, "bandwidth": 0 }))
        .collect();
    serde_json::Value::Array(v)
}

fn legacy_top_referrers(referrers: &serde_json::Value) -> serde_json::Value {
    let mut m = json_map(referrers);
    m.remove(ac::DIRECT_KEY);
    let v: Vec<serde_json::Value> = ac::top_n(&m, LEGACY_TOP)
        .into_iter()
        .map(|(r, hits)| serde_json::json!({ "referrer": r, "hits": hits }))
        .collect();
    serde_json::Value::Array(v)
}

/// Merge a legacy `[{<field>: key, hits: n}]` array with batch counts, top 20.
fn legacy_list(existing: &serde_json::Value, field: &str, batch: &HashMap<String, i64>) -> serde_json::Value {
    let mut m: HashMap<String, i64> = HashMap::new();
    if let Some(arr) = existing.as_array() {
        for item in arr {
            if let (Some(k), Some(n)) = (item[field].as_str(), item["hits"].as_i64()) {
                *m.entry(k.to_owned()).or_insert(0) += n;
            }
        }
    }
    for (k, n) in batch {
        *m.entry(k.clone()).or_insert(0) += n;
    }
    let v: Vec<serde_json::Value> = ac::top_n(&m, LEGACY_TOP)
        .into_iter()
        .map(|(k, n)| serde_json::json!({ field: k, "hits": n }))
        .collect();
    serde_json::Value::Array(v)
}

async fn upsert_daily(
    tx: &mut Transaction<'_, Postgres>,
    domain_id: Uuid,
    date: NaiveDate,
    d: &DailyAccum,
) -> Result<(), sqlx::Error> {
    let existing: Option<ExistingMaps> = sqlx::query_as(
        "SELECT rt_buckets, pages, referrers, browsers, os, devices, countries \
         FROM domain_analytics_daily WHERE domain_id = $1 AND stat_date = $2",
    )
    .bind(domain_id)
    .bind(date)
    .fetch_optional(&mut **tx)
    .await?;
    let legacy: Option<(serde_json::Value, serde_json::Value)> = sqlx::query_as(
        "SELECT top_ips, top_user_agents FROM domain_analytics_daily WHERE domain_id = $1 AND stat_date = $2",
    )
    .bind(domain_id)
    .bind(date)
    .fetch_optional(&mut **tx)
    .await?;
    let m = merge_maps(existing.as_ref(), &d.base);
    let empty = serde_json::json!([]);
    let (old_ips, old_uas) = legacy.as_ref().map_or((&empty, &empty), |(a, b)| (a, b));
    let a = &d.base;

    sqlx::query(
        r#"
        INSERT INTO domain_analytics_daily
            (domain_id, stat_date, total_requests, total_bandwidth,
             requests_2xx, requests_3xx, requests_4xx, requests_5xx,
             pageviews, bot_requests, rt_sum_ms, rt_count, rt_buckets,
             pages, referrers, browsers, os, devices,
             top_urls, top_referrers, top_ips, top_user_agents, updated_at, v2, countries)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                $14, $15, $16, $17, $18, $19, $20, $21, $22, NOW(), true, $23)
        ON CONFLICT (domain_id, stat_date) DO UPDATE SET
            total_requests  = domain_analytics_daily.total_requests + EXCLUDED.total_requests,
            total_bandwidth = domain_analytics_daily.total_bandwidth + EXCLUDED.total_bandwidth,
            requests_2xx    = domain_analytics_daily.requests_2xx + EXCLUDED.requests_2xx,
            requests_3xx    = domain_analytics_daily.requests_3xx + EXCLUDED.requests_3xx,
            requests_4xx    = domain_analytics_daily.requests_4xx + EXCLUDED.requests_4xx,
            requests_5xx    = domain_analytics_daily.requests_5xx + EXCLUDED.requests_5xx,
            pageviews       = domain_analytics_daily.pageviews + EXCLUDED.pageviews,
            bot_requests    = domain_analytics_daily.bot_requests + EXCLUDED.bot_requests,
            rt_sum_ms       = domain_analytics_daily.rt_sum_ms + EXCLUDED.rt_sum_ms,
            rt_count        = domain_analytics_daily.rt_count + EXCLUDED.rt_count,
            rt_buckets      = EXCLUDED.rt_buckets,
            pages           = EXCLUDED.pages,
            referrers       = EXCLUDED.referrers,
            browsers        = EXCLUDED.browsers,
            os              = EXCLUDED.os,
            devices         = EXCLUDED.devices,
            top_urls        = EXCLUDED.top_urls,
            top_referrers   = EXCLUDED.top_referrers,
            top_ips         = EXCLUDED.top_ips,
            top_user_agents = EXCLUDED.top_user_agents,
            countries       = EXCLUDED.countries,
            updated_at      = NOW(),
            v2              = true
        "#,
    )
    .bind(domain_id)
    .bind(date)
    .bind(a.requests)
    .bind(a.bandwidth)
    .bind(a.s2xx)
    .bind(a.s3xx)
    .bind(a.s4xx)
    .bind(a.s5xx)
    .bind(a.pageviews)
    .bind(a.bot_requests)
    .bind(a.rt_sum_ms.round() as i64)
    .bind(a.rt_count)
    .bind(&m.rt_buckets)
    .bind(&m.pages)
    .bind(&m.referrers)
    .bind(&m.browsers)
    .bind(&m.os)
    .bind(&m.devices)
    .bind(legacy_top_urls(&m.pages))
    .bind(legacy_top_referrers(&m.referrers))
    .bind(legacy_list(old_ips, "ip", &d.ips))
    .bind(legacy_list(old_uas, "user_agent", &d.user_agents))
    .bind(&m.countries)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn upsert_hourly(
    tx: &mut Transaction<'_, Postgres>,
    domain_id: Uuid,
    hour: DateTime<Utc>,
    a: &Accum,
) -> Result<(), sqlx::Error> {
    let existing: Option<ExistingMaps> = sqlx::query_as(
        "SELECT rt_buckets, pages, referrers, browsers, os, devices, countries \
         FROM domain_analytics_hourly WHERE domain_id = $1 AND stat_hour = $2",
    )
    .bind(domain_id)
    .bind(hour)
    .fetch_optional(&mut **tx)
    .await?;
    let m = merge_maps(existing.as_ref(), a);

    sqlx::query(
        r#"
        INSERT INTO domain_analytics_hourly
            (domain_id, stat_hour, total_requests, total_bandwidth,
             requests_2xx, requests_3xx, requests_4xx, requests_5xx,
             pageviews, bot_requests, rt_sum_ms, rt_count, rt_buckets,
             pages, referrers, browsers, os, devices, updated_at, v2, countries)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                $14, $15, $16, $17, $18, NOW(), true, $19)
        ON CONFLICT (domain_id, stat_hour) DO UPDATE SET
            total_requests  = domain_analytics_hourly.total_requests + EXCLUDED.total_requests,
            total_bandwidth = domain_analytics_hourly.total_bandwidth + EXCLUDED.total_bandwidth,
            requests_2xx    = domain_analytics_hourly.requests_2xx + EXCLUDED.requests_2xx,
            requests_3xx    = domain_analytics_hourly.requests_3xx + EXCLUDED.requests_3xx,
            requests_4xx    = domain_analytics_hourly.requests_4xx + EXCLUDED.requests_4xx,
            requests_5xx    = domain_analytics_hourly.requests_5xx + EXCLUDED.requests_5xx,
            pageviews       = domain_analytics_hourly.pageviews + EXCLUDED.pageviews,
            bot_requests    = domain_analytics_hourly.bot_requests + EXCLUDED.bot_requests,
            rt_sum_ms       = domain_analytics_hourly.rt_sum_ms + EXCLUDED.rt_sum_ms,
            rt_count        = domain_analytics_hourly.rt_count + EXCLUDED.rt_count,
            rt_buckets      = EXCLUDED.rt_buckets,
            pages           = EXCLUDED.pages,
            referrers       = EXCLUDED.referrers,
            browsers        = EXCLUDED.browsers,
            os              = EXCLUDED.os,
            devices         = EXCLUDED.devices,
            countries       = EXCLUDED.countries,
            updated_at      = NOW(),
            v2              = true
        "#,
    )
    .bind(domain_id)
    .bind(hour)
    .bind(a.requests)
    .bind(a.bandwidth)
    .bind(a.s2xx)
    .bind(a.s3xx)
    .bind(a.s4xx)
    .bind(a.s5xx)
    .bind(a.pageviews)
    .bind(a.bot_requests)
    .bind(a.rt_sum_ms.round() as i64)
    .bind(a.rt_count)
    .bind(&m.rt_buckets)
    .bind(&m.pages)
    .bind(&m.referrers)
    .bind(&m.browsers)
    .bind(&m.os)
    .bind(&m.devices)
    .bind(&m.countries)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Read complete lines from `offset` (at most `max_bytes`), parse them.
/// A last line without its newline (nginx still writing it) is left for
/// the next run. Returns the parsed lines and the new offset.
fn read_log_lines(path: &str, offset: u64, max_bytes: u64) -> Result<(Vec<LogLine>, u64), BoxErr> {
    let file = std::fs::File::open(path)?;
    // The file may have been rotated/truncated between the metadata check
    // and the open: start from the top then.
    let opened_size = file.metadata()?.len();
    let actual_offset = if offset > opened_size { 0 } else { offset };

    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(actual_offset))?;

    let mut out = Vec::new();
    let mut consumed = 0u64;
    let mut buf = Vec::new();
    while consumed < max_bytes {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 || buf.last() != Some(&b'\n') {
            break; // EOF, or a line still being written
        }
        consumed += n as u64;
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(l) = ac::parse_line(line) {
            out.push(l);
        }
    }
    Ok((out, actual_offset + consumed))
}

/// UPSERT the log offset record.
async fn update_offset(
    db: &PgPool,
    domain_id: Uuid,
    file_path: &str,
    byte_offset: i64,
    inode: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        INSERT INTO domain_log_offsets (domain_id, file_path, byte_offset, inode, last_parsed_at)
        VALUES ($1, $2, $3, $4, NOW())
        ON CONFLICT (domain_id) DO UPDATE SET
            file_path = EXCLUDED.file_path,
            byte_offset = EXCLUDED.byte_offset,
            inode = EXCLUDED.inode,
            last_parsed_at = NOW()
        "#,
    )
    .bind(domain_id)
    .bind(file_path)
    .bind(byte_offset)
    .bind(inode)
    .execute(db)
    .await?;
    Ok(())
}

/// Delete data older than the retention windows: hourly 14 days, daily
/// 400 days, visitor hashes 50 hours.
async fn cleanup_old_data(db: &PgPool) -> Result<(), BoxErr> {
    let hourly = sqlx::query(
        "DELETE FROM domain_analytics_hourly WHERE stat_hour < NOW() - INTERVAL '14 days'",
    )
    .execute(db)
    .await?;
    let daily =
        sqlx::query("DELETE FROM domain_analytics_daily WHERE stat_date < CURRENT_DATE - 400")
            .execute(db)
            .await?;
    let seen = sqlx::query(
        "DELETE FROM analytics_visitor_seen WHERE stat_hour < NOW() - INTERVAL '50 hours'",
    )
    .execute(db)
    .await?;

    if hourly.rows_affected() > 0 || daily.rows_affected() > 0 {
        tracing::info!(
            hourly = hourly.rows_affected(),
            daily = daily.rows_affected(),
            visitor_hashes = seen.rows_affected(),
            "Cleaned up old analytics data"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(ip: &str, path: &str, status: u16, ua: &str, referrer: &str) -> LogLine {
        ac::parse_line(&format!(
            r#"{ip} - - [16/Oct/2026:10:15:32 +0000] "GET {path} HTTP/1.1" {status} 100 "{referrer}" "{ua}" rt=0.050"#
        ))
        .unwrap()
    }

    const UA: &str = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/129.0 Safari/537.36";

    #[test]
    fn accumulates_pageviews_bots_and_maps() {
        let mut a = Accum::default();
        let lines = [
            line("1.1.1.1", "/", 200, UA, "https://www.google.com/"),
            line("1.1.1.1", "/app.css", 200, UA, "https://example.com/"),
            line("1.1.1.1", "/menu", 200, UA, "https://example.com/"),
            line("2.2.2.2", "/", 200, "Googlebot/2.1", "-"),
            line("3.3.3.3", "/missing", 404, UA, "-"),
        ];
        for l in &lines {
            a.add(l, &classify(l, "example.com"));
        }
        assert_eq!(a.requests, 5);
        assert_eq!(a.pageviews, 2);
        assert_eq!(a.bot_requests, 1);
        assert_eq!(a.s4xx, 1);
        // response times: people's page/API requests only (not the bot, not the CSS)
        assert_eq!(a.rt_count, 3);
        assert_eq!(a.rt_buckets[0], 3);
        assert_eq!(a.pages.get("/"), Some(&1));
        assert_eq!(a.pages.get("/menu"), Some(&1));
        assert_eq!(a.referrers.get("google.com"), Some(&1));
        assert_eq!(a.referrers.len(), 1, "internal referrers are not listed");
        let redirect = line("4.4.4.4", "/old", 301, UA, "-");
        let mut b = Accum::default();
        b.add(&redirect, &classify(&redirect, "example.com"));
        assert_eq!(b.pageviews, 0, "a redirect is not a page view");
        assert_eq!(b.rt_count, 1, "but it is a person's request: its time counts");
        assert_eq!(a.browsers.get("Chrome"), Some(&2));
        assert_eq!(a.devices.get("Desktop"), Some(&2));
        // No country set by the caller: every page view is "unknown".
        assert_eq!(a.countries.get(UNKNOWN_COUNTRY), Some(&2));
    }

    #[test]
    fn legacy_arrays_come_from_maps() {
        let pages = serde_json::json!({"/a": 3, "/b": 1});
        let urls = legacy_top_urls(&pages);
        assert_eq!(urls[0]["url"], "/a");
        assert_eq!(urls[0]["hits"], 3);
        let refs = legacy_top_referrers(&serde_json::json!({"(direct)": 9, "google.com": 2}));
        assert_eq!(refs.as_array().unwrap().len(), 1);
        assert_eq!(refs[0]["referrer"], "google.com");
    }
}
