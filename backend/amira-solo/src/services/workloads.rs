//! What uses the server: per-workload CPU / memory / network history
//! (Monitoring → Apps & services, the dashboard's "What uses the server").
//!
//! The Solo port of Amira Pro's `services::workloads` (same payloads, so the
//! two frontends stay alike). `tasks::workload_collector` writes
//! `workload_metrics` (migration 20261101002000): one row per workload per
//! minute (resolution 60, kept 48 h) and hourly averages (resolution 3600,
//! kept 30 days). This module reads it back, bucketed server-side so every
//! payload stays bounded whatever the range: ≤ 145 timeline points, ≤ 200
//! current workloads, 30-point sparklines for the top 40 only. No secrets:
//! names, the owner's username, domains and numbers.
//!
//! Differences from Pro, all from Solo's data model: Docker-page containers
//! have no domain column, so the domain a container serves is read from the
//! site's Nginx reverse proxy (`proxy_pass http://127.0.0.1:<port>`, the
//! world-readable files in `sites-available`); Compose services are named
//! `<domain>/<service>` by the collector (Solo keeps no stack table).

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;

/// Every kind the collector writes, in chart stacking order.
pub const KINDS: [&str; 10] =
    ["docker", "php", "node", "python", "account_other", "database", "web", "mail", "panel", "system"];

/// Workloads listed in `current.workloads`.
const MAX_CURRENT: usize = 200;
/// Workloads that get a sparkline.
const MAX_SPARKS: usize = 40;
/// Points of a sparkline.
const SPARK_POINTS: i64 = 30;

/// How a range is read: which resolution, how far back, bucket sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangePlan {
    pub resolution: i32,
    pub interval_secs: i64,
    pub bucket_secs: i64,
    pub spark_bucket_secs: i64,
}

/// `1h` | `24h` | `7d` | `30d`.
pub fn plan(range: &str) -> Option<RangePlan> {
    let (resolution, interval_secs, bucket_secs) = match range {
        "1h" => (60, 3_600, 60),
        "24h" => (60, 86_400, 600),
        "7d" => (3_600, 604_800, 7_200),
        "30d" => (3_600, 2_592_000, 21_600),
        _ => return None,
    };
    let spark_bucket_secs = (interval_secs / SPARK_POINTS).max(i64::from(resolution));
    Some(RangePlan { resolution, interval_secs, bucket_secs, spark_bucket_secs })
}

/// Start of the bucket `epoch` falls in.
pub fn bucket_start(epoch: i64, bucket_secs: i64) -> i64 {
    if bucket_secs <= 0 {
        return epoch;
    }
    epoch.div_euclid(bucket_secs) * bucket_secs
}

/// Every bucket start from `now - interval` through `now`.
pub fn bucket_range(now: i64, interval_secs: i64, bucket_secs: i64) -> Vec<i64> {
    let first = bucket_start(now - interval_secs, bucket_secs) + bucket_secs;
    let last = bucket_start(now, bucket_secs);
    if bucket_secs <= 0 || first > last {
        return vec![last];
    }
    (0..=((last - first) / bucket_secs)).map(|i| first + i * bucket_secs).collect()
}

// ── Response types ─────────────────────────────────────────────────────

/// One timeline bucket: averages per kind. `has_data` is false when no
/// sample fell in the bucket (daemon stopped) — charts draw a gap.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TimelinePoint {
    /// Bucket start, Unix seconds.
    pub t: i64,
    pub has_data: bool,
    /// Percent of one core per kind.
    pub cpu: BTreeMap<String, f64>,
    /// Bytes per kind.
    pub mem: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct KindTotal {
    pub kind: String,
    pub cpu_pct: f64,
    pub mem_bytes: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Workload {
    pub kind: String,
    pub account_id: Option<Uuid>,
    /// Panel username of the account (None: shared service or deleted account).
    pub account: Option<String>,
    pub name: String,
    pub domain: Option<String>,
    pub cpu_pct: f32,
    pub mem_bytes: i64,
    pub mem_limit_bytes: Option<i64>,
    pub net_rx_bps: Option<f64>,
    pub net_tx_bps: Option<f64>,
    /// CPU % per sparkline bucket (top workloads only).
    #[sqlx(skip)]
    pub spark: Option<Vec<f64>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Current {
    pub by_kind: Vec<KindTotal>,
    pub workloads: Vec<Workload>,
}

/// One container on the Docker section: every Docker-page app (running or
/// not) plus every Compose service / other container in the last sample.
#[derive(Debug, Clone, Serialize)]
pub struct ContainerUsage {
    /// `docker_containers.id` (None for Compose services and unknown containers).
    pub id: Option<Uuid>,
    pub account_id: Option<Uuid>,
    pub account: Option<String>,
    pub name: String,
    /// `app` (Docker page), `compose` (stack service) or `other`.
    pub source: String,
    pub image: Option<String>,
    pub status: Option<String>,
    pub domain: Option<String>,
    /// Plan / app limits (percent of one core, MB) as configured.
    pub cpu_limit_pct: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    /// Live figures from the last sample (None: not running / no sample).
    pub cpu_pct: Option<f32>,
    pub mem_bytes: Option<i64>,
    /// cgroup limit from the last sample.
    pub mem_limit_bytes: Option<i64>,
    pub net_rx_bps: Option<f64>,
    pub net_tx_bps: Option<f64>,
    pub spark: Option<Vec<f64>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkloadsOverview {
    pub range: String,
    pub resolution_secs: i32,
    pub bucket_secs: i64,
    pub spark_bucket_secs: i64,
    /// CPU cores (100 % per core).
    pub cores: u32,
    pub mem_total_bytes: u64,
    pub sampled_at: Option<DateTime<Utc>>,
    pub kinds: Vec<&'static str>,
    pub timeline: Vec<TimelinePoint>,
    pub current: Current,
    pub containers: Vec<ContainerUsage>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkloadsSummary {
    pub cores: u32,
    pub mem_total_bytes: u64,
    pub sampled_at: Option<DateTime<Utc>>,
    pub by_kind: Vec<KindTotal>,
    pub top: Vec<Workload>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SeriesPoint {
    pub t: i64,
    pub cpu_pct: f64,
    pub cpu_peak_pct: f64,
    pub mem_bytes: f64,
    pub mem_peak_bytes: f64,
    pub net_rx_bps: Option<f64>,
    pub net_tx_bps: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkloadSeries {
    pub range: String,
    pub bucket_secs: i64,
    pub kind: String,
    pub account_id: Option<Uuid>,
    pub name: String,
    pub points: Vec<SeriesPoint>,
}

#[derive(Debug, Deserialize)]
pub struct RangeQuery {
    #[serde(default = "default_range")]
    pub range: String,
}

#[derive(Debug, Deserialize)]
pub struct SeriesQuery {
    #[serde(default = "default_range")]
    pub range: String,
    pub kind: String,
    pub name: String,
    pub account_id: Option<Uuid>,
}

fn default_range() -> String {
    "24h".to_owned()
}

// ── Pure helpers ───────────────────────────────────────────────────────

/// Pivot (bucket, kind, cpu, mem) rows into one point per bucket, filling
/// buckets without samples with `has_data = false`. Rows outside `buckets`
/// are dropped.
pub fn build_timeline(rows: &[(i64, String, f64, f64)], buckets: &[i64]) -> Vec<TimelinePoint> {
    let mut by_bucket: HashMap<i64, TimelinePoint> = HashMap::new();
    for (b, kind, cpu, mem) in rows {
        let p = by_bucket.entry(*b).or_insert_with(|| TimelinePoint {
            t: *b,
            has_data: true,
            cpu: BTreeMap::new(),
            mem: BTreeMap::new(),
        });
        *p.cpu.entry(kind.clone()).or_default() += round2(*cpu);
        *p.mem.entry(kind.clone()).or_default() += mem.round();
    }
    buckets
        .iter()
        .map(|b| {
            by_bucket.remove(b).unwrap_or(TimelinePoint { t: *b, has_data: false, cpu: BTreeMap::new(), mem: BTreeMap::new() })
        })
        .collect()
}

/// Values per bucket for a sparkline; missing buckets are 0 (not running).
pub fn fill_spark(points: &HashMap<i64, f64>, buckets: &[i64]) -> Vec<f64> {
    buckets.iter().map(|b| round2(points.get(b).copied().unwrap_or(0.0))).collect()
}

/// Totals per kind in [`KINDS`] order (kinds without workloads omitted).
pub fn kind_totals(workloads: &[Workload]) -> Vec<KindTotal> {
    let mut m: HashMap<&str, (f64, i64)> = HashMap::new();
    for w in workloads {
        let e = m.entry(w.kind.as_str()).or_default();
        e.0 += f64::from(w.cpu_pct);
        e.1 = e.1.saturating_add(w.mem_bytes);
    }
    KINDS
        .iter()
        .filter_map(|k| m.get(k).map(|(c, b)| KindTotal { kind: (*k).to_owned(), cpu_pct: round2(*c), mem_bytes: *b }))
        .collect()
}

/// Workloads that get a sparkline: the top by CPU and the top by memory.
fn spark_keys(workloads: &[Workload]) -> Vec<(String, Option<Uuid>, String)> {
    let mut by_cpu: Vec<&Workload> = workloads.iter().collect();
    by_cpu.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
    let mut by_mem: Vec<&Workload> = workloads.iter().collect();
    by_mem.sort_by(|a, b| b.mem_bytes.cmp(&a.mem_bytes));
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for w in by_cpu.iter().take(MAX_SPARKS / 2).chain(by_mem.iter().take(MAX_SPARKS / 2)) {
        let key = (w.kind.clone(), w.account_id, w.name.clone());
        if seen.insert(key.clone()) {
            out.push(key);
        }
    }
    // Every container gets one (the Docker section shows them all).
    for w in workloads.iter().filter(|w| w.kind == "docker") {
        let key = (w.kind.clone(), w.account_id, w.name.clone());
        if out.len() >= MAX_SPARKS * 2 {
            break;
        }
        if seen.insert(key.clone()) {
            out.push(key);
        }
    }
    out
}

/// The app port of a reverse-proxy server block
/// (`proxy_pass http://127.0.0.1:<port>;`, services::nginx). `None` for a
/// PHP / static site.
pub fn proxy_port(config: &str) -> Option<u16> {
    config.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("proxy_pass http://127.0.0.1:")?;
        rest.trim_end_matches(';').split(['/', ';']).next()?.trim().parse().ok()
    })
}

/// The site a Compose service belongs to: `<domain>/<service>` names whose
/// domain is one of the panel's.
pub fn compose_domain<'a>(name: &'a str, domains: &HashSet<String>) -> Option<&'a str> {
    let (stack, _) = name.split_once('/')?;
    domains.contains(stack).then_some(stack)
}

/// app port → domain from the Nginx site files (`<domain>.conf`). Files the
/// panel cannot read are skipped: the domain column is only a label.
async fn proxy_domains(sites_available: &str) -> HashMap<u16, String> {
    if crate::services::webserver::is_miraserve() {
        return crate::services::webserver::miraserve::proxy_ports().await;
    }
    let mut out = HashMap::new();
    let Ok(mut dir) = tokio::fs::read_dir(sites_available).await else { return out };
    while let Ok(Some(entry)) = dir.next_entry().await {
        let file = entry.file_name();
        let Some(domain) = file.to_str().and_then(|f| f.strip_suffix(".conf")) else { continue };
        if domain.is_empty() || domain.len() > 253 || !domain.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
            continue;
        }
        let Ok(meta) = entry.metadata().await else { continue };
        if !meta.is_file() || meta.len() > 256 * 1024 {
            continue;
        }
        if let Ok(conf) = tokio::fs::read_to_string(entry.path()).await {
            if let Some(port) = proxy_port(&conf) {
                out.entry(port).or_insert_with(|| domain.to_owned());
            }
        }
    }
    out
}

/// Where the collector's names meet the panel's records: each container's
/// port (for its domain) and every domain name.
struct Labels {
    /// (account id, container name) → domain served through the proxy.
    container_domains: HashMap<(Uuid, String), String>,
    domains: HashSet<String>,
}

async fn labels(db: &PgPool, sites_available: &str) -> Result<Labels, AppError> {
    let ports = proxy_domains(sites_available).await;
    let rows: Vec<(Uuid, String, Option<i32>)> = sqlx::query_as(
        "SELECT account_id, name, port FROM docker_containers WHERE COALESCE(status, 'created') != 'deleted'",
    )
    .fetch_all(db)
    .await?;
    let container_domains = rows
        .into_iter()
        .filter_map(|(a, n, port)| {
            let port = u16::try_from(port?).ok()?;
            ports.get(&port).map(|d| ((a, n), d.clone()))
        })
        .collect();
    let domains: HashSet<String> = sqlx::query_scalar::<_, String>("SELECT domain::text FROM domains")
        .fetch_all(db)
        .await?
        .into_iter()
        .collect();
    Ok(Labels { container_domains, domains })
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// CPU cores (cpuN lines of /proc/stat) and MemTotal.
async fn host_capacity() -> (u32, u64) {
    let cores = tokio::fs::read_to_string("/proc/stat")
        .await
        .map(|s| {
            s.lines()
                .filter(|l| l.starts_with("cpu") && l.as_bytes().get(3).is_some_and(u8::is_ascii_digit))
                .count() as u32
        })
        .unwrap_or(0)
        .max(1);
    let mem = tokio::fs::read_to_string("/proc/meminfo")
        .await
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        })
        .map(|kb| kb * 1024)
        .unwrap_or(0);
    (cores, mem)
}

// ── Queries ────────────────────────────────────────────────────────────

async fn latest_sample(db: &PgPool) -> Result<Option<DateTime<Utc>>, AppError> {
    Ok(sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
        "SELECT MAX(recorded_at) FROM workload_metrics WHERE resolution = 60",
    )
    .fetch_one(db)
    .await?)
}

/// Workloads of one sample, busiest first, with the account username and
/// the domain an app / container / Compose service serves.
async fn sample_workloads(db: &PgPool, at: DateTime<Utc>, labels: &Labels) -> Result<Vec<Workload>, AppError> {
    let mut rows: Vec<Workload> = sqlx::query_as(
        "SELECT m.kind, m.account_id, a.username::text AS account, m.name, \
                CASE \
                  WHEN m.kind IN ('node', 'python', 'account_other') THEN COALESCE( \
                    (SELECT d.domain FROM apps ap JOIN domains d ON d.id = ap.domain_id \
                      WHERE ap.account_id = m.account_id AND ap.name = m.name LIMIT 1), \
                    (SELECT d.domain FROM domains d WHERE d.account_id = m.account_id AND d.domain = m.name LIMIT 1)) \
                END::text AS domain, \
                m.cpu_pct, m.mem_bytes, m.mem_limit_bytes, m.net_rx_bps, m.net_tx_bps \
         FROM workload_metrics m LEFT JOIN accounts a ON a.id = m.account_id \
         WHERE m.resolution = 60 AND m.recorded_at = $1 \
         ORDER BY m.cpu_pct DESC, m.mem_bytes DESC",
    )
    .bind(at)
    .fetch_all(db)
    .await?;
    for w in &mut rows {
        w.cpu_pct = (w.cpu_pct * 100.0).round() / 100.0;
        if w.kind == "docker" && w.domain.is_none() {
            w.domain = w
                .account_id
                .and_then(|a| labels.container_domains.get(&(a, w.name.clone())).cloned())
                .or_else(|| compose_domain(&w.name, &labels.domains).map(str::to_owned));
        }
    }
    Ok(rows)
}

/// Light summary for the dashboard card.
pub async fn summary(db: &PgPool, sites_available: &str, top: usize) -> Result<WorkloadsSummary, AppError> {
    let (cores, mem_total_bytes) = host_capacity().await;
    let sampled_at = latest_sample(db).await?;
    let workloads = match sampled_at {
        Some(at) => sample_workloads(db, at, &labels(db, sites_available).await?).await?,
        None => Vec::new(),
    };
    Ok(WorkloadsSummary {
        cores,
        mem_total_bytes,
        sampled_at,
        by_kind: kind_totals(&workloads),
        top: workloads.into_iter().take(top.clamp(1, 20)).collect(),
    })
}

/// Everything the Apps & services section shows for `range`.
pub async fn overview(db: &PgPool, sites_available: &str, range: &str) -> Result<WorkloadsOverview, AppError> {
    let p = plan(range).ok_or_else(|| AppError::Validation("range must be 1h, 24h, 7d or 30d".to_owned()))?;
    let (cores, mem_total_bytes) = host_capacity().await;
    let now = Utc::now();
    let since = now - chrono::Duration::seconds(p.interval_secs);
    let buckets = bucket_range(now.timestamp(), p.interval_secs, p.bucket_secs);

    // Kind totals per bucket: summed per sample, then averaged over the
    // samples IN THE BUCKET (a kind missing from a sample counts as 0).
    let rows: Vec<(i64, String, f64, f64)> = sqlx::query_as(
        "WITH s AS ( \
             SELECT recorded_at, kind, SUM(cpu_pct)::float8 AS cpu, SUM(mem_bytes)::float8 AS mem \
             FROM workload_metrics WHERE resolution = $1 AND recorded_at >= $2 \
             GROUP BY recorded_at, kind), \
         b AS ( \
             SELECT (floor(extract(epoch FROM recorded_at) / $3::float8) * $3::float8)::bigint AS bucket, \
                    recorded_at, kind, cpu, mem FROM s), \
         n AS (SELECT bucket, COUNT(DISTINCT recorded_at)::float8 AS samples FROM b GROUP BY bucket) \
         SELECT b.bucket, b.kind, SUM(b.cpu) / n.samples, SUM(b.mem) / n.samples \
         FROM b JOIN n USING (bucket) \
         GROUP BY b.bucket, b.kind, n.samples ORDER BY b.bucket",
    )
    .bind(p.resolution)
    .bind(since)
    .bind(p.bucket_secs as f64)
    .fetch_all(db)
    .await?;
    let timeline = build_timeline(&rows, &buckets);

    let sampled_at = latest_sample(db).await?;
    let labels = labels(db, sites_available).await?;
    let mut workloads = match sampled_at {
        Some(at) => sample_workloads(db, at, &labels).await?,
        None => Vec::new(),
    };
    let by_kind = kind_totals(&workloads);

    // Sparklines for the busiest workloads and every container.
    let keys = spark_keys(&workloads);
    let spark_buckets = bucket_range(now.timestamp(), p.interval_secs, p.spark_bucket_secs);
    let mut sparks: HashMap<(String, Option<Uuid>, String), HashMap<i64, f64>> = HashMap::new();
    if !keys.is_empty() {
        let kinds: Vec<&str> = keys.iter().map(|k| k.0.as_str()).collect();
        let names: Vec<&str> = keys.iter().map(|k| k.2.as_str()).collect();
        let spark_rows: Vec<(String, Option<Uuid>, String, i64, f64)> = sqlx::query_as(
            "SELECT m.kind, m.account_id, m.name, \
                    (floor(extract(epoch FROM m.recorded_at) / $3::float8) * $3::float8)::bigint AS bucket, \
                    AVG(m.cpu_pct)::float8 \
             FROM workload_metrics m \
             JOIN (SELECT DISTINCT k, n FROM UNNEST($4::text[], $5::text[]) AS t(k, n)) w \
               ON w.k = m.kind AND w.n = m.name \
             WHERE m.resolution = $1 AND m.recorded_at >= $2 \
             GROUP BY 1, 2, 3, 4",
        )
        .bind(p.resolution)
        .bind(since)
        .bind(p.spark_bucket_secs as f64)
        .bind(&kinds)
        .bind(&names)
        .fetch_all(db)
        .await?;
        for (kind, account_id, name, bucket, cpu) in spark_rows {
            sparks.entry((kind, account_id, name)).or_default().insert(bucket, cpu);
        }
    }
    let wanted: HashSet<_> = keys.into_iter().collect();
    for w in &mut workloads {
        let key = (w.kind.clone(), w.account_id, w.name.clone());
        if wanted.contains(&key) {
            w.spark = Some(fill_spark(sparks.get(&key).unwrap_or(&HashMap::new()), &spark_buckets));
        }
    }

    let containers = container_usage(db, &workloads, &labels).await?;
    workloads.truncate(MAX_CURRENT);

    Ok(WorkloadsOverview {
        range: range.to_owned(),
        resolution_secs: p.resolution,
        bucket_secs: p.bucket_secs,
        spark_bucket_secs: p.spark_bucket_secs,
        cores,
        mem_total_bytes,
        sampled_at,
        kinds: KINDS.to_vec(),
        timeline,
        current: Current { by_kind, workloads },
        containers,
    })
}

#[derive(sqlx::FromRow)]
struct ContainerRow {
    id: Uuid,
    account_id: Uuid,
    account: Option<String>,
    name: String,
    image: String,
    status: Option<String>,
    cpu_limit_pct: Option<i32>,
    memory_limit_mb: Option<i32>,
}

/// Docker-page apps joined with the last sample, then every other container
/// row of the sample (Compose services, containers the panel did not make).
async fn container_usage(db: &PgPool, workloads: &[Workload], labels: &Labels) -> Result<Vec<ContainerUsage>, AppError> {
    let rows: Vec<ContainerRow> = sqlx::query_as(
        "SELECT c.id, c.account_id, a.username::text AS account, c.name, c.image, c.status, \
                c.cpu_limit_pct, c.memory_limit_mb \
         FROM docker_containers c LEFT JOIN accounts a ON a.id = c.account_id \
         WHERE COALESCE(c.status, 'created') != 'deleted' \
         ORDER BY c.name",
    )
    .fetch_all(db)
    .await?;

    let live: HashMap<(Option<Uuid>, &str), &Workload> =
        workloads.iter().filter(|w| w.kind == "docker").map(|w| ((w.account_id, w.name.as_str()), w)).collect();
    let mut used: HashSet<(Option<Uuid>, String)> = HashSet::new();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let key = (Some(r.account_id), r.name.as_str());
        let w = live.get(&key).copied();
        if w.is_some() {
            used.insert((Some(r.account_id), r.name.clone()));
        }
        let domain = labels.container_domains.get(&(r.account_id, r.name.clone())).cloned();
        out.push(ContainerUsage {
            id: Some(r.id),
            account_id: Some(r.account_id),
            account: r.account,
            name: r.name.clone(),
            source: "app".to_owned(),
            image: Some(r.image),
            status: r.status,
            domain,
            cpu_limit_pct: r.cpu_limit_pct,
            memory_limit_mb: r.memory_limit_mb,
            cpu_pct: w.map(|w| w.cpu_pct),
            mem_bytes: w.map(|w| w.mem_bytes),
            mem_limit_bytes: w.and_then(|w| w.mem_limit_bytes),
            net_rx_bps: w.and_then(|w| w.net_rx_bps),
            net_tx_bps: w.and_then(|w| w.net_tx_bps),
            spark: w.and_then(|w| w.spark.clone()),
        });
    }
    for w in workloads.iter().filter(|w| w.kind == "docker") {
        if used.contains(&(w.account_id, w.name.clone())) {
            continue;
        }
        // The collector names Compose services `<stack>/<service>`.
        let compose = w.name.contains('/');
        out.push(ContainerUsage {
            id: None,
            account_id: w.account_id,
            account: w.account.clone(),
            name: w.name.clone(),
            source: if compose { "compose" } else { "other" }.to_owned(),
            image: None,
            status: Some("running".to_owned()),
            domain: w.domain.clone(),
            cpu_limit_pct: None,
            memory_limit_mb: None,
            cpu_pct: Some(w.cpu_pct),
            mem_bytes: Some(w.mem_bytes),
            mem_limit_bytes: w.mem_limit_bytes,
            net_rx_bps: w.net_rx_bps,
            net_tx_bps: w.net_tx_bps,
            spark: w.spark.clone(),
        });
    }
    Ok(out)
}

/// One workload's history for the drill-down chart.
pub async fn series(db: &PgPool, q: &SeriesQuery) -> Result<WorkloadSeries, AppError> {
    let p = plan(&q.range).ok_or_else(|| AppError::Validation("range must be 1h, 24h, 7d or 30d".to_owned()))?;
    if !KINDS.contains(&q.kind.as_str()) {
        return Err(AppError::Validation("unknown workload kind".to_owned()));
    }
    if q.name.is_empty() || q.name.len() > 160 {
        return Err(AppError::Validation("invalid workload name".to_owned()));
    }
    let now = Utc::now();
    let since = now - chrono::Duration::seconds(p.interval_secs);
    let rows: Vec<(i64, f64, f64, f64, f64, Option<f64>, Option<f64>)> = sqlx::query_as(
        "SELECT (floor(extract(epoch FROM recorded_at) / $3::float8) * $3::float8)::bigint AS bucket, \
                AVG(cpu_pct)::float8, MAX(cpu_peak_pct)::float8, AVG(mem_bytes)::float8, MAX(mem_peak_bytes)::float8, \
                AVG(net_rx_bps), AVG(net_tx_bps) \
         FROM workload_metrics \
         WHERE resolution = $1 AND recorded_at >= $2 AND kind = $4 AND name = $5 \
           AND account_id IS NOT DISTINCT FROM $6 \
         GROUP BY 1 ORDER BY 1",
    )
    .bind(p.resolution)
    .bind(since)
    .bind(p.bucket_secs as f64)
    .bind(&q.kind)
    .bind(&q.name)
    .bind(q.account_id)
    .fetch_all(db)
    .await?;
    Ok(WorkloadSeries {
        range: q.range.clone(),
        bucket_secs: p.bucket_secs,
        kind: q.kind.clone(),
        account_id: q.account_id,
        name: q.name.clone(),
        points: rows
            .into_iter()
            .map(|(t, c, cp, m, mp, rx, tx)| SeriesPoint {
                t,
                cpu_pct: round2(c),
                cpu_peak_pct: round2(cp),
                mem_bytes: m.round(),
                mem_peak_bytes: mp.round(),
                net_rx_bps: rx.map(f64::round),
                net_tx_bps: tx.map(f64::round),
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_are_bounded() {
        for r in ["1h", "24h", "7d", "30d"] {
            let p = plan(r).unwrap();
            let points = p.interval_secs / p.bucket_secs;
            assert!(points <= 144, "{r}: {points} timeline points");
            assert_eq!(p.bucket_secs % i64::from(p.resolution), 0, "{r}: bucket is a whole number of rows");
            assert!(p.interval_secs / p.spark_bucket_secs <= SPARK_POINTS);
        }
        assert_eq!(plan("1h").unwrap().resolution, 60);
        assert_eq!(plan("24h").unwrap().resolution, 60);
        // 7d/30d read the hourly rollup (minute rows are only kept 48 h).
        assert_eq!(plan("7d").unwrap().resolution, 3600);
        assert_eq!(plan("30d").unwrap().resolution, 3600);
        assert!(plan("2h").is_none());
        assert!(plan("").is_none());
    }

    #[test]
    fn buckets_floor_and_cover_the_range() {
        assert_eq!(bucket_start(1_000, 600), 600);
        assert_eq!(bucket_start(1_200, 600), 1_200);
        assert_eq!(bucket_start(-1, 600), -600);
        let b = bucket_range(36_000 + 59, 3_600, 60);
        assert_eq!(b.len(), 60);
        assert_eq!(*b.last().unwrap(), 36_000);
        assert_eq!(b[0], 36_000 - 59 * 60);
        assert!(b.windows(2).all(|w| w[1] - w[0] == 60));
        let day = bucket_range(1_700_000_123, 86_400, 600);
        assert_eq!(day.len(), 144);
    }

    #[test]
    fn timeline_pivots_and_marks_gaps() {
        let rows = vec![
            (60, "php".to_owned(), 12.345, 1000.4),
            (60, "docker".to_owned(), 50.0, 2000.0),
            (180, "php".to_owned(), 1.0, 10.0),
            (9_999, "php".to_owned(), 1.0, 10.0), // outside the range
        ];
        let t = build_timeline(&rows, &[60, 120, 180]);
        assert_eq!(t.len(), 3);
        assert!(t[0].has_data);
        assert_eq!(t[0].cpu["php"], 12.35);
        assert_eq!(t[0].mem["php"], 1000.0);
        assert_eq!(t[0].cpu["docker"], 50.0);
        assert!(!t[1].has_data, "no sample in the bucket");
        assert!(t[1].cpu.is_empty());
        assert_eq!(t[2].t, 180);
        assert_eq!(t[2].cpu.len(), 1);
    }

    #[test]
    fn sparks_fill_missing_buckets_with_zero() {
        let m: HashMap<i64, f64> = [(10, 5.555), (30, 1.0)].into_iter().collect();
        assert_eq!(fill_spark(&m, &[10, 20, 30]), vec![5.56, 0.0, 1.0]);
    }

    fn w(kind: &str, name: &str, cpu: f32, mem: i64) -> Workload {
        Workload {
            kind: kind.into(),
            account_id: None,
            account: None,
            name: name.into(),
            domain: None,
            cpu_pct: cpu,
            mem_bytes: mem,
            mem_limit_bytes: None,
            net_rx_bps: None,
            net_tx_bps: None,
            spark: None,
        }
    }

    #[test]
    fn kind_totals_follow_stacking_order() {
        let ws = vec![w("system", "Other", 1.0, 5), w("php", "PHP", 10.0, 100), w("php", "PHP", 5.0, 50), w("docker", "a", 2.5, 7)];
        let t = kind_totals(&ws);
        assert_eq!(t.iter().map(|k| k.kind.as_str()).collect::<Vec<_>>(), vec!["docker", "php", "system"]);
        assert_eq!(t[1].cpu_pct, 15.0);
        assert_eq!(t[1].mem_bytes, 150);
    }

    #[test]
    fn proxy_ports_are_read_from_site_blocks() {
        let proxy = "server {\n    listen 443 ssl;\n    location / {\n        proxy_pass http://127.0.0.1:13501;\n    }\n}\n";
        assert_eq!(proxy_port(proxy), Some(13501));
        assert_eq!(proxy_port("        proxy_pass http://127.0.0.1:3000/;"), Some(3000));
        let php = "server {\n    root /home/usr_admin/public_html/a.com;\n    location ~ \\.php$ { fastcgi_pass unix:/run/php/x.sock; }\n}";
        assert_eq!(proxy_port(php), None);
        assert_eq!(proxy_port("proxy_pass http://10.0.0.5:80;"), None);
        assert_eq!(proxy_port("proxy_pass http://127.0.0.1:notaport;"), None);
    }

    #[test]
    fn compose_services_map_to_their_site() {
        let domains: HashSet<String> = ["example-apps.com".to_owned()].into_iter().collect();
        assert_eq!(compose_domain("example-apps.com/api", &domains), Some("example-apps.com"));
        assert_eq!(compose_domain("other-stack/web", &domains), None);
        assert_eq!(compose_domain("example-apps.com", &domains), None);
    }

    #[test]
    fn spark_keys_take_top_cpu_mem_and_containers() {
        let mut ws: Vec<Workload> = (0..100).map(|i| w("php", &format!("p{i}"), i as f32, 100 - i)).collect();
        ws.push(w("docker", "idle-container", 0.0, 0));
        let keys = spark_keys(&ws);
        assert!(keys.iter().any(|k| k.2 == "p99"), "busiest CPU");
        assert!(keys.iter().any(|k| k.2 == "p0"), "biggest memory");
        assert!(keys.iter().any(|k| k.2 == "idle-container"));
        assert!(keys.len() <= MAX_SPARKS + 1);
    }
}
