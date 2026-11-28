//! Cloudflare zones page (Solo): every zone the global token can reach,
//! which panel domains live under each, linking and unlinking,
//! preview-then-apply sync, and the ownership ledger
//! (`cf_record_ownership`) that domain deletion uses to clean up only what
//! the panel wrote. Same rules as Amira Pro's `cloudflare_zones`.
//!
//! Safety rules (shared with `cloudflare_setup::auto_setup_cf_for_new_domain`):
//! - a record Cloudflare already has with the same content is adopted, never
//!   duplicated;
//! - a name that already holds something else (another A/AAAA, a CNAME, any
//!   MX, another SPF/DMARC/DKIM policy) is left unchanged and reported;
//! - only records the panel already manages (`dns_records.cf_record_id`) are
//!   ever rewritten;
//! - unlinking never deletes anything at Cloudflare;
//! - domain deletion removes only ledger records, only when their content is
//!   still what the panel wrote, and from an SPF record only the panel's own
//!   mechanisms.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppError;
use crate::models::cloudflare::{CfCreateRecord, CfDnsRecord, GlobalCfConfig};
use crate::models::domain::Domain;
use crate::services::cloudflare_token::{envelope_error_kind, CfErrorKind};
use crate::services::{cloudflare, cloudflare_setup, crypto};

/// The token source every Solo response names (one global token).
pub const SOURCE: &str = "global";

/// Never follow more pages than this (50 per page → 20 000 zones).
const MAX_PAGES: u64 = 400;
/// Zone lists are cached per token this long (the page, the zone picker and
/// the MCP tool all ask for them).
const CACHE_TTL: Duration = Duration::from_secs(120);
/// Record counts are fetched for every zone only up to this many zones (one
/// request each); bigger accounts get counts for zones with panel domains.
const COUNT_ALL_LIMIT: usize = 100;

// ── Pagination ─────────────────────────────────────────────────────────

/// The page after `current`, from Cloudflare's `result_info`, or `None` on
/// the last page. Falls back to `total_count / per_page` when
/// `total_pages` is absent.
#[must_use]
pub fn next_page(info: Option<&Value>, current: u32) -> Option<u32> {
    let info = info?;
    let total_pages = info.get("total_pages").and_then(Value::as_u64).or_else(|| {
        let total = info.get("total_count")?.as_u64()?;
        let per = info.get("per_page")?.as_u64()?.max(1);
        Some(total.div_ceil(per))
    })?;
    let page = info
        .get("page")
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(current))
        .max(u64::from(current));
    (page < total_pages && page < MAX_PAGES).then(|| u32::try_from(page + 1).unwrap_or(u32::MAX))
}

// ── Zones ──────────────────────────────────────────────────────────────

/// A zone as the page shows it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ZoneInfo {
    pub id: String,
    pub name: String,
    /// active | pending | initializing | moved | deleted | deactivated
    pub status: String,
    pub paused: bool,
    /// full | partial | secondary
    pub zone_type: String,
    pub plan: String,
    /// The nameservers Cloudflare assigned.
    pub name_servers: Vec<String>,
    pub original_name_servers: Vec<String>,
    /// The token's effective permissions on this zone.
    pub permissions: Vec<String>,
    pub account_id: Option<String>,
    pub account_name: Option<String>,
}

impl ZoneInfo {
    /// Parse one element of `GET /zones`.
    #[must_use]
    pub fn from_json(v: &Value) -> Option<Self> {
        let s = |p: &str| v.pointer(p).and_then(Value::as_str).map(str::to_owned);
        let list = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                .unwrap_or_default()
        };
        Some(Self {
            id: s("/id")?,
            name: s("/name")?.to_ascii_lowercase(),
            status: s("/status").unwrap_or_default(),
            paused: v.get("paused").and_then(Value::as_bool).unwrap_or(false),
            zone_type: s("/type").unwrap_or_else(|| "full".to_owned()),
            plan: s("/plan/name").unwrap_or_default(),
            name_servers: list("name_servers"),
            original_name_servers: list("original_name_servers"),
            permissions: list("permissions"),
            account_id: s("/account/id"),
            account_name: s("/account/name"),
        })
    }

    /// Cloudflare marks a full zone `active` once the registrar points the
    /// domain at the assigned nameservers; `pending` means they are not set
    /// yet and nothing in the zone is live.
    #[must_use]
    pub fn ns_ok(&self) -> bool {
        self.status == "active"
    }

    /// The token may write records here (unknown when Cloudflare sent no
    /// permission list, which only happens for odd token types).
    #[must_use]
    pub fn can_edit_dns(&self) -> bool {
        self.permissions.is_empty() || self.permissions.iter().any(|p| p == "#dns_records:edit")
    }
}

fn norm_host(h: &str) -> String {
    h.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// `domain` is the zone apex or a name below it.
#[must_use]
pub fn in_zone(domain: &str, zone: &str) -> bool {
    let (d, z) = (norm_host(domain), norm_host(zone));
    !z.is_empty() && (d == z || d.ends_with(&format!(".{z}")))
}

/// The most specific zone `domain` lives in.
#[must_use]
pub fn zone_for<'a>(zones: &'a [ZoneInfo], domain: &str) -> Option<&'a ZoneInfo> {
    zones.iter().filter(|z| in_zone(domain, &z.name)).max_by_key(|z| z.name.len())
}

/// The zone the panel would use for a new domain: like
/// `cloudflare_setup::find_cf_zone_for_domain`, active zones only.
#[must_use]
pub fn active_zone_for<'a>(zones: &'a [ZoneInfo], domain: &str) -> Option<&'a ZoneInfo> {
    zones
        .iter()
        .filter(|z| z.status == "active" && in_zone(domain, &z.name))
        .max_by_key(|z| z.name.len())
}

/// Why listing zones failed, in the operator's terms.
#[derive(Debug, Clone, Serialize)]
pub struct ZoneFetchError {
    pub message: String,
    pub ip_blocked: bool,
    pub blocked_ip: Option<String>,
}

/// Every zone of the token, all pages.
pub async fn fetch_zones(http: &reqwest::Client, token: &str) -> Result<Vec<ZoneInfo>, ZoneFetchError> {
    let mut out = Vec::new();
    let mut page = 1u32;
    loop {
        let env = cloudflare::get_envelope(http, token, &format!("/zones?per_page=50&page={page}"))
            .await
            .map_err(|e| ZoneFetchError { message: e.to_string(), ip_blocked: false, blocked_ip: None })?;
        if !env.success {
            let (ip_blocked, blocked_ip) = match envelope_error_kind(&env) {
                CfErrorKind::IpBlocked(ip) => (true, ip),
                _ => (false, None),
            };
            return Err(ZoneFetchError {
                message: format!("Cloudflare refused to list zones ({})", env.error_text()),
                ip_blocked,
                blocked_ip,
            });
        }
        if let Some(Value::Array(items)) = &env.result {
            out.extend(items.iter().filter_map(ZoneInfo::from_json));
        }
        match next_page(env.result_info.as_ref(), page) {
            Some(next) => page = next,
            None => break,
        }
    }
    Ok(out)
}

#[derive(Clone)]
struct CachedZones {
    at: Instant,
    fetched: DateTime<Utc>,
    zones: Arc<Vec<ZoneInfo>>,
    counts: Arc<HashMap<String, u64>>,
}

fn cache() -> &'static DashMap<String, CachedZones> {
    static CACHE: OnceLock<DashMap<String, CachedZones>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

fn token_key(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Forget the cached zone list of a token (after a link or a token change).
pub fn invalidate_cache(token: &str) {
    cache().remove(&token_key(token));
}

/// Zones of `token`, from the cache when fresh.
async fn zones_cached(
    http: &reqwest::Client,
    token: &str,
    refresh: bool,
) -> Result<(Arc<Vec<ZoneInfo>>, Arc<HashMap<String, u64>>, DateTime<Utc>), ZoneFetchError> {
    let key = token_key(token);
    if !refresh {
        if let Some(c) = cache().get(&key) {
            if c.at.elapsed() < CACHE_TTL {
                return Ok((c.zones.clone(), c.counts.clone(), c.fetched));
            }
        }
    }
    let zones = Arc::new(fetch_zones(http, token).await?);
    let entry = CachedZones { at: Instant::now(), fetched: Utc::now(), zones: zones.clone(), counts: Arc::new(HashMap::new()) };
    cache().insert(key, entry.clone());
    Ok((zones, entry.counts, entry.fetched))
}

/// Record counts for `zone_ids`, cached alongside the zone list (at most
/// eight requests in flight).
async fn record_counts(http: &reqwest::Client, token: &str, zone_ids: &[String]) -> HashMap<String, u64> {
    let key = token_key(token);
    let known: HashMap<String, u64> = cache().get(&key).map(|c| (*c.counts).clone()).unwrap_or_default();
    let missing: Vec<String> = zone_ids.iter().filter(|id| !known.contains_key(*id)).cloned().collect();
    let mut all = known;
    for chunk in missing.chunks(8) {
        let mut set = tokio::task::JoinSet::new();
        for id in chunk {
            let (http, token, id) = (http.clone(), token.to_owned(), id.clone());
            set.spawn(async move {
                let n = cloudflare::zone_record_count(&http, &token, &id).await.ok().flatten();
                n.map(|n| (id, n))
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(Some((id, n))) = res {
                all.insert(id, n);
            }
        }
    }
    if let Some(mut c) = cache().get_mut(&key) {
        c.counts = Arc::new(all.clone());
    }
    all
}

// ── Records: normalisation and kinds ─────────────────────────────────────

/// TXT strings joined (long records come back as several quoted chunks;
/// Cloudflare returns some TXT contents quoted and some bare).
#[must_use]
pub fn unquote_txt(raw: &str) -> String {
    let t = raw.trim();
    if !t.starts_with('"') {
        return t.to_owned();
    }
    t.split('"')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s)
        .collect::<String>()
}

/// Content in a comparable form.
#[must_use]
pub fn norm_content(record_type: &str, content: &str) -> String {
    match record_type {
        "TXT" | "SPF" => unquote_txt(content).trim().to_ascii_lowercase(),
        "AAAA" => content
            .trim()
            .parse::<std::net::Ipv6Addr>()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| content.trim().to_ascii_lowercase()),
        _ => norm_host(content),
    }
}

fn same_record(
    a_type: &str,
    a_content: &str,
    a_prio: Option<u16>,
    b_type: &str,
    b_content: &str,
    b_prio: Option<u16>,
) -> bool {
    a_type.eq_ignore_ascii_case(b_type)
        && norm_content(a_type, a_content) == norm_content(b_type, b_content)
        && (a_type != "MX" || a_prio.is_none() || b_prio.is_none() || a_prio == b_prio)
}

/// TXT policy tag (`v=spf1`, `v=dmarc1`, `v=dkim1`) of a content, if any.
fn txt_policy(content: &str) -> Option<&'static str> {
    let c = unquote_txt(content).to_ascii_lowercase();
    ["v=spf1", "v=dmarc1", "v=dkim1"].into_iter().find(|t| c.starts_with(t))
}

/// What a record is for: web | mx | spf | dkim | dmarc | dns.
#[must_use]
pub fn record_kind(domain: &str, record_type: &str, name: &str, content: &str) -> &'static str {
    let (d, n) = (norm_host(domain), norm_host(name));
    match record_type {
        "A" | "AAAA" | "CNAME" if n == d || n == format!("www.{d}") => "web",
        "MX" => "mx",
        "TXT" => match txt_policy(content) {
            Some("v=spf1") => "spf",
            Some("v=dmarc1") => "dmarc",
            Some("v=dkim1") => "dkim",
            _ if n.starts_with("_dmarc.") => "dmarc",
            _ if n.contains("._domainkey.") => "dkim",
            _ => "dns",
        },
        _ => "dns",
    }
}

/// First labels of names that carry mail or server services, never web
/// pages: Cloudflare's proxy only passes HTTP(S), so proxying them breaks
/// mail clients, FTP and nameserver glue. The panel's own service names
/// (`dns::create_infrastructure_zone_with_ns`: mail, webmail) plus the
/// usual mail/cPanel service names (`cpanel_import::plan`).
const NEVER_PROXIED_LABELS: &[&str] = &[
    "mail", "webmail", "smtp", "imap", "pop", "pop3", "mx", "ftp", "sftp", "ns", "ns1", "ns2", "ns3",
    "ns4", "autodiscover", "autoconfig", "cpanel", "whm", "webdisk", "cpcalendars", "cpcontacts",
    "direct",
];

/// Whether a record created without an explicit proxy choice goes through
/// Cloudflare's proxy when its domain proxies by default: address records
/// (A/AAAA/CNAME) of website names only. `name` is relative to `domain`
/// (`@`, `www`, `blog`) or a full name inside it. Mail and service names
/// ([`NEVER_PROXIED_LABELS`]) and `_service` names stay DNS only.
#[must_use]
pub fn proxy_by_default(record_type: &str, name: &str, domain: &str) -> bool {
    if !is_proxiable(&record_type.to_ascii_uppercase()) {
        return false;
    }
    let (d, n) = (norm_host(domain), norm_host(name));
    let relative = if n.is_empty() || n == "@" || n == d {
        ""
    } else {
        n.strip_suffix(&format!(".{d}")).unwrap_or(&n)
    };
    if relative.is_empty() {
        return true;
    }
    !relative.split('.').any(|label| label.starts_with('_') || NEVER_PROXIED_LABELS.contains(&label))
}

/// The proxy status to store on the panel's row after the plan met a
/// record at Cloudflare (Cloudflare is the source of truth): `Some` when
/// it differs from what the row says. Pure.
#[must_use]
pub fn proxied_read_back(d: &DesiredRecord, at_cloudflare: &CfDnsRecord) -> Option<bool> {
    (at_cloudflare.proxied != d.proxied).then_some(at_cloudflare.proxied)
}

/// The mechanisms/modifiers of an SPF record (without `v=spf1` and the
/// final `all`).
#[must_use]
pub fn spf_terms(content: &str) -> Vec<String> {
    unquote_txt(content)
        .split_whitespace()
        .filter(|t| !t.eq_ignore_ascii_case("v=spf1") && !is_spf_all(t))
        .map(str::to_owned)
        .collect()
}

fn is_spf_all(t: &str) -> bool {
    t.to_ascii_lowercase().trim_start_matches(['-', '~', '?', '+']) == "all"
}

/// What removing the panel's SPF mechanisms does to a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpfRemoval {
    /// Nothing but the panel's mechanisms is left (and the record may go).
    Delete,
    /// The record keeps others' mechanisms; this is its new content.
    Update(String),
    /// None of the panel's mechanisms is in the record.
    Unchanged,
}

/// Remove `ours` (case-insensitive) from an SPF record. Deleting the whole
/// record is only allowed when `may_delete` (the panel created it) and no
/// other mechanism or modifier remains — a record holding someone else's
/// `include:` is only ever edited.
#[must_use]
pub fn remove_spf_mechanisms(content: &str, ours: &[String], may_delete: bool) -> SpfRemoval {
    let text = unquote_txt(content);
    let terms: Vec<&str> = text.split_whitespace().collect();
    let is_ours = |t: &str| ours.iter().any(|o| o.eq_ignore_ascii_case(t));
    if !terms.iter().any(|t| is_ours(t)) {
        return SpfRemoval::Unchanged;
    }
    let kept: Vec<&str> = terms.iter().copied().filter(|t| !is_ours(t)).collect();
    let foreign = kept.iter().any(|t| !t.eq_ignore_ascii_case("v=spf1") && !is_spf_all(t));
    if !foreign && may_delete {
        return SpfRemoval::Delete;
    }
    let mut out: Vec<&str> = Vec::with_capacity(kept.len() + 1);
    if !kept.first().is_some_and(|t| t.eq_ignore_ascii_case("v=spf1")) {
        out.push("v=spf1");
    }
    out.extend(kept);
    SpfRemoval::Update(out.join(" "))
}

// ── Sync plan ──────────────────────────────────────────────────────────

/// A record the panel wants at Cloudflare (from `dns_records`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DesiredRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub panel_id: Option<Uuid>,
    pub record_type: String,
    /// Full name, no trailing dot.
    pub name: String,
    /// In Cloudflare's form (TXT unquoted, hosts without trailing dot).
    pub content: String,
    pub ttl: u32,
    pub proxied: bool,
    pub priority: Option<u16>,
    #[serde(skip)]
    pub cf_record_id: Option<String>,
}

impl DesiredRecord {
    /// From a panel `dns_records` row of `domain`.
    #[must_use]
    pub fn from_panel(r: &crate::models::dns::DnsRecord, domain: &str) -> Self {
        let name = if r.name == "@" || r.name.is_empty() {
            domain.to_ascii_lowercase()
        } else if in_zone(&r.name, domain) {
            norm_host(&r.name)
        } else {
            format!("{}.{}", r.name.trim_end_matches('.'), domain).to_ascii_lowercase()
        };
        let content = match r.record_type.as_str() {
            "TXT" => unquote_txt(&r.content),
            "CNAME" | "NS" | "MX" => r.content.trim().trim_end_matches('.').to_owned(),
            _ => r.content.trim().to_owned(),
        };
        let ttl = r.ttl.unwrap_or(3600).unsigned_abs();
        Self {
            panel_id: Some(r.id),
            record_type: r.record_type.to_ascii_uppercase(),
            name,
            content,
            // Cloudflare accepts 1 (auto) or 60..=86400.
            ttl: if ttl == 1 || (60..=86_400).contains(&ttl) { ttl } else { 1 },
            proxied: r.cf_proxied && is_proxiable(&r.record_type),
            priority: r.priority.and_then(|p| u16::try_from(p).ok()),
            cf_record_id: r.cf_record_id.clone(),
        }
    }

    fn describe(&self) -> String {
        match self.priority {
            Some(p) if self.record_type == "MX" => format!("{} {} {p} {}", self.name, self.record_type, self.content),
            _ => format!("{} {} {}", self.name, self.record_type, self.content),
        }
    }
}

fn is_proxiable(record_type: &str) -> bool {
    matches!(record_type, "A" | "AAAA" | "CNAME")
}

/// What applying the plan does with one record.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PlanAction {
    /// Not at Cloudflare: will be created.
    Create,
    /// Cloudflare already has it with the same content: taken over as is.
    Adopt { cf_record_id: String },
    /// A record the panel already manages differs: rewritten to the
    /// panel's value (proxy status kept as set in Cloudflare).
    Update { cf_record_id: String, current: String },
    /// Already identical.
    InSync { cf_record_id: String },
    /// The name holds something else at Cloudflare: left unchanged.
    /// `replaceable`: only address records (A/AAAA/CNAME) are in the way, so
    /// the user may agree to replace them (`replace` in the request).
    /// `parking`: they look like a registrar's parking page.
    Conflict {
        existing: Vec<String>,
        replaceable: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        parking: Option<&'static str>,
        #[serde(skip)]
        cf_record_ids: Vec<String>,
    },
    /// The user agreed: the records in the way are deleted, then the
    /// panel's record is created.
    Replace { cf_record_ids: Vec<String>, replaces: Vec<String> },
    /// Not written to Cloudflare on purpose.
    Skip { reason: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct PlanItem {
    pub record: DesiredRecord,
    /// web | mx | spf | dkim | dmarc | dns
    pub kind: &'static str,
    #[serde(flatten)]
    pub action: PlanAction,
}

/// Context of a plan.
pub struct PlanContext<'a> {
    pub domain: &'a str,
    pub zone: &'a str,
    /// The web server answers on IPv6 (AAAA records may be published).
    pub ipv6_web: bool,
}

/// Counts per action.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct PlanSummary {
    pub create: usize,
    pub adopt: usize,
    pub update: usize,
    pub in_sync: usize,
    pub conflict: usize,
    pub replace: usize,
    pub skip: usize,
}

#[must_use]
pub fn summarize(items: &[PlanItem]) -> PlanSummary {
    let mut s = PlanSummary::default();
    for i in items {
        match i.action {
            PlanAction::Create => s.create += 1,
            PlanAction::Adopt { .. } => s.adopt += 1,
            PlanAction::Update { .. } => s.update += 1,
            PlanAction::InSync { .. } => s.in_sync += 1,
            PlanAction::Conflict { .. } => s.conflict += 1,
            PlanAction::Replace { .. } => s.replace += 1,
            PlanAction::Skip { .. } => s.skip += 1,
        }
    }
    s
}

fn describe_cf(r: &CfDnsRecord) -> String {
    match r.priority {
        Some(p) if r.record_type == "MX" => format!("{} {p} {}", r.record_type, r.content),
        _ => format!("{} {}", r.record_type, r.content),
    }
}

/// Decide, for every panel record, what syncing it to the zone would do.
/// Pure: `existing` is the zone's current records.
#[must_use]
pub fn plan_sync(ctx: &PlanContext<'_>, desired: &[DesiredRecord], existing: &[CfDnsRecord]) -> Vec<PlanItem> {
    let domain = norm_host(ctx.domain);
    let apex = domain == norm_host(ctx.zone);
    let by_id: HashMap<&str, &CfDnsRecord> = existing.iter().map(|r| (r.id.as_str(), r)).collect();
    // Records some panel record already points at may not be adopted twice.
    let mut claimed: HashSet<String> = desired
        .iter()
        .filter_map(|d| d.cf_record_id.clone())
        .filter(|id| by_id.contains_key(id.as_str()))
        .collect();

    desired
        .iter()
        .map(|d| {
            let kind = record_kind(&domain, &d.record_type, &d.name, &d.content);
            let name = norm_host(&d.name);
            let action = (|| {
                if d.record_type == "SOA" {
                    return PlanAction::Skip { reason: "Cloudflare manages the zone's SOA".to_owned() };
                }
                if d.record_type == "NS" && name == domain {
                    return PlanAction::Skip {
                        reason: if apex {
                            "Cloudflare serves the zone's own nameservers".to_owned()
                        } else {
                            format!("an NS record here would delegate {domain} away from Cloudflare")
                        },
                    };
                }
                if kind == "web" && d.record_type == "AAAA" && !ctx.ipv6_web {
                    return PlanAction::Skip {
                        reason: "the web server listens on IPv4 only; an AAAA record would send IPv6 visitors nowhere".to_owned(),
                    };
                }
                if kind == "web" && !apex && name == format!("www.{domain}") {
                    return PlanAction::Skip {
                        reason: "www below a subdomain is not covered by Cloudflare's free edge certificate".to_owned(),
                    };
                }
                if let Some(cur) = d.cf_record_id.as_deref().and_then(|id| by_id.get(id)) {
                    return if same_record(&d.record_type, &d.content, d.priority, &cur.record_type, &cur.content, cur.priority)
                        && norm_host(&cur.name) == name
                    {
                        PlanAction::InSync { cf_record_id: cur.id.clone() }
                    } else {
                        PlanAction::Update { cf_record_id: cur.id.clone(), current: describe_cf(cur) }
                    };
                }
                let at_name: Vec<&CfDnsRecord> = existing.iter().filter(|r| norm_host(&r.name) == name).collect();
                if let Some(twin) = at_name.iter().find(|r| {
                    !claimed.contains(&r.id)
                        && same_record(&d.record_type, &d.content, d.priority, &r.record_type, &r.content, r.priority)
                }) {
                    claimed.insert(twin.id.clone());
                    return PlanAction::Adopt { cf_record_id: twin.id.clone() };
                }
                let clash: Vec<&&CfDnsRecord> = at_name
                    .iter()
                    .filter(|r| match d.record_type.as_str() {
                        "A" | "AAAA" => r.record_type == d.record_type || r.record_type == "CNAME",
                        // Cloudflare refuses a CNAME next to any other record.
                        "CNAME" => true,
                        "MX" => r.record_type == "MX",
                        "TXT" => {
                            r.record_type == "CNAME"
                                || (r.record_type == "TXT"
                                    && txt_policy(&d.content).is_some()
                                    && txt_policy(&d.content) == txt_policy(&r.content))
                        }
                        _ => r.record_type == "CNAME",
                    })
                    .collect();
                if !clash.is_empty() {
                    let address = |t: &str| matches!(t, "A" | "AAAA" | "CNAME");
                    let parking = clash.iter().map(|r| parking_hint(r)).collect::<Option<Vec<_>>>().and_then(|h| h.first().copied());
                    return PlanAction::Conflict {
                        existing: clash.iter().map(|r| describe_cf(r)).collect(),
                        replaceable: address(&d.record_type) && clash.iter().all(|r| address(&r.record_type)),
                        parking,
                        cf_record_ids: clash.iter().map(|r| r.id.clone()).collect(),
                    };
                }
                PlanAction::Create
            })();
            PlanItem { record: d.clone(), kind, action }
        })
        .collect()
}

/// A registrar's parking record (bought the domain, moved it to Cloudflare,
/// the parking page came along), by its target. Only a hint for the user.
#[must_use]
pub fn parking_hint(r: &CfDnsRecord) -> Option<&'static str> {
    let c = r.content.trim().trim_end_matches('.').to_ascii_lowercase();
    let host_is = |suffix: &str| c == suffix || c.ends_with(&format!(".{suffix}"));
    match r.record_type.as_str() {
        "CNAME" if host_is("parkingpage.namecheap.com") => Some("Namecheap parking page"),
        "CNAME" if host_is("sedoparking.com") => Some("Sedo parking page"),
        "CNAME" if host_is("parkingcrew.net") || host_is("bodis.com") => Some("domain parking page"),
        // Namecheap's parking servers.
        "A" if c.starts_with("192.64.119.") => Some("Namecheap parking page"),
        _ => None,
    }
}

/// Turn the conflicts at the names the user agreed to replace into
/// replacements. Names are full hostnames (`example.com`, `www.example.com`);
/// a conflict that is not `replaceable` stays a conflict.
pub fn allow_replace(items: &mut [PlanItem], replace: &[String]) {
    if replace.is_empty() {
        return;
    }
    let names: HashSet<String> = replace.iter().map(|n| norm_host(n)).collect();
    for item in items.iter_mut() {
        if let PlanAction::Conflict { existing, replaceable: true, cf_record_ids, .. } = &item.action {
            if names.contains(&norm_host(&item.record.name)) {
                item.action = PlanAction::Replace { cf_record_ids: cf_record_ids.clone(), replaces: existing.clone() };
            }
        }
    }
}

// ── Ownership ledger ─────────────────────────────────────────────────────

/// How the panel came to manage a Cloudflare record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The panel created it (or replaced its content with its own).
    Created,
    /// It was already there with the panel's content.
    Adopted,
    /// Someone else's SPF record the panel added its mechanisms to.
    Merged,
    /// Keep whatever origin is recorded (new rows become `legacy`).
    Keep,
}

impl Origin {
    fn as_str(self) -> &'static str {
        match self {
            Origin::Created => "created",
            Origin::Adopted => "adopted",
            Origin::Merged => "merged",
            Origin::Keep => "legacy",
        }
    }
}

/// One ledger entry to write.
pub struct OwnedRecord<'a> {
    pub domain_id: Uuid,
    pub zone_id: &'a str,
    pub cf_record_id: &'a str,
    pub record_type: &'a str,
    pub name: &'a str,
    pub content: &'a str,
    pub kind: &'a str,
    pub origin: Origin,
    /// SPF mechanisms the panel put in the record.
    pub spf_added: Vec<String>,
}

/// Remember that the panel manages a Cloudflare record. Never fails the
/// caller (a missing ledger row only means a later cleanup skips it).
///
/// An existing `created` or `merged` origin is never downgraded, and the
/// panel's mechanisms of a `merged` SPF record only grow through further
/// merges — an adopt of that record must not mark the owner's mechanisms
/// as the panel's.
pub async fn record_owned(db: &PgPool, r: OwnedRecord<'_>) {
    let res = sqlx::query(
        r#"
        INSERT INTO cf_record_ownership
            (domain_id, zone_id, cf_record_id, record_type, name, content, kind, origin, spf_added)
        VALUES ($1, $2, $3, $4, lower($5), $6, $7, $8, $9)
        ON CONFLICT (zone_id, cf_record_id) DO UPDATE SET
            domain_id = EXCLUDED.domain_id,
            record_type = EXCLUDED.record_type,
            name = EXCLUDED.name,
            content = EXCLUDED.content,
            kind = EXCLUDED.kind,
            origin = CASE
                WHEN EXCLUDED.origin = 'legacy' OR cf_record_ownership.origin IN ('created', 'merged')
                    THEN cf_record_ownership.origin
                ELSE EXCLUDED.origin END,
            spf_added = CASE
                WHEN cf_record_ownership.origin = 'merged' AND EXCLUDED.origin <> 'merged'
                    THEN cf_record_ownership.spf_added
                ELSE ARRAY(SELECT DISTINCT x FROM unnest(cf_record_ownership.spf_added || EXCLUDED.spf_added) AS x)
                END,
            updated_at = NOW()
        "#,
    )
    .bind(r.domain_id)
    .bind(r.zone_id)
    .bind(r.cf_record_id)
    .bind(r.record_type)
    .bind(r.name.trim_end_matches('.'))
    .bind(r.content)
    .bind(r.kind)
    .bind(r.origin.as_str())
    .bind(&r.spf_added)
    .execute(db)
    .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, cf_record_id = %r.cf_record_id, "Could not record Cloudflare record ownership");
    }
}

/// The panel no longer manages this record (it deleted it).
pub async fn forget_owned(db: &PgPool, cf_record_id: &str) {
    if let Err(e) = sqlx::query("DELETE FROM cf_record_ownership WHERE cf_record_id = $1")
        .bind(cf_record_id)
        .execute(db)
        .await
    {
        tracing::warn!(error = %e, cf_record_id, "Could not forget Cloudflare record ownership");
    }
}

/// Unlink: the domain's records stay at Cloudflare but are no longer the
/// panel's to clean up.
pub async fn forget_domain(db: &PgPool, domain_id: Uuid) -> Result<(), AppError> {
    sqlx::query("DELETE FROM cf_record_ownership WHERE domain_id = $1")
        .bind(domain_id)
        .execute(db)
        .await?;
    Ok(())
}

/// Ledger helper for a record the panel just wrote with its own content.
pub async fn record_written(
    db: &PgPool,
    domain_id: Uuid,
    domain: &str,
    zone_id: &str,
    rec: &CfDnsRecord,
    origin: Origin,
) {
    let kind = record_kind(domain, &rec.record_type, &rec.name, &rec.content);
    let spf_added = if kind == "spf" { spf_terms(&rec.content) } else { Vec::new() };
    record_owned(
        db,
        OwnedRecord {
            domain_id,
            zone_id,
            cf_record_id: &rec.id,
            record_type: &rec.record_type,
            name: &rec.name,
            content: &rec.content,
            kind,
            origin,
            spf_added,
        },
    )
    .await;
}

// ── Executing a plan ─────────────────────────────────────────────────────

/// What applying a plan did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ApplyOutcome {
    pub domain_id: Option<Uuid>,
    pub domain: String,
    pub zone: String,
    pub created: Vec<String>,
    pub adopted: Vec<String>,
    pub updated: Vec<String>,
    pub in_sync: usize,
    /// Left unchanged because Cloudflare holds something else there.
    pub conflicts: Vec<String>,
    /// Records that took the place of others, with the user's agreement.
    pub replaced: Vec<String>,
    pub skipped: Vec<String>,
    pub failed: Vec<String>,
}

impl ApplyOutcome {
    /// One line per noteworthy event, for logs and status messages.
    #[must_use]
    pub fn notes(&self) -> Vec<String> {
        let mut n = Vec::new();
        n.extend(self.created.iter().map(|c| format!("created {c}")));
        n.extend(self.adopted.iter().map(|c| format!("adopted {c}")));
        n.extend(self.updated.iter().map(|c| format!("updated {c}")));
        n.extend(self.replaced.iter().map(|c| format!("replaced {c}")));
        n.extend(self.conflicts.iter().map(|c| format!("left unchanged: {c}")));
        n.extend(self.failed.iter().map(|c| format!("failed: {c}")));
        n
    }
}

/// Carry out a plan against the zone and record what the panel manages.
/// `domain_id` is `None` for the server's own (infrastructure) records,
/// which have no domain row and so no ownership-ledger entry; their
/// Cloudflare ids are still stored on the `dns_records` rows.
pub async fn execute_plan(
    db: &PgPool,
    http: &reqwest::Client,
    token: &str,
    zone_id: &str,
    domain_id: Option<Uuid>,
    domain: &str,
    items: &[PlanItem],
    existing: &[CfDnsRecord],
) -> ApplyOutcome {
    let mut out = ApplyOutcome { domain_id, domain: domain.to_owned(), ..ApplyOutcome::default() };
    let ledger = |rec: CfDnsRecord, origin: Origin| async move {
        if let Some(id) = domain_id {
            record_written(db, id, domain, zone_id, &rec, origin).await;
        }
    };
    let by_id: HashMap<&str, &CfDnsRecord> = existing.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut deleted: HashSet<String> = HashSet::new();
    for item in items {
        let d = &item.record;
        let payload = |proxied: bool| CfCreateRecord {
            record_type: d.record_type.clone(),
            name: d.name.clone(),
            content: d.content.clone(),
            ttl: d.ttl,
            proxied: proxied && is_proxiable(&d.record_type),
            priority: d.priority,
        };
        match &item.action {
            // An identical record that appeared since the zone was read
            // (Cloudflare error 81058) is adopted, not reported as a failure.
            PlanAction::Create => match cloudflare::create_or_adopt_dns_record(http, token, zone_id, &payload(d.proxied)).await {
                Ok((rec, adopted)) => {
                    set_panel_cf_id(db, d.panel_id, &rec.id, rec.proxied).await;
                    if adopted {
                        out.adopted.push(d.describe());
                        ledger(rec, Origin::Adopted).await;
                    } else {
                        out.created.push(d.describe());
                        ledger(rec, Origin::Created).await;
                    }
                }
                Err(e) => out.failed.push(format!("{}: {e}", d.describe())),
            },
            PlanAction::Adopt { cf_record_id } => {
                let proxied = by_id.get(cf_record_id.as_str()).is_some_and(|r| r.proxied);
                set_panel_cf_id(db, d.panel_id, cf_record_id, proxied).await;
                if let Some(rec) = by_id.get(cf_record_id.as_str()) {
                    ledger((*rec).clone(), Origin::Adopted).await;
                }
                out.adopted.push(d.describe());
            }
            PlanAction::Update { cf_record_id, current } => {
                let proxied = by_id.get(cf_record_id.as_str()).map_or(d.proxied, |r| r.proxied);
                match cloudflare::update_dns_record(http, token, zone_id, cf_record_id, &payload(proxied)).await {
                    Ok(rec) => {
                        if rec.proxied != d.proxied {
                            set_panel_proxied(db, d.panel_id, rec.proxied).await;
                        }
                        ledger(rec, Origin::Keep).await;
                        out.updated.push(format!("{} (was {current})", d.describe()));
                    }
                    Err(e) => out.failed.push(format!("{}: {e}", d.describe())),
                }
            }
            PlanAction::InSync { cf_record_id } => {
                if let Some(rec) = by_id.get(cf_record_id.as_str()) {
                    // A proxy switched in Cloudflare's dashboard is not a
                    // difference to push back; the row just follows it.
                    if let Some(proxied) = proxied_read_back(d, rec) {
                        set_panel_proxied(db, d.panel_id, proxied).await;
                    }
                    ledger((*rec).clone(), Origin::Keep).await;
                }
                out.in_sync += 1;
            }
            PlanAction::Conflict { existing, .. } => {
                out.conflicts.push(format!("{} (Cloudflare has {})", d.describe(), existing.join(", ")));
            }
            PlanAction::Replace { cf_record_ids, replaces } => {
                // A and AAAA at one name may replace the same CNAME: delete once.
                let mut gone = true;
                for id in cf_record_ids {
                    if deleted.contains(id) {
                        continue;
                    }
                    match cloudflare::delete_dns_record(http, token, zone_id, id).await {
                        Ok(()) => {
                            forget_owned(db, id).await;
                            deleted.insert(id.clone());
                        }
                        Err(e) => {
                            out.failed.push(format!("{}: could not delete {}: {e}", d.describe(), replaces.join(", ")));
                            gone = false;
                            break;
                        }
                    }
                }
                if !gone {
                    continue;
                }
                match cloudflare::create_or_adopt_dns_record(http, token, zone_id, &payload(d.proxied)).await {
                    Ok((rec, _)) => {
                        set_panel_cf_id(db, d.panel_id, &rec.id, rec.proxied).await;
                        ledger(rec, Origin::Created).await;
                        out.replaced.push(format!("{} (was {})", d.describe(), replaces.join(", ")));
                    }
                    Err(e) => out.failed.push(format!("{} (the old {} was deleted): {e}", d.describe(), replaces.join(", "))),
                }
            }
            PlanAction::Skip { reason } => out.skipped.push(format!("{}: {reason}", d.describe())),
        }
    }
    out
}

/// Store Cloudflare's proxy status on the panel's row.
async fn set_panel_proxied(db: &PgPool, panel_id: Option<Uuid>, proxied: bool) {
    let Some(id) = panel_id else { return };
    if let Err(e) = sqlx::query("UPDATE dns_records SET cf_proxied = $1, updated_at = NOW() WHERE id = $2")
        .bind(proxied)
        .bind(id)
        .execute(db)
        .await
    {
        tracing::warn!(error = %e, record_id = %id, "Failed to store Cloudflare's proxy status");
    }
}

async fn set_panel_cf_id(db: &PgPool, panel_id: Option<Uuid>, cf_id: &str, proxied: bool) {
    let Some(id) = panel_id else { return };
    if let Err(e) = sqlx::query("UPDATE dns_records SET cf_record_id = $1, cf_proxied = $2 WHERE id = $3")
        .bind(cf_id)
        .bind(proxied)
        .bind(id)
        .execute(db)
        .await
    {
        tracing::error!(error = %e, record_id = %id, cf_id, "Failed to store cf_record_id — may cause duplicates on next sync");
    }
}

/// The plan for one domain against its zone, with the zone's records.
pub async fn build_plan(
    db: &PgPool,
    http: &reqwest::Client,
    token: &str,
    zone_id: &str,
    zone_name: &str,
    domain: &Domain,
    replace: &[String],
    caller_is_admin: bool,
) -> Result<(Vec<PlanItem>, Vec<CfDnsRecord>), AppError> {
    let rows = sqlx::query_as::<_, crate::models::dns::DnsRecord>(
        "SELECT * FROM dns_records WHERE domain_id = $1 ORDER BY record_type, name",
    )
    .bind(domain.id)
    .fetch_all(db)
    .await?;
    // A hosting account's stored rows are pushed only where the account may
    // still publish (the same rule as editing a record): not at a name of
    // the server itself, nor inside another account's domain, nor an NS cut
    // above one. A row written before such a name was taken stays in the
    // panel but is not created, adopted or rewritten at Cloudflare.
    // Admin-owned AND an admin caller (not a downgraded key of the admin
    // account): only then are a row's names exempt from the zone checks.
    let owner_is_admin = caller_is_admin
        && sqlx::query_scalar::<_, bool>("SELECT role = 'admin' FROM accounts WHERE id = $1")
            .bind(domain.account_id)
            .fetch_optional(db)
            .await?
            .unwrap_or(false);
    let mut desired: Vec<DesiredRecord> = Vec::with_capacity(rows.len());
    for r in &rows {
        if !owner_is_admin {
            let fqdn = crate::services::dns::zone_record_fqdn(&r.name, &domain.domain);
            if let Err(e) = crate::services::dns::ensure_name_is_zones_own(db, domain, &r.name, &fqdn, &r.record_type, false).await {
                tracing::warn!(domain = %domain.domain, name = %r.name, error = %e, "Cloudflare sync: record left out");
                continue;
            }
        }
        desired.push(DesiredRecord::from_panel(r, &domain.domain));
    }
    let existing = cloudflare::list_all_dns_records(http, token, zone_id).await?;
    let ipv6_web = web_server_listens_ipv6().await;
    let mut items = plan_sync(&PlanContext { domain: &domain.domain, zone: zone_name, ipv6_web }, &desired, &existing);
    allow_replace(&mut items, replace);
    Ok((items, existing))
}

/// Build and apply the plan for a linked domain, then store the sync
/// status. Used by "Sync now", the zones page and MCP.
pub async fn sync_domain(
    db: &PgPool,
    http: &reqwest::Client,
    token: &str,
    zone_id: &str,
    zone_name: &str,
    domain: &Domain,
    replace: &[String],
    caller_is_admin: bool,
) -> Result<ApplyOutcome, AppError> {
    let (items, existing) = build_plan(db, http, token, zone_id, zone_name, domain, replace, caller_is_admin).await?;
    let mut outcome = execute_plan(db, http, token, zone_id, Some(domain.id), &domain.domain, &items, &existing).await;
    outcome.zone = zone_name.to_owned();
    store_sync_status(db, domain.id, &outcome).await?;
    Ok(outcome)
}

/// `success` when everything went through, `error` (with the reasons) when
/// a record failed or was left unchanged because of a conflict.
pub async fn store_sync_status(db: &PgPool, domain_id: Uuid, o: &ApplyOutcome) -> Result<(), AppError> {
    let problems: Vec<String> = o
        .failed
        .iter()
        .map(|f| format!("failed: {f}"))
        .chain(o.conflicts.iter().map(|c| format!("left unchanged: {c}")))
        .collect();
    let synced = o.created.len() + o.adopted.len() + o.updated.len() + o.replaced.len() + o.in_sync;
    let (status, msg) = if problems.is_empty() {
        ("success", None)
    } else {
        ("error", Some(format!("Synced {synced}, {} not synced: {}", problems.len(), problems.join("; "))))
    };
    sqlx::query(
        "UPDATE domain_cf_configs SET last_sync_at = NOW(), sync_status = $2, last_sync_error = $3, updated_at = NOW() \
         WHERE domain_id = $1",
    )
    .bind(domain_id)
    .bind(status)
    .bind(msg)
    .execute(db)
    .await?;
    Ok(())
}

// ── The global token ───────────────────────────────────────────────────

/// The decrypted global token and its settings.
pub struct TokenHandle {
    pub token: String,
    pub proxy_default: bool,
    pub auto_setup_on_create: bool,
}

/// The enabled global token, if one is set.
pub async fn global_token(db: &PgPool, key: &[u8; 32]) -> Result<Option<TokenHandle>, AppError> {
    let cfg = sqlx::query_as::<_, GlobalCfConfig>("SELECT * FROM global_cf_config WHERE enabled = true LIMIT 1")
        .fetch_optional(db)
        .await?;
    let Some(cfg) = cfg else { return Ok(None) };
    let token = crypto::decrypt_password(&cfg.cf_api_token_encrypted, key)?;
    Ok(Some(TokenHandle { token, proxy_default: cfg.proxy_default, auto_setup_on_create: cfg.auto_setup_on_create }))
}

/// Whether the web server answers on IPv6 (AAAA records may be published).
pub(crate) async fn web_server_listens_ipv6() -> bool {
    tokio::process::Command::new("ss")
        .args(["-Hltn6", "sport = :443"])
        .output()
        .await
        .map(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false)
}

// ── Zones list ─────────────────────────────────────────────────────────

/// A panel domain under a zone.
#[derive(Debug, Clone, Serialize)]
pub struct ZoneDomain {
    pub domain_id: Uuid,
    pub domain: String,
    /// Always `None` on Solo (single user); kept for the shared UI.
    pub owner: Option<String>,
    /// Linked to this zone.
    pub linked: bool,
    /// Linked, but to another zone of that name (another account).
    pub linked_elsewhere: Option<String>,
    pub enabled: bool,
    pub token_source: Option<String>,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub sync_status: Option<String>,
    pub last_sync_error: Option<String>,
    /// Records the panel manages at Cloudflare for this domain.
    pub managed_records: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ZoneRow {
    #[serde(flatten)]
    pub zone: ZoneInfo,
    pub ns_ok: bool,
    pub can_edit_dns: bool,
    /// Records in the zone (None when not counted).
    pub record_count: Option<u64>,
    pub managed_records: i64,
    pub domains: Vec<ZoneDomain>,
    pub linked: bool,
    pub last_sync_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ZonesResponse {
    pub source: &'static str,
    pub token_set: bool,
    pub zones: Vec<ZoneRow>,
    pub total: usize,
    pub counts_complete: bool,
    pub fetched_at: Option<DateTime<Utc>>,
    pub error: Option<ZoneFetchError>,
}

#[derive(sqlx::FromRow)]
struct DomainLinkRow {
    id: Uuid,
    domain: String,
    cf_zone_id: Option<String>,
    cf_zone_name: Option<String>,
    token_source: Option<String>,
    enabled: Option<bool>,
    last_sync_at: Option<DateTime<Utc>>,
    sync_status: Option<String>,
    last_sync_error: Option<String>,
    managed: i64,
}

async fn all_domains(db: &PgPool) -> Result<Vec<DomainLinkRow>, AppError> {
    Ok(sqlx::query_as::<_, DomainLinkRow>(
        r#"
        SELECT d.id, d.domain, c.cf_zone_id, c.cf_zone_name, c.token_source, c.enabled,
               c.last_sync_at, c.sync_status, c.last_sync_error,
               (SELECT count(*) FROM cf_record_ownership o WHERE o.domain_id = d.id) AS managed
        FROM domains d
        LEFT JOIN domain_cf_configs c ON c.domain_id = d.id
        ORDER BY d.domain
        "#,
    )
    .fetch_all(db)
    .await?)
}

fn empty_zones(token_set: bool, error: Option<ZoneFetchError>) -> ZonesResponse {
    ZonesResponse {
        source: SOURCE,
        token_set,
        zones: Vec::new(),
        total: 0,
        counts_complete: false,
        fetched_at: None,
        error,
    }
}

/// Every zone of the global token with the panel's domains under it.
pub async fn list_zones(
    db: &PgPool,
    http: &reqwest::Client,
    key: &[u8; 32],
    refresh: bool,
) -> Result<ZonesResponse, AppError> {
    let Some(handle) = global_token(db, key).await? else {
        return Ok(empty_zones(false, None));
    };
    let (zones, _, fetched) = match zones_cached(http, &handle.token, refresh).await {
        Ok(z) => z,
        Err(e) => return Ok(empty_zones(true, Some(e))),
    };
    let domains = all_domains(db).await?;

    let mut by_zone: HashMap<String, Vec<ZoneDomain>> = HashMap::new();
    for d in domains {
        let Some(z) = zone_for(&zones, &d.domain) else { continue };
        let linked = d.cf_zone_id.as_deref() == Some(z.id.as_str());
        by_zone.entry(z.id.clone()).or_default().push(ZoneDomain {
            domain_id: d.id,
            linked_elsewhere: (!linked).then_some(d.cf_zone_name.clone()).flatten(),
            domain: d.domain,
            owner: None,
            linked,
            enabled: d.enabled.unwrap_or(false),
            token_source: d.token_source,
            last_sync_at: d.last_sync_at,
            sync_status: d.sync_status,
            last_sync_error: d.last_sync_error,
            managed_records: d.managed,
        });
    }

    let count_ids: Vec<String> = if zones.len() <= COUNT_ALL_LIMIT {
        zones.iter().map(|z| z.id.clone()).collect()
    } else {
        zones.iter().filter(|z| by_zone.contains_key(&z.id)).map(|z| z.id.clone()).collect()
    };
    let counts = record_counts(http, &handle.token, &count_ids).await;

    let rows: Vec<ZoneRow> = zones
        .iter()
        .map(|z| {
            let domains = by_zone.remove(&z.id).unwrap_or_default();
            ZoneRow {
                ns_ok: z.ns_ok(),
                can_edit_dns: z.can_edit_dns(),
                record_count: counts.get(&z.id).copied(),
                managed_records: domains.iter().filter(|d| d.linked).map(|d| d.managed_records).sum(),
                linked: domains.iter().any(|d| d.linked),
                last_sync_at: domains.iter().filter(|d| d.linked).filter_map(|d| d.last_sync_at).max(),
                domains,
                zone: z.clone(),
            }
        })
        .collect();
    Ok(ZonesResponse {
        source: SOURCE,
        token_set: true,
        total: rows.len(),
        counts_complete: zones.len() <= COUNT_ALL_LIMIT,
        zones: rows,
        fetched_at: Some(fetched),
        error: None,
    })
}

/// A zone name and which token holds it (zone picker).
#[derive(Debug, Clone, Serialize)]
pub struct ZoneName {
    pub name: String,
    pub source: &'static str,
}

/// Active zone names of the global token, for the domain-create picker.
pub async fn zone_names(db: &PgPool, http: &reqwest::Client, key: &[u8; 32]) -> Result<Vec<ZoneName>, AppError> {
    let Some(h) = global_token(db, key).await? else { return Ok(Vec::new()) };
    let mut out: Vec<ZoneName> = match zones_cached(http, &h.token, false).await {
        Ok((zones, _, _)) => zones
            .iter()
            .filter(|z| z.status == "active")
            .map(|z| ZoneName { name: z.name.clone(), source: SOURCE })
            .collect(),
        Err(_) => Vec::new(),
    };
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// What creating `domain` would do in Cloudflare (mirrors
/// `cloudflare_setup::auto_setup_cf_for_new_domain`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ZoneSuggestion {
    pub zone: Option<String>,
    /// global
    pub source: Option<&'static str>,
    /// A zone that would be created (auto-setup with no zone yet).
    pub creates_zone: Option<String>,
    pub message: Option<String>,
}

pub async fn suggest_zone(
    db: &PgPool,
    http: &reqwest::Client,
    key: &[u8; 32],
    domain: &str,
) -> Result<ZoneSuggestion, AppError> {
    let domain = norm_host(domain);
    if !domain.contains('.') {
        return Ok(ZoneSuggestion::default());
    }
    let Some(h) = global_token(db, key).await? else { return Ok(ZoneSuggestion::default()) };
    if !h.auto_setup_on_create {
        return Ok(ZoneSuggestion::default());
    }
    let Ok((zones, _, _)) = zones_cached(http, &h.token, false).await else {
        return Ok(ZoneSuggestion::default());
    };
    if let Some(z) = active_zone_for(&zones, &domain) {
        return Ok(ZoneSuggestion {
            message: Some(format!("DNS will be created in Cloudflare zone {}.", z.name)),
            zone: Some(z.name.clone()),
            source: Some(SOURCE),
            creates_zone: None,
        });
    }
    let labels: Vec<&str> = domain.split('.').collect();
    let zone_domain = if labels.len() > 2 { labels[labels.len() - 2..].join(".") } else { domain.clone() };
    Ok(ZoneSuggestion {
        message: Some(format!(
            "No Cloudflare zone holds {domain}: a new zone {zone_domain} will be created in your Cloudflare account."
        )),
        creates_zone: Some(zone_domain),
        ..ZoneSuggestion::default()
    })
}

// ── Link / preview / apply / unlink ──────────────────────────────────────

/// Which domains to preview or link to a zone.
#[derive(Debug, Clone, Deserialize)]
pub struct LinkRequest {
    pub domain_ids: Vec<Uuid>,
    /// Hostnames whose conflicting address records the user agreed to
    /// replace (e.g. a registrar's parking records).
    #[serde(default)]
    pub replace: Vec<String>,
}

/// The preview of one domain.
#[derive(Debug, Clone, Serialize)]
pub struct DomainPlan {
    pub domain_id: Uuid,
    pub domain: String,
    pub zone_id: String,
    pub zone: String,
    pub linked: bool,
    /// per_domain | global — what the link uses / would use.
    pub token_source: String,
    pub summary: PlanSummary,
    pub items: Vec<PlanItem>,
}

/// One zone by id, as the token sees it.
async fn fetch_zone(http: &reqwest::Client, token: &str, zone_id: &str) -> Result<ZoneInfo, AppError> {
    if zone_id.is_empty() || !zone_id.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(AppError::Validation("Invalid Cloudflare zone id".to_owned()));
    }
    let env = cloudflare::get_envelope(http, token, &format!("/zones/{zone_id}")).await?;
    if !env.success {
        return Err(match envelope_error_kind(&env) {
            CfErrorKind::IpBlocked(ip) => AppError::Validation(format!(
                "Cloudflare refused the panel's address{} (error 9109): add this server's IPv4 and IPv6 to the token's IP allowlist.",
                ip.map(|i| format!(" {i}")).unwrap_or_default()
            )),
            _ => AppError::Validation(format!("The token cannot reach that zone ({})", env.error_text())),
        });
    }
    env.result
        .as_ref()
        .and_then(ZoneInfo::from_json)
        .ok_or_else(|| AppError::Internal("Cloudflare returned no zone".to_owned()))
}

/// Find a zone of the token by id or name.
pub async fn resolve_zone(http: &reqwest::Client, token: &str, zone: &str) -> Result<ZoneInfo, AppError> {
    let zone = zone.trim();
    if zone.contains('.') {
        let zones = zones_cached(http, token, false).await.map_err(|e| AppError::Validation(e.message))?.0;
        return zones
            .iter()
            .find(|z| z.name.eq_ignore_ascii_case(zone))
            .cloned()
            .ok_or_else(|| AppError::Validation(format!("The token has no Cloudflare zone named {zone}")));
    }
    fetch_zone(http, token, zone).await
}

async fn domain_link(db: &PgPool, domain_id: Uuid) -> Result<Option<crate::models::cloudflare::DomainCfConfig>, AppError> {
    Ok(sqlx::query_as("SELECT * FROM domain_cf_configs WHERE domain_id = $1")
        .bind(domain_id)
        .fetch_optional(db)
        .await?)
}

fn check_in_zone(domain: &Domain, zone: &ZoneInfo) -> Result<(), AppError> {
    if in_zone(&domain.domain, &zone.name) {
        Ok(())
    } else {
        Err(AppError::Validation(format!("{} is not in the zone {}", domain.domain, zone.name)))
    }
}

fn linked_elsewhere(domain: &Domain, link: Option<&crate::models::cloudflare::DomainCfConfig>, zone: &ZoneInfo) -> Result<(), AppError> {
    match link {
        Some(l) if l.cf_zone_id != zone.id => Err(AppError::Conflict(format!(
            "{} is linked to the Cloudflare zone {}; unlink it first",
            domain.domain, l.cf_zone_name
        ))),
        _ => Ok(()),
    }
}

/// What syncing `req.domain_ids` into the zone would do (nothing is written).
pub async fn preview(
    db: &PgPool,
    http: &reqwest::Client,
    key: &[u8; 32],
    zone_id: &str,
    req: &LinkRequest,
) -> Result<Vec<DomainPlan>, AppError> {
    let handle = global_token(db, key)
        .await?
        .ok_or_else(|| AppError::Validation("No Cloudflare token is set (Settings → DNS)".to_owned()))?;
    let zone = resolve_zone(http, &handle.token, zone_id).await?;
    let mut out = Vec::new();
    for id in &req.domain_ids {
        let domain = crate::services::domains::get_domain(db, *id).await?;
        check_in_zone(&domain, &zone)?;
        let link = domain_link(db, domain.id).await?;
        linked_elsewhere(&domain, link.as_ref(), &zone)?;
        let mut token = handle.token.clone();
        let mut token_source = "global".to_owned();
        if let Some(l) = &link {
            token_source.clone_from(&l.token_source);
            if let Some(c) = cloudflare_setup::resolve_cf_credentials(db, domain.id, key).await {
                token = c.token;
            }
        }
        // Preview is an admin-only action (route and MCP tool).
        let (items, _) = build_plan(db, http, &token, &zone.id, &zone.name, &domain, &req.replace, true).await?;
        out.push(DomainPlan {
            domain_id: domain.id,
            domain: domain.domain.clone(),
            zone_id: zone.id.clone(),
            zone: zone.name.clone(),
            linked: link.is_some(),
            token_source,
            summary: summarize(&items),
            items,
        });
    }
    Ok(out)
}

/// Link the domains (when not yet linked) and apply their plans.
pub async fn apply(
    db: &PgPool,
    http: &reqwest::Client,
    key: &[u8; 32],
    actor: Option<Uuid>,
    zone_id: &str,
    req: &LinkRequest,
) -> Result<Vec<ApplyOutcome>, AppError> {
    let handle = global_token(db, key)
        .await?
        .ok_or_else(|| AppError::Validation("No Cloudflare token is set (Settings → DNS)".to_owned()))?;
    let zone = resolve_zone(http, &handle.token, zone_id).await?;
    if !zone.can_edit_dns() {
        return Err(AppError::Validation(format!(
            "The token cannot edit DNS in {} (it needs Zone → DNS → Edit on this zone)",
            zone.name
        )));
    }
    // Check every domain before writing anything.
    let mut work = Vec::new();
    for id in &req.domain_ids {
        let domain = crate::services::domains::get_domain(db, *id).await?;
        check_in_zone(&domain, &zone)?;
        let link = domain_link(db, domain.id).await?;
        linked_elsewhere(&domain, link.as_ref(), &zone)?;
        work.push((domain, link.is_some()));
    }
    let mut out = Vec::new();
    for (domain, linked) in work {
        if !linked {
            sqlx::query(
                r#"
                INSERT INTO domain_cf_configs
                    (domain_id, account_id, cf_api_token_encrypted, cf_zone_id, cf_zone_name, token_source, proxy_default)
                VALUES ($1, $2, '', $3, $4, 'global', $5)
                ON CONFLICT (domain_id) DO NOTHING
                "#,
            )
            .bind(domain.id)
            .bind(domain.account_id)
            .bind(&zone.id)
            .bind(&zone.name)
            .bind(handle.proxy_default)
            .execute(db)
            .await?;
        }
        // Linking is an admin action (admin routes / admin-scope MCP tool):
        // it grants the domain's account the server token for this zone.
        sqlx::query("UPDATE domain_cf_configs SET granted_by_admin = TRUE WHERE domain_id = $1")
            .bind(domain.id)
            .execute(db)
            .await?;
        let token = cloudflare_setup::resolve_cf_credentials(db, domain.id, key)
            .await
            .map_or_else(|| handle.token.clone(), |c| c.token);
        // Zone apply is an admin-only action (route and admin-scope MCP tool).
        let outcome = sync_domain(db, http, &token, &zone.id, &zone.name, &domain, &req.replace, true).await?;
        crate::services::audit::log_action(
            db,
            actor,
            "cloudflare_link",
            Some("domain"),
            Some(domain.id),
            Some(serde_json::json!({
                "zone": zone.name,
                "newly_linked": !linked,
                "created": outcome.created.len(),
                "adopted": outcome.adopted.len(),
                "updated": outcome.updated.len(),
                "conflicts": outcome.conflicts.len(),
                // What was deleted to make room, so it can be put back.
                "replaced": outcome.replaced,
            })),
            None,
            None,
        )
        .await;
        out.push(outcome);
    }
    invalidate_cache(&handle.token);
    Ok(out)
}

/// Stop syncing a domain. Nothing is deleted at Cloudflare.
pub async fn unlink(db: &PgPool, actor: Option<Uuid>, domain_id: Uuid) -> Result<(), AppError> {
    let domain = crate::services::domains::get_domain(db, domain_id).await?;
    if domain_link(db, domain_id).await?.is_none() {
        return Err(AppError::Validation(format!("{} is not linked to Cloudflare", domain.domain)));
    }
    cloudflare_setup::remove_cloudflare(db, domain_id, domain.account_id).await?;
    crate::services::audit::log_action(db, actor, "cloudflare_unlink", Some("domain"), Some(domain_id), None, None, None).await;
    Ok(())
}

/// Credentials that reach the domain's zone for cleanup: its own link, else
/// the global token when it holds the domain's zone.
struct CleanupTarget {
    token: String,
    zone_id: String,
    zone_name: String,
}

async fn cleanup_target(
    db: &PgPool,
    http: &reqwest::Client,
    key: &[u8; 32],
    domain: &Domain,
    caller_is_admin: bool,
) -> Option<CleanupTarget> {
    if let Some(c) = cloudflare_setup::resolve_cf_credentials_as(db, domain.id, key, caller_is_admin).await {
        return Some(CleanupTarget { token: c.token, zone_id: c.zone_id, zone_name: c.zone_name });
    }
    // The server token without a link: only for the admin's own domains AND
    // an admin caller (a hosting account's domain without the admin's grant
    // never gets it; nor does an admin account's key without the admin
    // scope).
    let admin_owned: bool = sqlx::query_scalar("SELECT role = 'admin' FROM accounts WHERE id = $1")
        .bind(domain.account_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .unwrap_or(false);
    if !(admin_owned && caller_is_admin) {
        return None;
    }
    let h = global_token(db, key).await.ok().flatten()?;
    let (zones, _, _) = zones_cached(http, &h.token, false).await.ok()?;
    let z = zone_for(&zones, &domain.domain)?;
    Some(CleanupTarget { token: h.token, zone_id: z.id.clone(), zone_name: z.name.clone() })
}

// ── Domain deletion cleanup ──────────────────────────────────────────────

/// A ledger row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OwnershipRow {
    pub id: Uuid,
    pub domain_id: Uuid,
    pub zone_id: String,
    pub cf_record_id: String,
    pub record_type: String,
    pub name: String,
    pub content: String,
    pub kind: String,
    pub origin: String,
    pub spf_added: Vec<String>,
}

/// What deleting the domain would do to one managed record.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum CleanupAction {
    Delete,
    /// Remove the panel's mechanisms from an SPF record that has others'.
    UpdateSpf { new_content: String },
    /// Not touched.
    Leave { reason: String },
    /// Already gone from Cloudflare.
    Gone,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanupCandidate {
    pub id: Uuid,
    pub cf_record_id: String,
    pub record_type: String,
    pub name: String,
    pub kind: String,
    /// created | adopted | merged | legacy
    pub origin: String,
    pub current_content: Option<String>,
    #[serde(flatten)]
    pub action: CleanupAction,
    /// Pre-ticked: the panel created/adopted/merged it (not for `legacy`
    /// rows from before the ledger, whose origin is unknown).
    pub default_selected: bool,
}

/// Decide what to do with each ledger row. Pure.
#[must_use]
pub fn plan_cleanup(rows: &[OwnershipRow], current: &[CfDnsRecord]) -> Vec<CleanupCandidate> {
    let by_id: HashMap<&str, &CfDnsRecord> = current.iter().map(|r| (r.id.as_str(), r)).collect();
    rows.iter()
        .map(|row| {
            let cur = by_id.get(row.cf_record_id.as_str());
            let action = match cur {
                None => CleanupAction::Gone,
                Some(c) if !c.record_type.eq_ignore_ascii_case(&row.record_type) || norm_host(&c.name) != norm_host(&row.name) => {
                    CleanupAction::Leave { reason: "the record changed at Cloudflare since the panel wrote it".to_owned() }
                }
                Some(c) if row.kind == "spf" || txt_policy(&c.content) == Some("v=spf1") => {
                    let ours = if row.spf_added.is_empty() { spf_terms(&row.content) } else { row.spf_added.clone() };
                    let may_delete = row.origin != "merged";
                    match remove_spf_mechanisms(&c.content, &ours, may_delete) {
                        SpfRemoval::Delete => CleanupAction::Delete,
                        SpfRemoval::Update(new_content) => CleanupAction::UpdateSpf { new_content },
                        SpfRemoval::Unchanged => CleanupAction::Leave {
                            reason: "none of the panel's SPF mechanisms is in the record any more".to_owned(),
                        },
                    }
                }
                Some(c) => {
                    if norm_content(&c.record_type, &c.content) == norm_content(&row.record_type, &row.content) {
                        CleanupAction::Delete
                    } else {
                        CleanupAction::Leave { reason: "the record changed at Cloudflare since the panel wrote it".to_owned() }
                    }
                }
            };
            let actionable = matches!(action, CleanupAction::Delete | CleanupAction::UpdateSpf { .. });
            CleanupCandidate {
                id: row.id,
                cf_record_id: row.cf_record_id.clone(),
                record_type: row.record_type.clone(),
                name: row.name.clone(),
                kind: row.kind.clone(),
                origin: row.origin.clone(),
                current_content: cur.map(|c| c.content.clone()),
                default_selected: actionable && row.origin != "legacy",
                action,
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CleanupPreview {
    /// The domain is linked to Cloudflare or the panel manages records there.
    pub applies: bool,
    pub zone: Option<String>,
    /// The checkbox starts ticked (some record is the panel's for sure).
    pub default_on: bool,
    pub candidates: Vec<CleanupCandidate>,
    pub error: Option<String>,
}

/// Which records to clean up when deleting a domain.
#[derive(Debug, Clone)]
pub enum CleanupSelection {
    /// The pre-ticked ones.
    Defaults,
    /// Exactly these ledger rows (still only if actionable).
    Ids(Vec<Uuid>),
}

async fn ownership_rows(db: &PgPool, domain_id: Uuid) -> Result<Vec<OwnershipRow>, AppError> {
    Ok(sqlx::query_as::<_, OwnershipRow>(
        "SELECT id, domain_id, zone_id, cf_record_id, record_type, name, content, kind, origin, spf_added \
         FROM cf_record_ownership WHERE domain_id = $1 ORDER BY kind, name, record_type",
    )
    .bind(domain_id)
    .fetch_all(db)
    .await?)
}

/// What "remove this domain's Cloudflare records" would do.
pub async fn cleanup_preview(
    db: &PgPool,
    http: &reqwest::Client,
    key: &[u8; 32],
    domain: &Domain,
    caller_is_admin: bool,
) -> Result<CleanupPreview, AppError> {
    let rows = ownership_rows(db, domain.id).await?;
    let link = domain_link(db, domain.id).await?;
    if rows.is_empty() {
        return Ok(CleanupPreview { applies: link.is_some(), zone: link.map(|l| l.cf_zone_name), ..CleanupPreview::default() });
    }
    let Some(target) =
        cleanup_target(db, http, key, domain, caller_is_admin).await
    else {
        return Ok(CleanupPreview {
            applies: true,
            zone: link.map(|l| l.cf_zone_name),
            error: Some("No Cloudflare token of the panel reaches this domain's zone any more".to_owned()),
            ..CleanupPreview::default()
        });
    };
    let current = match cloudflare::list_all_dns_records(http, &target.token, &target.zone_id).await {
        Ok(c) => c,
        Err(e) => {
            return Ok(CleanupPreview {
                applies: true,
                zone: Some(target.zone_name.clone()),
                error: Some(e.to_string()),
                ..CleanupPreview::default()
            })
        }
    };
    let (in_zone_rows, other): (Vec<OwnershipRow>, Vec<OwnershipRow>) =
        rows.into_iter().partition(|r| r.zone_id == target.zone_id);
    let mut candidates = plan_cleanup(&in_zone_rows, &current);
    candidates.extend(other.into_iter().map(|r| CleanupCandidate {
        id: r.id,
        cf_record_id: r.cf_record_id,
        record_type: r.record_type,
        name: r.name,
        kind: r.kind,
        origin: r.origin,
        current_content: None,
        action: CleanupAction::Leave { reason: "in a zone the panel's tokens no longer reach".to_owned() },
        default_selected: false,
    }));
    Ok(CleanupPreview {
        applies: true,
        zone: Some(target.zone_name.clone()),
        default_on: candidates.iter().any(|c| c.default_selected),
        candidates,
        error: None,
    })
}

/// Remove the selected managed records of a domain that is being deleted.
/// Best effort: never fails the deletion; returns what happened.
pub async fn cleanup_domain_records(
    db: &PgPool,
    http: &reqwest::Client,
    key: &[u8; 32],
    domain: &Domain,
    selection: &CleanupSelection,
    caller_is_admin: bool,
) -> Vec<String> {
    let mut notes = Vec::new();
    let rows = match ownership_rows(db, domain.id).await {
        Ok(r) if !r.is_empty() => r,
        Ok(_) => return notes,
        Err(e) => return vec![format!("Cloudflare cleanup skipped: {e}")],
    };
    let Some(target) =
        cleanup_target(db, http, key, domain, caller_is_admin).await
    else {
        return vec!["Cloudflare cleanup skipped: no token reaches the zone".to_owned()];
    };
    let current = match cloudflare::list_all_dns_records(http, &target.token, &target.zone_id).await {
        Ok(c) => c,
        Err(e) => return vec![format!("Cloudflare cleanup skipped: {e}")],
    };
    let rows: Vec<OwnershipRow> = rows.into_iter().filter(|r| r.zone_id == target.zone_id).collect();
    let current_by_id: HashMap<&str, &CfDnsRecord> = current.iter().map(|r| (r.id.as_str(), r)).collect();
    for c in plan_cleanup(&rows, &current) {
        let chosen = match selection {
            CleanupSelection::Defaults => c.default_selected,
            CleanupSelection::Ids(ids) => ids.contains(&c.id),
        };
        if !chosen {
            continue;
        }
        let what = format!("{} {}", c.name, c.record_type);
        match &c.action {
            CleanupAction::Delete => {
                match cloudflare::delete_dns_record(http, &target.token, &target.zone_id, &c.cf_record_id).await {
                    Ok(()) => {
                        forget_owned(db, &c.cf_record_id).await;
                        notes.push(format!("Cloudflare: deleted {what}"));
                    }
                    Err(e) => notes.push(format!("Cloudflare: {what} not deleted ({e})")),
                }
            }
            CleanupAction::UpdateSpf { new_content } => {
                let ttl = current_by_id.get(c.cf_record_id.as_str()).map_or(1, |r| r.ttl);
                let payload = CfCreateRecord {
                    record_type: "TXT".to_owned(),
                    name: c.name.clone(),
                    content: new_content.clone(),
                    ttl,
                    proxied: false,
                    priority: None,
                };
                match cloudflare::update_dns_record(http, &target.token, &target.zone_id, &c.cf_record_id, &payload).await {
                    Ok(_) => {
                        forget_owned(db, &c.cf_record_id).await;
                        notes.push(format!("Cloudflare: removed this server from the SPF record of {} (now {new_content})", c.name));
                    }
                    Err(e) => notes.push(format!("Cloudflare: SPF of {} not changed ({e})", c.name)),
                }
            }
            CleanupAction::Leave { .. } | CleanupAction::Gone => {}
        }
    }
    tracing::info!(domain = %domain.domain, notes = ?notes, "Cloudflare cleanup on domain delete");
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cf_fixture() -> Vec<CfDnsRecord> {
        serde_json::from_str(include_str!("../../tests/fixtures/cloudflare/dns_records_zone.json")).unwrap()
    }

    fn want(t: &str, name: &str, content: &str) -> DesiredRecord {
        DesiredRecord {
            panel_id: None,
            record_type: t.to_owned(),
            name: name.to_owned(),
            content: content.to_owned(),
            ttl: 3600,
            proxied: false,
            priority: if t == "MX" { Some(10) } else { None },
            cf_record_id: None,
        }
    }

    fn actions(items: &[PlanItem]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|i| {
                let a = match &i.action {
                    PlanAction::Create => "create".to_owned(),
                    PlanAction::Adopt { cf_record_id } => format!("adopt:{cf_record_id}"),
                    PlanAction::Update { cf_record_id, .. } => format!("update:{cf_record_id}"),
                    PlanAction::InSync { cf_record_id } => format!("in_sync:{cf_record_id}"),
                    PlanAction::Conflict { .. } => "conflict".to_owned(),
                    PlanAction::Replace { cf_record_ids, .. } => format!("replace:{}", cf_record_ids.join("+")),
                    PlanAction::Skip { .. } => "skip".to_owned(),
                };
                (format!("{} {}", i.record.name, i.record.record_type), a)
            })
            .collect()
    }

    #[test]
    fn pagination_follows_result_info() {
        let info: Value = serde_json::from_str(include_str!("../../tests/fixtures/cloudflare/zones_result_info_page2_of_8.json")).unwrap();
        assert_eq!(next_page(Some(&info), 2), Some(3));
        let last = serde_json::json!({"page": 8, "per_page": 5, "total_pages": 8, "count": 3, "total_count": 38});
        assert_eq!(next_page(Some(&last), 8), None);
        let no_pages = serde_json::json!({"page": 1, "per_page": 50, "total_count": 120});
        assert_eq!(next_page(Some(&no_pages), 1), Some(2));
        assert_eq!(next_page(Some(&serde_json::json!({"page": 3, "per_page": 50, "total_count": 120})), 3), None);
        assert_eq!(next_page(None, 1), None);
        let single: Value = serde_json::from_str::<Value>(include_str!("../../tests/fixtures/cloudflare/zones_page1.json")).unwrap();
        assert_eq!(next_page(single.get("result_info"), 1), None);
    }

    #[test]
    fn zones_parse_and_match_most_specific() {
        let page: Value = serde_json::from_str(include_str!("../../tests/fixtures/cloudflare/zones_page1.json")).unwrap();
        let zones: Vec<ZoneInfo> = page["result"].as_array().unwrap().iter().filter_map(ZoneInfo::from_json).collect();
        assert_eq!(zones.len(), 3);
        assert_eq!(zones[0].plan, "Free Website");
        assert!(zones[0].ns_ok() && zones[0].can_edit_dns());
        assert!(!zones[1].ns_ok(), "pending zone: nameservers not set yet");
        assert!(!zones[1].can_edit_dns());
        assert_eq!(zones[1].original_name_servers.len(), 2);
        assert!(zones[2].paused);

        assert_eq!(zone_for(&zones, "Blog.Example.COM.").map(|z| z.name.as_str()), Some("example.com"));
        assert_eq!(zone_for(&zones, "a.shop.example.net").map(|z| z.name.as_str()), Some("shop.example.net"));
        assert!(zone_for(&zones, "example.net").is_none());
        assert!(zone_for(&zones, "notexample.com").is_none());
        // Pending zones are not used for new domains.
        assert!(active_zone_for(&zones, "www.example.org").is_none());
        assert!(zone_for(&zones, "www.example.org").is_some());
    }

    #[test]
    fn plan_adopts_identical_and_never_overwrites_foreign() {
        let existing = cf_fixture();
        let desired = vec![
            want("A", "example.com", "192.0.2.10"),          // identical → adopt
            want("A", "www.example.com", "192.0.2.10"),      // CNAME there → conflict
            want("MX", "example.com", "mail.panel.example"), // Google MX there → conflict
            want("TXT", "example.com", "v=spf1 a mx ip4:192.0.2.10 ~all"), // another SPF → conflict
            want("TXT", "example.com", "google-site-verification=xyz"), // plain TXT → create
            want("A", "blog.example.com", "192.0.2.10"),     // points elsewhere → conflict
            want("AAAA", "example.com", "2001:db8::10"),      // IPv4-only web server → skip
            want("NS", "example.com", "ns1.panel.example"),  // apex NS → skip
            want("SOA", "example.com", "ns1 hostmaster 1 2 3 4 5"),
            want("CNAME", "ftp.example.com", "example.com"), // free → create
        ];
        let items = plan_sync(&PlanContext { domain: "example.com", zone: "example.com", ipv6_web: false }, &desired, &existing);
        let got = actions(&items);
        assert_eq!(got[0].1, "adopt:rec-apex-a");
        assert_eq!(got[1].1, "conflict");
        assert_eq!(got[2].1, "conflict");
        assert_eq!(got[3].1, "conflict");
        assert_eq!(got[4].1, "create");
        assert_eq!(got[5].1, "conflict");
        assert_eq!(got[6].1, "skip");
        assert_eq!(got[7].1, "skip");
        assert_eq!(got[8].1, "skip");
        assert_eq!(got[9].1, "create");
        assert_eq!(items[0].kind, "web");
        assert_eq!(items[2].kind, "mx");
        assert_eq!(items[3].kind, "spf");
        if let PlanAction::Conflict { existing, .. } = &items[2].action {
            assert_eq!(existing, &vec!["MX 1 aspmx.l.google.com".to_owned()]);
        }
        let s = summarize(&items);
        assert_eq!((s.create, s.adopt, s.conflict, s.skip, s.update, s.in_sync), (2, 1, 4, 3, 0, 0));
    }

    fn cf(id: &str, t: &str, name: &str, content: &str) -> CfDnsRecord {
        CfDnsRecord {
            id: id.to_owned(),
            record_type: t.to_owned(),
            name: name.to_owned(),
            content: content.to_owned(),
            ttl: 1,
            proxied: false,
            priority: if t == "MX" { Some(10) } else { None },
        }
    }

    /// Proxy switched on in Cloudflare's dashboard: the plan sees no
    /// difference to push (no Update that could switch it back), and the
    /// panel's row follows Cloudflare.
    #[test]
    fn proxy_only_difference_is_in_sync_and_read_back() {
        let mut at_cf = cf("r1", "A", "example.com", "192.0.2.10");
        at_cf.proxied = true;
        let mut d = want("A", "example.com", "192.0.2.10");
        d.cf_record_id = Some("r1".to_owned());
        let items = plan_sync(
            &PlanContext { domain: "example.com", zone: "example.com", ipv6_web: false },
            std::slice::from_ref(&d),
            std::slice::from_ref(&at_cf),
        );
        assert_eq!(items[0].action, PlanAction::InSync { cf_record_id: "r1".to_owned() });
        assert_eq!(proxied_read_back(&d, &at_cf), Some(true));
        d.proxied = true;
        assert_eq!(proxied_read_back(&d, &at_cf), None, "already the same: no write");
    }

    #[test]
    fn only_website_names_are_proxied_by_default() {
        for (t, name) in [("A", "@"), ("AAAA", "@"), ("CNAME", "www"), ("A", "blog"), ("A", "shop.example.com"), ("A", "example.com"), ("A", "*")] {
            assert!(proxy_by_default(t, name, "example.com"), "{t} {name}");
        }
        for (t, name) in [
            ("MX", "@"),
            ("TXT", "@"),
            ("A", "mail"),
            ("A", "webmail"),
            ("CNAME", "autodiscover"),
            ("A", "ftp"),
            ("A", "ns1"),
            ("A", "mail.example.com"),
            ("CNAME", "_acme-challenge"),
            ("A", "smtp.eu"),
            ("SRV", "_sip._tcp"),
        ] {
            assert!(!proxy_by_default(t, name, "example.com"), "{t} {name}");
        }
    }

    #[test]
    fn registrar_parking_is_replaceable_only_when_agreed() {
        // Bought at Namecheap, moved to Cloudflare: the parking records came along.
        let existing = vec![
            cf("park-a", "A", "example-news.com", "192.64.119.95"),
            cf("park-www", "CNAME", "www.example-news.com", "parkingpage.namecheap.com"),
            cf("mx", "MX", "mail.example-news.com", "mx.example.net"),
            cf("txt", "TXT", "mail.example-news.com", "keep me"),
        ];
        let desired = vec![
            want("A", "example-news.com", "192.0.2.10"),
            want("CNAME", "www.example-news.com", "example-news.com"),
            want("A", "mail.example-news.com", "192.0.2.10"), // no address record there → create
            want("CNAME", "mail.example-news.com", "example-news.com"), // MX/TXT in the way → never replaceable
        ];
        let ctx = PlanContext { domain: "example-news.com", zone: "example-news.com", ipv6_web: false };
        let mut items = plan_sync(&ctx, &desired, &existing);
        match &items[0].action {
            PlanAction::Conflict { replaceable, parking, .. } => {
                assert!(*replaceable);
                assert_eq!(*parking, Some("Namecheap parking page"));
            }
            a => panic!("expected conflict, got {a:?}"),
        }
        assert!(matches!(items[1].action, PlanAction::Conflict { replaceable: true, parking: Some(_), .. }));
        assert!(matches!(items[2].action, PlanAction::Create));
        assert!(matches!(items[3].action, PlanAction::Conflict { replaceable: false, .. }));

        // Without the user's agreement nothing changes.
        allow_replace(&mut items, &[]);
        assert_eq!(summarize(&items).replace, 0);

        allow_replace(&mut items, &["Example-News.com.".to_owned(), "mail.example-news.com".to_owned()]);
        let got = actions(&items);
        assert_eq!(got[0].1, "replace:park-a");
        assert_eq!(got[1].1, "conflict", "www was not agreed to");
        assert_eq!(got[3].1, "conflict", "a non-replaceable conflict stays one even when named");
        if let PlanAction::Replace { replaces, .. } = &items[0].action {
            assert_eq!(replaces, &vec!["A 192.64.119.95".to_owned()]);
        }
    }

    #[test]
    fn parking_hint_matches_known_targets_only() {
        assert!(parking_hint(&cf("1", "CNAME", "www.x.com", "parkingpage.namecheap.com.")).is_some());
        assert!(parking_hint(&cf("1", "CNAME", "x.com", "x.sedoparking.com")).is_some());
        assert!(parking_hint(&cf("1", "CNAME", "x.com", "notparkingpage.namecheap.com.evil.net")).is_none());
        assert!(parking_hint(&cf("1", "A", "x.com", "203.0.113.5")).is_none());
        assert!(parking_hint(&cf("1", "TXT", "x.com", "parkingpage.namecheap.com")).is_none());
    }

    #[test]
    fn plan_for_subdomain_domain() {
        let existing = cf_fixture();
        let mut managed = want("A", "app.example.com", "192.0.2.11");
        managed.cf_record_id = Some("rec-app-a".to_owned());
        let mut in_sync = want("TXT", "app.example.com", "verification=abc");
        in_sync.cf_record_id = Some("rec-app-txt".to_owned());
        let desired = vec![
            managed,                                            // managed, differs → update
            in_sync,                                            // managed, same → in sync
            want("A", "www.app.example.com", "192.0.2.11"),     // www below a sub → skip
            want("NS", "app.example.com", "ns1.panel.example"), // delegation → skip
            want("AAAA", "app.example.com", "2001:DB8:0::11"),  // IPv6 web → create
        ];
        let items = plan_sync(&PlanContext { domain: "app.example.com", zone: "example.com", ipv6_web: true }, &desired, &existing);
        let got = actions(&items);
        assert_eq!(got[0].1, "update:rec-app-a");
        assert_eq!(got[1].1, "in_sync:rec-app-txt");
        assert_eq!(got[2].1, "skip");
        assert_eq!(got[3].1, "skip");
        assert_eq!(got[4].1, "create");
        if let PlanAction::Update { current, .. } = &items[0].action {
            assert_eq!(current, "A 192.0.2.10");
        }
    }

    #[test]
    fn plan_never_adopts_one_record_twice() {
        let existing = cf_fixture();
        let desired = vec![want("A", "example.com", "192.0.2.10"), want("A", "example.com", "192.0.2.10")];
        let items = plan_sync(&PlanContext { domain: "example.com", zone: "example.com", ipv6_web: true }, &desired, &existing);
        let got = actions(&items);
        assert_eq!(got[0].1, "adopt:rec-apex-a");
        // The second copy may not take the same record; the name already has
        // that A record, so it is a conflict rather than a duplicate.
        assert_eq!(got[1].1, "conflict");
    }

    #[test]
    fn txt_and_host_content_normalise() {
        assert_eq!(norm_content("TXT", "\"v=spf1 \" \"-all\""), "v=spf1 -all");
        assert_eq!(norm_content("CNAME", "Target.Example.com."), "target.example.com");
        assert_eq!(norm_content("AAAA", "2001:DB8:0:0::1"), "2001:db8::1");
        assert_eq!(record_kind("example.com", "TXT", "default._domainkey.example.com", "\"v=DKIM1; k=rsa; p=AB\""), "dkim");
        assert_eq!(record_kind("example.com", "TXT", "_dmarc.example.com", "v=DMARC1; p=none"), "dmarc");
        assert_eq!(record_kind("example.com", "CNAME", "www.example.com", "example.com"), "web");
        assert_eq!(record_kind("example.com", "A", "api.example.com", "192.0.2.1"), "dns");
    }

    #[test]
    fn spf_removal_only_takes_our_mechanisms() {
        let ours = vec!["ip4:192.0.2.10".to_owned(), "ip6:2001:db8::1".to_owned()];
        // Merged into someone's record: only ours goes, theirs stays.
        assert_eq!(
            remove_spf_mechanisms("\"v=spf1 include:_spf.google.com ip4:192.0.2.10 ip6:2001:db8::1 ~all\"", &ours, false),
            SpfRemoval::Update("v=spf1 include:_spf.google.com ~all".to_owned())
        );
        // Even when the panel created it, others' mechanisms keep it alive.
        assert_eq!(
            remove_spf_mechanisms("v=spf1 mx ip4:192.0.2.10 include:mailgun.org ~all", &[ours.clone(), vec!["mx".to_owned()]].concat(), true),
            SpfRemoval::Update("v=spf1 include:mailgun.org ~all".to_owned())
        );
        // Created and only ours left: the record goes.
        assert_eq!(
            remove_spf_mechanisms("v=spf1 mx ip4:192.0.2.10 ip6:2001:db8::1 ~all", &[ours.clone(), vec!["mx".to_owned()]].concat(), true),
            SpfRemoval::Delete
        );
        // A merged record is never deleted, even when nothing else remains.
        assert_eq!(
            remove_spf_mechanisms("v=spf1 IP4:192.0.2.10 -all", &ours, false),
            SpfRemoval::Update("v=spf1 -all".to_owned())
        );
        assert_eq!(remove_spf_mechanisms("v=spf1 include:_spf.google.com ~all", &ours, true), SpfRemoval::Unchanged);
        // redirect= is someone else's modifier.
        assert_eq!(
            remove_spf_mechanisms("v=spf1 ip4:192.0.2.10 redirect=_spf.example.com", &ours, true),
            SpfRemoval::Update("v=spf1 redirect=_spf.example.com".to_owned())
        );
        assert_eq!(spf_terms("\"v=spf1 a mx ip4:1.2.3.4 -all\""), vec!["a", "mx", "ip4:1.2.3.4"]);
    }

    fn row(id: u128, cf: &str, t: &str, name: &str, content: &str, kind: &str, origin: &str, spf: &[&str]) -> OwnershipRow {
        OwnershipRow {
            id: Uuid::from_u128(id),
            domain_id: Uuid::nil(),
            zone_id: "z".to_owned(),
            cf_record_id: cf.to_owned(),
            record_type: t.to_owned(),
            name: name.to_owned(),
            content: content.to_owned(),
            kind: kind.to_owned(),
            origin: origin.to_owned(),
            spf_added: spf.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn rec(id: &str, t: &str, name: &str, content: &str) -> CfDnsRecord {
        CfDnsRecord { id: id.to_owned(), record_type: t.to_owned(), name: name.to_owned(), content: content.to_owned(), ttl: 1, proxied: false, priority: None }
    }

    #[test]
    fn cleanup_touches_only_unchanged_ledger_records() {
        let current = vec![
            rec("a", "A", "example.com", "192.0.2.10"),
            rec("b", "A", "www.example.com", "198.51.100.1"),
            rec("spf", "TXT", "example.com", "\"v=spf1 include:_spf.google.com ip4:192.0.2.10 ~all\""),
            rec("dkim", "TXT", "default._domainkey.example.com", "v=DKIM1; k=rsa; p=AAAA"),
            rec("legacy", "A", "ftp.example.com", "192.0.2.10"),
        ];
        let rows = vec![
            row(1, "a", "A", "example.com", "192.0.2.10", "web", "created", &[]),
            row(2, "b", "A", "www.example.com", "192.0.2.10", "web", "adopted", &[]), // changed since
            row(3, "spf", "TXT", "example.com", "v=spf1 include:_spf.google.com ip4:192.0.2.10 ~all", "spf", "merged", &["ip4:192.0.2.10"]),
            row(4, "dkim", "TXT", "default._domainkey.example.com", "\"v=DKIM1; k=rsa; p=AAAA\"", "dkim", "created", &[]),
            row(5, "gone", "MX", "example.com", "mail.panel.example", "mx", "created", &[]),
            row(6, "legacy", "A", "ftp.example.com", "192.0.2.10", "dns", "legacy", &[]),
        ];
        let plan = plan_cleanup(&rows, &current);
        assert_eq!(plan[0].action, CleanupAction::Delete);
        assert!(plan[0].default_selected);
        assert!(matches!(plan[1].action, CleanupAction::Leave { .. }));
        assert!(!plan[1].default_selected);
        assert_eq!(plan[2].action, CleanupAction::UpdateSpf { new_content: "v=spf1 include:_spf.google.com ~all".to_owned() });
        assert!(plan[2].default_selected);
        assert_eq!(plan[3].action, CleanupAction::Delete);
        assert_eq!(plan[4].action, CleanupAction::Gone);
        assert_eq!(plan[5].action, CleanupAction::Delete);
        assert!(!plan[5].default_selected, "legacy rows are offered but not pre-ticked");
    }

    #[test]
    fn legacy_spf_row_derives_mechanisms_from_recorded_content() {
        let current = vec![rec("s", "TXT", "example.com", "v=spf1 a mx ip4:192.0.2.10 include:other.example ~all")];
        let rows = vec![row(1, "s", "TXT", "example.com", "\"v=spf1 a mx ip4:192.0.2.10 ~all\"", "spf", "legacy", &[])];
        let plan = plan_cleanup(&rows, &current);
        assert_eq!(plan[0].action, CleanupAction::UpdateSpf { new_content: "v=spf1 include:other.example ~all".to_owned() });
    }

    #[test]
    fn desired_records_from_panel_rows() {
        let r = crate::models::dns::DnsRecord {
            id: Uuid::nil(),
            domain_id: Some(Uuid::nil()),
            name: "mail".to_owned(),
            record_type: "MX".to_owned(),
            content: "mx.example.com.".to_owned(),
            ttl: Some(30),
            priority: Some(10),
            cf_record_id: None,
            cf_proxied: false,
            server_zone: None,
            created_at: None,
            updated_at: None,
        };
        let d = DesiredRecord::from_panel(&r, "Example.com");
        assert_eq!(d.name, "mail.example.com");
        assert_eq!(d.content, "mx.example.com");
        assert_eq!(d.ttl, 1, "TTLs Cloudflare refuses become automatic");
        assert_eq!(d.priority, Some(10));
    }
}
