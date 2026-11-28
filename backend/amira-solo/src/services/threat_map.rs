//! Threat map: who is probing or attacking this server and from where.
//!
//! Sources, over the last `hours`:
//! - firewall: connections UFW blocked (`tasks::firewall_log_parser` parses
//!   ufw.log into `firewall_logs`), only to ports the firewall keeps closed. A "block" on
//!   an open port (80, 443, 22…) is almost always a late packet of a normal,
//!   already-closed connection, so counting it would show real visitors as
//!   attackers;
//! - waf: requests ModSecurity blocked (`waf_events`, from
//!   `services::waf_audit_log`);
//! - fail2ban: addresses banned right now (brute-force logins).
//!
//! Each address gets its country from `services::geoip`. Ported from Amira
//! Pro (same JSON as its Security → Threat Map).

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;

use crate::error::AppError;
use crate::services::geoip::{self, Country};

/// Addresses listed in `attackers`.
const TOP_ATTACKERS: usize = 50;
/// Events in the live feed per response.
const MAX_EVENTS: i64 = 150;

#[derive(Debug, Serialize)]
pub struct ThreatMap {
    pub generated_at: DateTime<Utc>,
    pub hours: i32,
    /// This server's country (where the arcs on the map end): the admin's
    /// choice, else the GeoIP country of its address (which can be wrong:
    /// a provider's range registered in another country).
    pub server: Option<Country>,
    /// `setting` or `geoip`.
    pub server_source: &'static str,
    pub totals: Totals,
    pub countries: Vec<CountryCount>,
    pub attackers: Vec<Attacker>,
    /// Newest first; only those after `since` when it was given.
    pub events: Vec<Event>,
    pub geoip: GeoipInfo,
}

#[derive(Debug, Default, Serialize)]
pub struct Totals {
    pub events: i64,
    pub unique_ips: usize,
    pub countries: usize,
    pub firewall_blocks: i64,
    pub waf_blocks: i64,
    pub banned_now: usize,
}

#[derive(Debug, Serialize)]
pub struct CountryCount {
    pub code: String,
    pub name: String,
    pub events: i64,
    pub ips: usize,
}

#[derive(Debug, Serialize)]
pub struct Attacker {
    pub ip: String,
    pub country: Option<Country>,
    pub events: i64,
    pub firewall: i64,
    pub waf: i64,
    /// fail2ban jails that ban the address now.
    pub banned_in: Vec<String>,
    pub last_seen: Option<DateTime<Utc>>,
    /// Some of the closed ports it tried (firewall), at most 6.
    pub ports: Vec<i32>,
    /// How many different closed ports it tried (a port scan tries many).
    pub port_count: i64,
    /// Sites its blocked requests were for (WAF), at most 3.
    pub domains: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Event {
    pub at: DateTime<Utc>,
    pub ip: String,
    pub country: Option<Country>,
    /// `firewall` or `waf`.
    pub kind: &'static str,
    pub port: Option<i32>,
    pub protocol: Option<String>,
    /// WAF rule message.
    pub message: Option<String>,
    pub domain: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct GeoipInfo {
    pub available: bool,
    pub edition: Option<String>,
    pub attribution: &'static str,
    pub attribution_url: &'static str,
}

#[derive(sqlx::FromRow)]
struct IpRow {
    ip: String,
    events: i64,
    last_seen: Option<DateTime<Utc>>,
    extra: Vec<String>,
    distinct_extra: i64,
}

#[derive(sqlx::FromRow)]
struct EventRow {
    at: DateTime<Utc>,
    ip: String,
    kind: String,
    port: Option<i32>,
    protocol: Option<String>,
    message: Option<String>,
    domain: Option<String>,
}

/// `hours` is clamped to 1..=168 (a week).
pub async fn build(
    db: &PgPool,
    hours: i32,
    since: Option<DateTime<Utc>>,
    server_ip: Option<&str>,
) -> Result<ThreatMap, AppError> {
    let hours = hours.clamp(1, 168);
    let open_ports = open_ports().await;

    let firewall: Vec<IpRow> = sqlx::query_as(
        "SELECT src_ip AS ip, COUNT(*)::BIGINT AS events, MAX(logged_at) AS last_seen, \
                COALESCE((ARRAY_AGG(DISTINCT dst_port::TEXT) FILTER (WHERE dst_port IS NOT NULL))[1:6], '{}') AS extra, \
                COUNT(DISTINCT dst_port)::BIGINT AS distinct_extra \
         FROM firewall_logs \
         WHERE action IN ('BLOCK', 'LIMIT') AND COALESCE(direction, 'IN') = 'IN' \
           AND logged_at >= NOW() - make_interval(hours => $1) \
           AND src_ip IS NOT NULL AND NOT (COALESCE(dst_port, -1) = ANY($2::INT[])) \
         GROUP BY src_ip ORDER BY 2 DESC LIMIT 20000",
    )
    .bind(hours)
    .bind(&open_ports)
    .fetch_all(db)
    .await?;
    let waf: Vec<IpRow> = sqlx::query_as(
        "SELECT client_ip AS ip, COUNT(*)::BIGINT AS events, MAX(created_at) AS last_seen, \
                COALESCE((ARRAY_AGG(DISTINCT domain) FILTER (WHERE domain IS NOT NULL))[1:3], '{}') AS extra, \
                COUNT(DISTINCT domain)::BIGINT AS distinct_extra \
         FROM waf_events \
         WHERE created_at >= NOW() - make_interval(hours => $1) AND client_ip IS NOT NULL \
         GROUP BY client_ip ORDER BY 2 DESC LIMIT 20000",
    )
    .bind(hours)
    .fetch_all(db)
    .await?;
    let banned = match crate::services::fail2ban::get_status().await {
        Ok(status) => status
            .jails
            .into_iter()
            .flat_map(|j| {
                let jail = j.name;
                j.banned_ips.into_iter().map(move |ip| (ip, jail.clone()))
            })
            .collect(),
        Err(e) => {
            tracing::debug!(error = %e, "threat map: fail2ban status unavailable");
            Vec::new()
        }
    };

    let mut map = merge(canonical_rows(firewall), canonical_rows(waf), banned.into_iter().map(|(ip, j)| (canonical(&ip), j)).collect());
    // The LAN is never an attacker here; a public address the database
    // does not know is listed without a country.
    map.retain(|a| geoip::is_public_ip(&a.ip));
    for a in &mut map {
        a.country = geoip::country(&a.ip);
    }

    let mut totals = Totals {
        unique_ips: map.len(),
        banned_now: map.iter().filter(|a| !a.banned_in.is_empty()).count(),
        ..Totals::default()
    };
    let mut by_country: HashMap<String, CountryCount> = HashMap::new();
    for a in &map {
        totals.firewall_blocks += a.firewall;
        totals.waf_blocks += a.waf;
        if let Some(c) = &a.country {
            let entry = by_country.entry(c.code.clone()).or_insert_with(|| CountryCount {
                code: c.code.clone(),
                name: c.name.clone(),
                events: 0,
                ips: 0,
            });
            entry.events += a.events.max(1);
            entry.ips += 1;
        }
    }
    totals.events = totals.firewall_blocks + totals.waf_blocks;
    totals.countries = by_country.len();
    let mut countries: Vec<CountryCount> = by_country.into_values().collect();
    countries.sort_by(|a, b| b.events.cmp(&a.events).then_with(|| a.code.cmp(&b.code)));

    map.sort_by(|a, b| {
        b.events
            .cmp(&a.events)
            .then_with(|| b.banned_in.len().cmp(&a.banned_in.len()))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
    });
    map.truncate(TOP_ATTACKERS);

    let events = events(db, hours, since, &open_ports).await?;
    let (server, server_source) = match server_location(db).await {
        Some(c) => (Some(c), "setting"),
        None => (server_ip.and_then(geoip::country), "geoip"),
    };

    Ok(ThreatMap {
        generated_at: Utc::now(),
        hours,
        server,
        server_source,
        totals,
        countries,
        attackers: map,
        events,
        geoip: GeoipInfo {
            available: geoip::available(),
            edition: geoip::edition(),
            attribution: geoip::ATTRIBUTION,
            attribution_url: geoip::ATTRIBUTION_URL,
        },
    })
}

const LOCATION_KEY: &str = "threat_map_server_country";

/// The server location the admin chose (`CODE:Name` in panel_settings).
async fn server_location(db: &PgPool) -> Option<Country> {
    let value: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
        .bind(LOCATION_KEY)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
    let (code, name) = value?.split_once(':').map(|(c, n)| (c.to_owned(), n.to_owned()))?;
    Some(Country { code, name })
}

/// Set (or with `None`, clear) where this server is shown on the map.
pub async fn set_server_location(db: &PgPool, location: Option<Country>) -> Result<(), AppError> {
    match location {
        None => {
            sqlx::query("DELETE FROM panel_settings WHERE key = $1").bind(LOCATION_KEY).execute(db).await?;
        }
        Some(c) => {
            let code = c.code.trim().to_ascii_uppercase();
            let name = c.name.trim();
            if code.len() != 2 || !code.chars().all(|ch| ch.is_ascii_uppercase()) {
                return Err(AppError::Validation("country code must be two letters".to_owned()));
            }
            if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
                return Err(AppError::Validation("invalid country name".to_owned()));
            }
            sqlx::query(
                "INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, $2, 'security', NOW()) \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
            )
            .bind(LOCATION_KEY)
            .bind(format!("{code}:{name}"))
            .execute(db)
            .await?;
        }
    }
    Ok(())
}

/// The usual short form of an address: ufw logs IPv6 fully expanded
/// (`2a06:4880:0000:0000:…`), fail2ban and ModSecurity compressed.
fn canonical(ip: &str) -> String {
    ip.trim().parse::<std::net::IpAddr>().map_or_else(|_| ip.trim().to_owned(), |a| a.to_string())
}

/// Rows whose addresses differed only in spelling are added together.
fn canonical_rows(rows: Vec<IpRow>) -> Vec<IpRow> {
    let mut by_ip: HashMap<String, IpRow> = HashMap::new();
    for mut row in rows {
        row.ip = canonical(&row.ip);
        match by_ip.get_mut(&row.ip) {
            Some(existing) => {
                existing.events += row.events;
                existing.last_seen = existing.last_seen.max(row.last_seen);
                existing.distinct_extra = existing.distinct_extra.max(row.distinct_extra);
            }
            None => {
                by_ip.insert(row.ip.clone(), row);
            }
        }
    }
    by_ip.into_values().collect()
}

/// One entry per address from the three sources.
fn merge(firewall: Vec<IpRow>, waf: Vec<IpRow>, banned: Vec<(String, String)>) -> Vec<Attacker> {
    let mut by_ip: HashMap<String, Attacker> = HashMap::new();
    let blank = |ip: &str| Attacker {
        ip: ip.to_owned(),
        country: None,
        events: 0,
        firewall: 0,
        waf: 0,
        banned_in: Vec::new(),
        last_seen: None,
        ports: Vec::new(),
        port_count: 0,
        domains: Vec::new(),
    };
    for row in firewall {
        let a = by_ip.entry(row.ip.clone()).or_insert_with(|| blank(&row.ip));
        a.firewall += row.events;
        a.events += row.events;
        a.last_seen = a.last_seen.max(row.last_seen);
        a.ports = row.extra.iter().filter_map(|p| p.parse().ok()).collect();
        a.ports.sort_unstable();
        a.port_count = row.distinct_extra;
    }
    for row in waf {
        let a = by_ip.entry(row.ip.clone()).or_insert_with(|| blank(&row.ip));
        a.waf += row.events;
        a.events += row.events;
        a.last_seen = a.last_seen.max(row.last_seen);
        a.domains = row.extra;
    }
    for (ip, jail) in banned {
        let a = by_ip.entry(ip.clone()).or_insert_with(|| blank(&ip));
        if !a.banned_in.contains(&jail) {
            a.banned_in.push(jail);
        }
    }
    by_ip.into_values().collect()
}

async fn events(
    db: &PgPool,
    hours: i32,
    since: Option<DateTime<Utc>>,
    open_ports: &[i32],
) -> Result<Vec<Event>, AppError> {
    let rows: Vec<EventRow> = sqlx::query_as(
        "(SELECT logged_at AS at, src_ip AS ip, 'firewall' AS kind, dst_port AS port, protocol, \
                 NULL::TEXT AS message, NULL::TEXT AS domain \
          FROM firewall_logs \
          WHERE action IN ('BLOCK', 'LIMIT') AND COALESCE(direction, 'IN') = 'IN' AND src_ip IS NOT NULL \
            AND logged_at >= NOW() - make_interval(hours => $1) \
            AND ($2::TIMESTAMPTZ IS NULL OR logged_at > $2) AND NOT (COALESCE(dst_port, -1) = ANY($3::INT[])) \
          ORDER BY logged_at DESC LIMIT $4) \
         UNION ALL \
         (SELECT created_at, client_ip, 'waf', NULL::INT, NULL::TEXT, message, domain \
          FROM waf_events \
          WHERE client_ip IS NOT NULL \
            AND created_at >= NOW() - make_interval(hours => $1) AND ($2::TIMESTAMPTZ IS NULL OR created_at > $2) \
          ORDER BY created_at DESC LIMIT $4) \
         ORDER BY at DESC LIMIT $4",
    )
    .bind(hours)
    .bind(since)
    .bind(open_ports)
    .bind(MAX_EVENTS)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|r| geoip::is_public_ip(&r.ip))
        .map(|r| Event {
            country: geoip::country(&r.ip),
            at: r.at,
            ip: canonical(&r.ip),
            kind: if r.kind == "waf" { "waf" } else { "firewall" },
            port: r.port,
            protocol: r.protocol,
            message: r.message,
            domain: r.domain,
        })
        .collect())
}

/// Ports the firewall allows from anywhere (open services).
async fn open_ports() -> Vec<i32> {
    match crate::services::firewall::get_status().await {
        Ok(status) => {
            let mut ports: HashSet<i32> = HashSet::new();
            for rule in status.rules.iter().filter(|r| {
                r.action.to_ascii_uppercase().starts_with("ALLOW")
                    && r.from.trim_start().starts_with("Anywhere")
            }) {
                ports.extend(rule_ports(&rule.to));
            }
            let mut ports: Vec<i32> = ports.into_iter().collect();
            ports.sort_unstable();
            ports
        }
        // Unknown rules: leave out the ports every panel server opens.
        Err(_) => vec![21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3080],
    }
}

/// Ports of a UFW rule target: `443/tcp`, `53`, `49152:50175/tcp (v6)`.
/// Ranges wider than 2048 ports are skipped (not worth listing).
fn rule_ports(to: &str) -> Vec<i32> {
    let spec = to.split(['/', ' ']).next().unwrap_or("");
    let parse = |s: &str| s.parse::<i32>().ok().filter(|p| (1..=65535).contains(p));
    if let Some((a, b)) = spec.split_once(':') {
        match (parse(a), parse(b)) {
            (Some(a), Some(b)) if b >= a && b - a <= 2048 => (a..=b).collect(),
            _ => Vec::new(),
        }
    } else {
        spec.split(',').filter_map(parse).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_shortened() {
        assert_eq!(canonical("2a06:4880:0000:0000:0000:0000:0000:0001"), "2a06:4880::1");
        assert_eq!(canonical(" 203.0.113.9 "), "203.0.113.9");
        assert_eq!(canonical("junk"), "junk");
    }

    #[test]
    fn ufw_rule_targets() {
        assert_eq!(rule_ports("443/tcp"), vec![443]);
        assert_eq!(rule_ports("53"), vec![53]);
        assert_eq!(rule_ports("22/tcp (v6)"), vec![22]);
        assert_eq!(rule_ports("80,443/tcp"), vec![80, 443]);
        assert_eq!(rule_ports("49152:49154/tcp"), vec![49152, 49153, 49154]);
        assert!(rule_ports("1:65535/tcp").is_empty());
        assert!(rule_ports("Anywhere").is_empty());
    }

    #[test]
    fn sources_merge_per_address() {
        let row = |ip: &str, n: i64, extra: &[&str]| IpRow {
            ip: ip.to_owned(),
            events: n,
            last_seen: None,
            extra: extra.iter().map(|s| (*s).to_owned()).collect(),
            distinct_extra: extra.len() as i64,
        };
        let merged = merge(
            vec![row("203.0.113.9", 5, &["8443", "23"])],
            vec![row("203.0.113.9", 2, &["a.la"]), row("198.51.100.1", 1, &[])],
            vec![("203.0.113.9".to_owned(), "sshd".to_owned()), ("192.0.2.7".to_owned(), "dovecot".to_owned())],
        );
        let a = merged.iter().find(|a| a.ip == "203.0.113.9").unwrap();
        assert_eq!((a.events, a.firewall, a.waf), (7, 5, 2));
        assert_eq!(a.ports, vec![23, 8443]);
        assert_eq!(a.port_count, 2);
        assert_eq!(a.domains, vec!["a.la"]);
        assert_eq!(a.banned_in, vec!["sshd"]);
        assert_eq!(merged.len(), 3);
    }
}

#[cfg(test)]
mod db_tests {
    /// Runs the real queries (read-only) against a panel database:
    /// `AMIRA_TEST_DATABASE_URL=postgres://… cargo test -- --ignored threat_map`.
    #[tokio::test]
    #[ignore = "needs a panel database"]
    async fn builds_from_a_real_database() {
        let Ok(url) = std::env::var("AMIRA_TEST_DATABASE_URL") else { return };
        let db = sqlx::PgPool::connect(&url).await.unwrap();
        for hours in [1, 24, 168] {
            let map = super::build(&db, hours, None, Some("8.8.8.8")).await.unwrap();
            let since = map.events.first().map(|e| e.at);
            super::build(&db, hours, since, None).await.unwrap();
            println!("{hours}h: {:?} countries={} attackers={} events={}", map.totals, map.countries.len(), map.attackers.len(), map.events.len());
        }
    }
}
