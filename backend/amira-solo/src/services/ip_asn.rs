//! Network (autonomous system) of an IP address, from DB-IP's "IP to ASN
//! Lite" database (CC BY 4.0, a new edition every month; the attribution is
//! shown wherever the panel shows networks). Bot Protection groups clients
//! by network ("Tencent Cloud, 37 addresses") and blocks a whole network
//! with the address ranges listed here ([`networks_of`]). Lookups run on
//! this server: no address is sent anywhere. `tasks::geoip_task` downloads
//! the database next to the GeoIP one (`refresh_if_stale`); without it, lookups
//! return `None` and network rules are skipped.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use maxminddb::Reader;
use serde::Serialize;

use crate::error::AppError;
use crate::services::geoip;

pub const DB_PATH: &str = "/opt/amira-solo/data/geoip/dbip-asn-lite.mmdb";
pub const ATTRIBUTION: &str = "IP to ASN data by DB-IP";
pub const ATTRIBUTION_URL: &str = "https://db-ip.com";

const MAX_AGE: Duration = Duration::from_secs(32 * 86_400);
const RECHECK: Duration = Duration::from_secs(60);
const MAX_DOWNLOAD: u64 = 64 << 20;
const MAX_DATABASE: u64 = 256 << 20;
/// Most address ranges one network rule may hold (a few very large
/// providers have more; the rule is then refused rather than cut short).
pub const MAX_NETWORKS: usize = 20_000;

/// One autonomous system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Asn {
    pub number: u32,
    pub org: String,
}

struct Loaded {
    reader: Arc<Reader<Vec<u8>>>,
    mtime: SystemTime,
    checked: Instant,
}

static DB: RwLock<Option<Loaded>> = RwLock::new(None);

/// Address ranges per network, for the database file of that mtime.
type RangeCache = Option<(SystemTime, HashMap<u32, Arc<Vec<String>>>)>;
static RANGES: Mutex<RangeCache> = Mutex::new(None);

fn file_mtime() -> Option<SystemTime> {
    std::fs::metadata(DB_PATH).and_then(|m| m.modified()).ok()
}

fn reader() -> Option<Arc<Reader<Vec<u8>>>> {
    if let Ok(guard) = DB.read() {
        if let Some(loaded) = guard.as_ref().filter(|l| l.checked.elapsed() < RECHECK) {
            return Some(loaded.reader.clone());
        }
    }
    let mtime = file_mtime();
    let mut guard = DB.write().ok()?;
    let Some(mtime) = mtime else {
        *guard = None;
        return None;
    };
    if let Some(loaded) = guard.as_mut().filter(|l| l.mtime == mtime) {
        loaded.checked = Instant::now();
        return Some(loaded.reader.clone());
    }
    match std::fs::read(DB_PATH).map_err(|e| e.to_string()).and_then(|b| Reader::from_source(b).map_err(|e| e.to_string())) {
        Ok(reader) => {
            let reader = Arc::new(reader);
            *guard = Some(Loaded { reader: reader.clone(), mtime, checked: Instant::now() });
            Some(reader)
        }
        Err(e) => {
            tracing::warn!(error = %e, path = DB_PATH, "ASN database unreadable");
            *guard = None;
            None
        }
    }
}

/// Whether network lookups work.
#[must_use]
pub fn available() -> bool {
    reader().is_some()
}

/// The network of `ip`; `None` for private addresses, unknown ranges, or
/// without the database.
#[must_use]
pub fn lookup(ip: &str) -> Option<Asn> {
    let addr: IpAddr = ip.trim().parse().ok()?;
    if !geoip::is_public_ip(ip) {
        return None;
    }
    let reader = reader()?;
    lookup_in(&reader, addr)
}

fn lookup_in<S: AsRef<[u8]>>(reader: &Reader<S>, addr: IpAddr) -> Option<Asn> {
    let found = reader.lookup(addr).ok()?.decode::<maxminddb::geoip2::Asn>().ok()??;
    Some(Asn {
        number: found.autonomous_system_number?,
        org: found.autonomous_system_organization.unwrap_or("").to_owned(),
    })
}

/// `AS132203`, `as132203` or `132203` → 132203.
#[must_use]
pub fn parse_asn(s: &str) -> Option<u32> {
    let t = s.trim();
    let digits = t.strip_prefix("AS").or_else(|| t.strip_prefix("as")).unwrap_or(t);
    digits.parse::<u32>().ok().filter(|n| *n > 0)
}

/// Every address range (CIDR, IPv4 and IPv6) of network `asn`, from the
/// whole database (a second or two, cached until the file changes).
/// `None` without the database.
pub fn networks_of(asn: u32) -> Option<Arc<Vec<String>>> {
    let mtime = file_mtime()?;
    if let Ok(cache) = RANGES.lock() {
        if let Some((m, map)) = cache.as_ref() {
            if *m == mtime {
                if let Some(v) = map.get(&asn) {
                    return Some(v.clone());
                }
            }
        }
    }
    let reader = reader()?;
    let list = Arc::new(scan(&reader, asn));
    if let Ok(mut cache) = RANGES.lock() {
        match cache.as_mut() {
            Some((m, map)) if *m == mtime => {
                map.insert(asn, list.clone());
            }
            _ => *cache = Some((mtime, HashMap::from([(asn, list.clone())]))),
        }
    }
    Some(list)
}

fn scan<S: AsRef<[u8]>>(reader: &Reader<S>, asn: u32) -> Vec<String> {
    // Records of one network share one data offset: decode each offset once.
    let mut by_offset: HashMap<usize, bool> = HashMap::new();
    let mut out = Vec::new();
    for root in ["0.0.0.0/0", "::/0"] {
        let Ok(net) = root.parse() else { continue };
        let Ok(iter) = reader.within(net, Default::default()) else { continue };
        for item in iter.flatten() {
            let hit = match item.offset() {
                Some(off) => *by_offset.entry(off).or_insert_with(|| {
                    item.decode::<maxminddb::geoip2::Asn>().ok().flatten().and_then(|a| a.autonomous_system_number) == Some(asn)
                }),
                None => false,
            };
            if hit {
                if let Ok(n) = item.network() {
                    let s = n.to_string();
                    // The IPv4 part of an IPv6 tree (::a.b.c.d/x, ::ffff:…)
                    // duplicates the IPv4 ranges found under 0.0.0.0/0.
                    if !s.starts_with("::") {
                        out.push(s);
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The edition date of the database (`YYYY-MM-DD`).
#[must_use]
pub fn edition() -> Option<String> {
    let reader = reader()?;
    let epoch = i64::try_from(reader.metadata().build_epoch).ok()?;
    chrono::DateTime::from_timestamp(epoch, 0).map(|d| d.format("%Y-%m-%d").to_string())
}

/// Download the current edition when the database is missing or older than
/// a month. Returns whether a new file was installed.
pub async fn refresh_if_stale(http: &reqwest::Client) -> Result<bool, AppError> {
    let fresh = file_mtime().and_then(|m| m.elapsed().ok()).is_some_and(|age| age < MAX_AGE);
    if fresh {
        return Ok(false);
    }
    let now = chrono::Utc::now().date_naive();
    let last_month = now - chrono::Months::new(1);
    let mut last_error = String::new();
    // The new month's file appears a day or so into the month; last month's
    // from the mirror beats waiting on a slow db-ip.com.
    for (base, month) in geoip::SOURCES.iter().flat_map(|b| [(b, now), (b, last_month)]) {
        let url = format!("{base}/dbip-asn-lite-{}.mmdb.gz", month.format("%Y-%m"));
        match download(http, &url).await {
            Ok(database) => {
                install(database).await?;
                tracing::info!(%url, "ASN database updated");
                return Ok(true);
            }
            Err(e) => last_error = format!("{url}: {e}"),
        }
    }
    Err(AppError::Internal(format!("ASN database download failed: {last_error}")))
}

async fn download(http: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let response = http.get(url).timeout(Duration::from_secs(300)).send().await.map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    if response.content_length().is_some_and(|n| n > MAX_DOWNLOAD) {
        return Err("file too large".to_owned());
    }
    let gz = response.bytes().await.map_err(|e| e.to_string())?;
    if gz.len() as u64 > MAX_DOWNLOAD {
        return Err("file too large".to_owned());
    }
    tokio::task::spawn_blocking(move || {
        use std::io::Read as _;
        let mut database = Vec::new();
        flate2::read::GzDecoder::new(&gz[..])
            .take(MAX_DATABASE)
            .read_to_end(&mut database)
            .map_err(|e| format!("not a gzip file: {e}"))?;
        let reader = Reader::from_source(&database[..]).map_err(|e| format!("not an ASN database: {e}"))?;
        // Google's resolver is in Google's network.
        if lookup_in(&reader, IpAddr::from([8, 8, 8, 8])).map(|a| a.number) != Some(15169) {
            return Err("database does not place 8.8.8.8 in AS15169".to_owned());
        }
        Ok(database)
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn install(database: Vec<u8>) -> Result<(), AppError> {
    let path = std::path::Path::new(DB_PATH);
    let dir = path.parent().unwrap_or(std::path::Path::new("/"));
    tokio::fs::create_dir_all(dir).await.map_err(|e| AppError::Io(format!("{}: {e}", dir.display())))?;
    let tmp = path.with_extension("mmdb.new");
    tokio::fs::write(&tmp, &database).await.map_err(|e| AppError::Io(format!("{}: {e}", tmp.display())))?;
    tokio::fs::rename(&tmp, path).await.map_err(|e| AppError::Io(format!("{DB_PATH}: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asn_numbers_parse() {
        assert_eq!(parse_asn("AS132203"), Some(132203));
        assert_eq!(parse_asn(" as15169 "), Some(15169));
        assert_eq!(parse_asn("13335"), Some(13335));
        assert_eq!(parse_asn("AS0"), None);
        assert_eq!(parse_asn("ASx"), None);
        assert_eq!(lookup("10.0.0.1"), None);
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;

    /// Downloads the real database (about 8 MB): `cargo test -- --ignored ip_asn`.
    #[tokio::test]
    #[ignore = "downloads from db-ip.com"]
    async fn downloads_and_lists_networks() {
        let http = reqwest::Client::new();
        let month = chrono::Utc::now().date_naive() - chrono::Months::new(1);
        let url = format!("https://download.db-ip.com/free/dbip-asn-lite-{}.mmdb.gz", month.format("%Y-%m"));
        let database = download(&http, &url).await.unwrap();
        let reader = Reader::from_source(database).unwrap();
        assert_eq!(lookup_in(&reader, "1.1.1.1".parse().unwrap()).unwrap().number, 13335);
        let nets = scan(&reader, 13335);
        assert!(nets.iter().any(|n| n == "1.1.1.0/24"), "{:?}", &nets[..nets.len().min(10)]);
        assert!(nets.iter().any(|n| n.contains(':')));
    }
}
