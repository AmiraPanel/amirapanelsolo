//! Country of an IP address, from DB-IP's "IP to Country Lite" database
//! (CC BY 4.0, a new edition every month; the attribution is shown wherever
//! the panel shows countries). Lookups run on this server: no address is
//! sent anywhere. `tasks::geoip_task` downloads the database and keeps it
//! current (`refresh_if_stale`); without it, lookups return `None`.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use maxminddb::Reader;
use serde::Serialize;

use crate::error::AppError;

pub const DB_PATH: &str = "/opt/amira-solo/data/geoip/dbip-country-lite.mmdb";
pub const ATTRIBUTION: &str = "IP geolocation by DB-IP";
pub const ATTRIBUTION_URL: &str = "https://db-ip.com";

/// A new edition is published at the start of every month.
const MAX_AGE: Duration = Duration::from_secs(32 * 86_400);
/// How often a lookup checks whether the file on disk was replaced.
const RECHECK: Duration = Duration::from_secs(60);
/// Where the monthly files are fetched from, in order: amirapanel.com's
/// mirror (scripts/sync-geoip-mirror.sh, fast from home and office lines
/// that time out on db-ip.com), then DB-IP itself. The content is checked
/// either way (`download`).
pub const SOURCES: [&str; 2] = ["https://amirapanel.com/downloads/geoip", "https://download.db-ip.com/free"];
const MAX_DOWNLOAD: u64 = 64 << 20;
const MAX_DATABASE: u64 = 256 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Country {
    /// ISO 3166-1 alpha-2, upper case.
    pub code: String,
    pub name: String,
}

struct Loaded {
    reader: Arc<Reader<Vec<u8>>>,
    mtime: SystemTime,
    checked: Instant,
}

static DB: RwLock<Option<Loaded>> = RwLock::new(None);

/// The database, (re)loaded when the file changed.
fn reader() -> Option<Arc<Reader<Vec<u8>>>> {
    if let Ok(guard) = DB.read() {
        if let Some(loaded) = guard.as_ref().filter(|l| l.checked.elapsed() < RECHECK) {
            return Some(loaded.reader.clone());
        }
    }
    let mtime = std::fs::metadata(DB_PATH).and_then(|m| m.modified()).ok();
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
            tracing::warn!(error = %e, path = DB_PATH, "GeoIP database unreadable");
            *guard = None;
            None
        }
    }
}

/// Whether country lookups work (the database is present and readable).
#[must_use]
pub fn available() -> bool {
    reader().is_some()
}

/// The country of `ip`; `None` for private and local addresses, unknown
/// ranges, or when the database is missing.
#[must_use]
pub fn country(ip: &str) -> Option<Country> {
    let addr: IpAddr = ip.trim().parse().ok()?;
    if !is_public(&addr) {
        return None;
    }
    let reader = reader()?;
    lookup(&reader, addr)
}

fn lookup<S: AsRef<[u8]>>(reader: &Reader<S>, addr: IpAddr) -> Option<Country> {
    let found = reader.lookup(addr).ok()?.decode::<maxminddb::geoip2::Country>().ok()??;
    let code = found.country.iso_code?.to_ascii_uppercase();
    let name = found.country.names.english.map_or_else(|| code.clone(), str::to_owned);
    Some(Country { code, name })
}

/// The edition date of the database (`YYYY-MM-DD`).
#[must_use]
pub fn edition() -> Option<String> {
    let reader = reader()?;
    let epoch = i64::try_from(reader.metadata().build_epoch).ok()?;
    chrono::DateTime::from_timestamp(epoch, 0).map(|d| d.format("%Y-%m-%d").to_string())
}

/// Whether `ip` is a public address (not private, loopback, link-local,
/// CGNAT, documentation...).
#[must_use]
pub fn is_public_ip(ip: &str) -> bool {
    ip.trim().parse::<IpAddr>().is_ok_and(|a| is_public(&a))
}

fn is_public(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80)
        }
    }
}

/// Download the current edition when the database is missing or older than
/// a month. Returns whether a new file was installed; on failure the old
/// file (if any) stays in use.
pub async fn refresh_if_stale(http: &reqwest::Client) -> Result<bool, AppError> {
    let fresh = std::fs::metadata(DB_PATH)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|m| m.elapsed().ok())
        .is_some_and(|age| age < MAX_AGE);
    if fresh {
        return Ok(false);
    }
    let now = chrono::Utc::now().date_naive();
    let last_month = now - chrono::Months::new(1);
    let mut last_error = String::new();
    // The new month's file appears a day or so into the month; last month's
    // from the mirror beats waiting on a slow db-ip.com.
    for (base, month) in SOURCES.iter().flat_map(|b| [(b, now), (b, last_month)]) {
        let url = format!("{base}/dbip-country-lite-{}.mmdb.gz", month.format("%Y-%m"));
        match download(http, &url).await {
            Ok(database) => {
                install(database).await?;
                tracing::info!(%url, "GeoIP database updated");
                return Ok(true);
            }
            Err(e) => last_error = format!("{url}: {e}"),
        }
    }
    Err(AppError::Internal(format!("GeoIP download failed: {last_error}")))
}

async fn download(http: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let response = http
        .get(url)
        .timeout(Duration::from_secs(300))
        .send()
        .await
        .map_err(|e| e.to_string())?;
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
        // Must open, and know a well-known address.
        let reader = Reader::from_source(&database[..]).map_err(|e| format!("not a GeoIP database: {e}"))?;
        if lookup(&reader, IpAddr::from([8, 8, 8, 8])).is_none() {
            return Err("database does not know 8.8.8.8".to_owned());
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
    fn private_and_local_addresses_are_not_looked_up() {
        for ip in ["10.1.2.3", "192.168.20.5", "127.0.0.1", "100.64.0.1", "::1", "fd00::1", "fe80::1", "0.0.0.0"] {
            assert!(!is_public(&ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "9.9.9.9", "2606:4700:4700::1111"] {
            assert!(is_public(&ip.parse().unwrap()), "{ip}");
        }
        assert_eq!(country("not an ip"), None);
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;

    /// Downloads the real database (about 4 MB): `cargo test -- --ignored geoip`.
    #[tokio::test]
    #[ignore = "downloads from db-ip.com"]
    async fn downloads_and_looks_up_the_real_database() {
        let http = reqwest::Client::new();
        let month = chrono::Utc::now().date_naive() - chrono::Months::new(1);
        let url = format!("https://download.db-ip.com/free/dbip-country-lite-{}.mmdb.gz", month.format("%Y-%m"));
        let database = download(&http, &url).await.unwrap();
        let reader = Reader::from_source(database).unwrap();
        let google = lookup(&reader, "8.8.8.8".parse().unwrap()).unwrap();
        assert_eq!((google.code.as_str(), google.name.as_str()), ("US", "United States"));
        assert!(lookup(&reader, "2001:4860:4860::8888".parse().unwrap()).is_some());
    }
}
