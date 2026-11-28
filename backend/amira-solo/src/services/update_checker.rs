//! Auto-update checker — shared logic used by both the daemon and admin routes.
//!
//! Queries a remote release API for the latest version and compares it against
//! the current `CARGO_PKG_VERSION`. If a newer version is detected, a row is
//! inserted into the `panel_updates` table with status `'available'`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

/// Information about an available update, returned by the release API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    /// Semantic version string (e.g. "0.2.0").
    pub version: String,
    /// URL to download the update archive.
    pub download_url: Option<String>,
    /// SHA-256 checksum of the download.
    pub checksum_sha256: Option<String>,
    /// Markdown release notes.
    pub release_notes: Option<String>,
    /// When this version was released.
    pub released_at: Option<DateTime<Utc>>,
}

/// Row type for reading the release API response.
#[derive(Debug, Deserialize)]
struct ReleaseResponse {
    version: String,
    #[serde(default)]
    download_url: Option<String>,
    #[serde(default)]
    checksum_sha256: Option<String>,
    #[serde(default)]
    release_notes: Option<String>,
    #[serde(default)]
    released_at: Option<DateTime<Utc>>,
}

/// Where Solo looks for its latest version by default.
pub const DEFAULT_CHECK_URL: &str = "https://amirapanel.com/downloads/solo/latest/VERSION";

/// Accept either the JSON release document or the plain `VERSION` file the
/// release script publishes. For the plain file, the archive URL is derived
/// from the published layout (`<base>/v<X.Y.Z>/amira-solo-release.tar.gz`).
fn parse_release(
    body: &str,
    check_url: &str,
) -> Result<ReleaseResponse, Box<dyn std::error::Error + Send + Sync>> {
    if let Ok(release) = serde_json::from_str::<ReleaseResponse>(body) {
        return Ok(release);
    }
    let version = body.lines().next().unwrap_or("").trim().to_owned();
    semver::Version::parse(&version)?;
    let base = check_url
        .strip_suffix("/latest/VERSION")
        .unwrap_or("https://amirapanel.com/downloads/solo");
    Ok(ReleaseResponse {
        download_url: Some(format!("{base}/v{version}/amira-solo-release.tar.gz")),
        version,
        checksum_sha256: None,
        release_notes: None,
        released_at: None,
    })
}

/// Check for updates by querying the remote release API.
///
/// 1. Reads the `update_check_url` from `panel_settings`.
/// 2. GETs the URL, expecting a JSON `ReleaseResponse`.
/// 3. Compares the remote version with `CARGO_PKG_VERSION` using semver.
/// 4. If a newer version is found, inserts a row into `panel_updates` with
///    status `'available'` (skips if that version is already tracked).
/// 5. Updates `last_update_check` in `panel_settings`.
/// 6. Returns `Some(UpdateInfo)` if a newer version is available, `None`
///    otherwise.
pub async fn check_for_updates(
    db: &PgPool,
    http_client: &reqwest::Client,
) -> Result<Option<UpdateInfo>, Box<dyn std::error::Error + Send + Sync>> {
    // 1. Read the update check URL from panel_settings.
    let url: Option<(String,)> =
        sqlx::query_as("SELECT value FROM panel_settings WHERE key = 'update_check_url'")
            .fetch_optional(db)
            .await?;

    // Releases are published as static files (scripts/publish-solo-release.sh):
    // <base>/latest/VERSION and <base>/v<X.Y.Z>/amira-solo-release.tar.gz.
    // releases.amirapanel.com, the old default, never existed, so a stored
    // value pointing there is treated as unset.
    let check_url = url
        .map(|r| r.0)
        .filter(|u| !u.contains("releases.amirapanel.com"))
        .unwrap_or_else(|| DEFAULT_CHECK_URL.to_owned());

    if check_url.is_empty() {
        return Err("update_check_url is empty".into());
    }

    // Validate URL to prevent SSRF — must be HTTPS and not target private networks.
    if !check_url.starts_with("https://") {
        return Err("update_check_url must use HTTPS".into());
    }
    // Resolve and check every address (169.254.169.254, 0.0.0.0,
    // IPv4-mapped IPv6 and names resolving inside included), then fetch
    // with a client that re-checks each connection.
    if let Err(e) = crate::services::net_guard::check_public_url(&check_url).await {
        return Err(format!("update_check_url must not target private networks ({e})").into());
    }
    if reqwest::Url::parse(&check_url).is_ok_and(|u| !u.username().is_empty() || u.password().is_some()) {
        return Err("update_check_url must not carry credentials".into());
    }

    // Check if updates are still available per the license. Read from the
    // verified (signed) license status, not the raw settings row, which
    // anyone with database access could edit. No verified license (free tier,
    // Community) means no updates limit.
    let updates_until = crate::services::license::get_license_status(db)
        .await
        .ok()
        .and_then(|s| s.updates_until);
    if let Some(until) = updates_until {
        if chrono::Utc::now() > until {
            tracing::info!("Updates expired (updates_until: {until}). Renew license for updates.");
            return Ok(None);
        }
    }

    // 2. Fetch the latest release info.
    let _ = http_client;
    let client = crate::services::net_guard::public_only_client(std::time::Duration::from_secs(15))?;
    let resp = client.get(&check_url).send().await?;

    if !resp.status().is_success() {
        return Err(format!("release API returned HTTP {}", resp.status()).into());
    }

    let body = resp.text().await?;
    let release = parse_release(&body, &check_url)?;

    // 3. Compare versions using semver.
    let current_str = env!("CARGO_PKG_VERSION");
    let current = semver::Version::parse(current_str)?;
    let remote = semver::Version::parse(&release.version)?;

    // 5. Update last_update_check timestamp regardless of result.
    let _ = sqlx::query(
        "UPDATE panel_settings SET value = NOW()::TEXT, updated_at = NOW() \
         WHERE key = 'last_update_check'",
    )
    .execute(db)
    .await;

    if remote <= current {
        return Ok(None);
    }

    // 4. Newer version found -- insert into panel_updates if not already tracked.
    let existing: Option<(String,)> =
        sqlx::query_as("SELECT version FROM panel_updates WHERE version = $1 LIMIT 1")
            .bind(&release.version)
            .fetch_optional(db)
            .await?;

    if existing.is_none() {
        sqlx::query(
            "INSERT INTO panel_updates \
                 (version, release_notes, download_url, checksum_sha256, released_at, status) \
             VALUES ($1, $2, $3, $4, $5, 'available')",
        )
        .bind(&release.version)
        .bind(&release.release_notes)
        .bind(&release.download_url)
        .bind(&release.checksum_sha256)
        .bind(release.released_at)
        .execute(db)
        .await?;
    }

    Ok(Some(UpdateInfo {
        version: release.version,
        download_url: release.download_url,
        checksum_sha256: release.checksum_sha256,
        release_notes: release.release_notes,
        released_at: release.released_at,
    }))
}

#[cfg(test)]
mod release_parse_tests {
    use super::*;

    #[test]
    fn plain_version_file_derives_the_archive_url() {
        let r = parse_release("1.7.0\n", DEFAULT_CHECK_URL).unwrap();
        assert_eq!(r.version, "1.7.0");
        assert_eq!(
            r.download_url.as_deref(),
            Some("https://amirapanel.com/downloads/solo/v1.7.0/amira-solo-release.tar.gz")
        );
    }

    #[test]
    fn json_release_document_still_works() {
        let r = parse_release(r#"{"version":"2.0.0","download_url":"https://x/y.tgz"}"#, "https://x/latest").unwrap();
        assert_eq!(r.version, "2.0.0");
        assert_eq!(r.download_url.as_deref(), Some("https://x/y.tgz"));
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(parse_release("<html>404</html>", DEFAULT_CHECK_URL).is_err());
    }
}
