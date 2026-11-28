//! Cloudflare REST API v4 client.
//!
//! Mirrors the PowerDNS client pattern — standalone async functions that take
//! `&reqwest::Client` and a bearer token, returning `Result<T, AppError>`.

use crate::error::AppError;
use crate::models::cloudflare::{
    CfAccount, CfAccountRef, CfApiResponse, CfCreateRecord, CfCreateZoneRequest, CfDnsRecord,
    CfPatchRecord, CfTokenVerifyResult, CfZone,
};

const CF_API_BASE: &str = "https://api.cloudflare.com/client/v4";

/// Verify a Cloudflare API token is valid.
pub async fn verify_token(client: &reqwest::Client, token: &str) -> Result<bool, AppError> {
    let url = format!("{CF_API_BASE}/user/tokens/verify");

    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;

    if !resp.status().is_success() {
        return Ok(false);
    }

    let body: CfApiResponse<CfTokenVerifyResult> = resp.json().await.map_err(|e| {
        AppError::Internal(format!("Failed to parse CF token verify response: {e}"))
    })?;

    Ok(body.success && body.result.map_or(false, |r| r.status == "active"))
}

/// List zones matching a domain name.
pub async fn list_zones(
    client: &reqwest::Client,
    token: &str,
    domain_name: &str,
) -> Result<Vec<CfZone>, AppError> {
    let url = format!("{CF_API_BASE}/zones?name={domain_name}&status=active");

    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "Cloudflare list zones failed ({status}): {body}"
        )));
    }

    let body: CfApiResponse<Vec<CfZone>> = resp
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to parse CF zones response: {e}")))?;

    Ok(body.result.unwrap_or_default())
}

/// List all DNS records for a zone (up to 500).
pub async fn list_dns_records(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
) -> Result<Vec<CfDnsRecord>, AppError> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/dns_records?per_page=500");

    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "Cloudflare list DNS records failed ({status}): {body}"
        )));
    }

    let body: CfApiResponse<Vec<CfDnsRecord>> = resp
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to parse CF DNS records response: {e}")))?;

    Ok(body.result.unwrap_or_default())
}

/// List the DNS records of a zone whose name matches `name` exactly.
///
/// Cloudflare's `name` filter is an exact (case-insensitive) FQDN match, so this
/// returns every record type registered at that host — the caller decides which
/// ones it owns. Preferred over [`list_dns_records`] when only one host is of
/// interest: it does not silently truncate on zones with more than 500 records.
pub async fn list_dns_records_by_name(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
    name: &str,
) -> Result<Vec<CfDnsRecord>, AppError> {
    let url = format!(
        "{CF_API_BASE}/zones/{zone_id}/dns_records?per_page=100&name={}",
        urlencoding::encode(name)
    );

    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "Cloudflare list DNS records by name failed ({status}): {body}"
        )));
    }

    let body: CfApiResponse<Vec<CfDnsRecord>> = resp
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to parse CF DNS records response: {e}")))?;

    Ok(body.result.unwrap_or_default())
}

/// Comment Solo puts on every record it writes, so it is visible at
/// Cloudflare (and provable later) which records the panel manages.
pub const OWNER_COMMENT: &str = "Managed by Amira Solo";

fn with_owner_comment<T: serde::Serialize>(record: &T) -> serde_json::Value {
    let mut body = serde_json::to_value(record).unwrap_or_default();
    if let Some(obj) = body.as_object_mut() {
        obj.insert("comment".to_owned(), serde_json::Value::String(OWNER_COMMENT.to_owned()));
    }
    body
}

/// Cloudflare's "An identical record already exists." (error 81058): the
/// record the caller wanted is already there, which is success, not an error.
/// Live 2026-10-11: the setup's DNS step failed because the user had already
/// created `A solo.example.net` pointing at the server, as most guides say.
#[must_use]
pub fn is_identical_record_error(e: &AppError) -> bool {
    match e {
        AppError::Internal(msg) | AppError::BadRequest(msg) | AppError::Validation(msg) => {
            is_identical_record_text(msg)
        }
        _ => false,
    }
}

fn is_identical_record_text(text: &str) -> bool {
    text.contains("\"code\":81058") || text.contains("\"code\": 81058") || text.contains("identical record already exists")
}

/// Create a record, or — when Cloudflare says an identical one already
/// exists — find and return that one. The flag is `true` when an existing
/// record was adopted.
pub async fn create_or_adopt_dns_record(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
    record: &CfCreateRecord,
) -> Result<(CfDnsRecord, bool), AppError> {
    match create_dns_record(client, token, zone_id, record).await {
        Ok(rec) => Ok((rec, false)),
        Err(e) if is_identical_record_error(&e) => {
            let at_name = list_dns_records_by_name(client, token, zone_id, &record.name).await?;
            at_name
                .into_iter()
                .find(|r| {
                    r.record_type.eq_ignore_ascii_case(&record.record_type)
                        && crate::services::cloudflare_zones::norm_content(&r.record_type, &r.content)
                            == crate::services::cloudflare_zones::norm_content(&record.record_type, &record.content)
                })
                .map(|r| (r, true))
                .ok_or(e)
        }
        Err(e) => Err(e),
    }
}

/// Create a DNS record in a Cloudflare zone.
pub async fn create_dns_record(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
    record: &CfCreateRecord,
) -> Result<CfDnsRecord, AppError> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/dns_records");

    let resp = client
        .post(&url)
        .bearer_auth(token)
        .json(&with_owner_comment(record))
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "Cloudflare create DNS record failed ({status}): {body}"
        )));
    }

    let body: CfApiResponse<CfDnsRecord> = resp.json().await.map_err(|e| {
        AppError::Internal(format!("Failed to parse CF create record response: {e}"))
    })?;

    body.result
        .ok_or_else(|| AppError::Internal("Cloudflare create record returned no result".to_owned()))
}

/// Update a DNS record in a Cloudflare zone.
pub async fn update_dns_record(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
    record_id: &str,
    record: &CfCreateRecord,
) -> Result<CfDnsRecord, AppError> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/dns_records/{record_id}");

    let resp = client
        .put(&url)
        .bearer_auth(token)
        .json(&with_owner_comment(record))
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "Cloudflare update DNS record failed ({status}): {body}"
        )));
    }

    let body: CfApiResponse<CfDnsRecord> = resp.json().await.map_err(|e| {
        AppError::Internal(format!("Failed to parse CF update record response: {e}"))
    })?;

    body.result
        .ok_or_else(|| AppError::Internal("Cloudflare update record returned no result".to_owned()))
}

/// Change some fields of a DNS record (`PATCH`): fields left `None` keep
/// what Cloudflare has. Unlike [`update_dns_record`] (`PUT`, which resets an
/// omitted `proxied` to DNS only), a content edit through this never turns
/// Cloudflare's proxy off.
pub async fn patch_dns_record(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
    record_id: &str,
    patch: &CfPatchRecord,
) -> Result<CfDnsRecord, AppError> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/dns_records/{record_id}");

    let resp = client
        .patch(&url)
        .bearer_auth(token)
        .json(&with_owner_comment(patch))
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "Cloudflare update DNS record failed ({status}): {body}"
        )));
    }

    let body: CfApiResponse<CfDnsRecord> = resp.json().await.map_err(|e| {
        AppError::Internal(format!("Failed to parse CF update record response: {e}"))
    })?;

    body.result
        .ok_or_else(|| AppError::Internal("Cloudflare update record returned no result".to_owned()))
}

/// Fetch the Cloudflare account ID for a token.
///
/// Tries `GET /accounts` first. If the token lacks `Account:Read` permission
/// (common with scoped API tokens), falls back to extracting the account ID
/// from the first zone via `GET /zones?per_page=1`.
pub async fn get_account_id(client: &reqwest::Client, token: &str) -> Result<String, AppError> {
    // Try /accounts first.
    let url = format!("{CF_API_BASE}/accounts?page=1&per_page=1");
    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;

    if resp.status().is_success() {
        if let Ok(body) = resp.json::<CfApiResponse<Vec<CfAccount>>>().await {
            if let Some(id) = body.result.and_then(|a| a.into_iter().next()).map(|a| a.id) {
                return Ok(id);
            }
        }
    }

    // Fallback: extract account ID from a zone (works with zone-scoped tokens).
    tracing::info!("Cloudflare /accounts returned no results, trying /zones fallback");
    let zone_url = format!("{CF_API_BASE}/zones?per_page=1");
    let zone_resp = client
        .get(&zone_url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare zones request failed: {e}")))?;

    if !zone_resp.status().is_success() {
        let status = zone_resp.status();
        let body = zone_resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "Cloudflare get zones failed ({status}): {body}"
        )));
    }

    // Zone response includes account.id — parse with a temporary struct.
    #[derive(serde::Deserialize)]
    struct ZoneWithAccount {
        account: CfAccount,
    }

    let body: CfApiResponse<Vec<ZoneWithAccount>> = zone_resp
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to parse CF zones response: {e}")))?;

    body.result
        .and_then(|zones| zones.into_iter().next())
        .map(|z| z.account.id)
        .ok_or_else(|| {
            AppError::Internal(
                "No Cloudflare account found — token has no zones and no account access. \
             Ensure the API token has Zone:Read permission for at least one zone."
                    .to_owned(),
            )
        })
}

/// Create a new zone in Cloudflare (POST /zones).
pub async fn create_zone(
    client: &reqwest::Client,
    token: &str,
    domain_name: &str,
    cf_account_id: &str,
) -> Result<CfZone, AppError> {
    let url = format!("{CF_API_BASE}/zones");

    let payload = CfCreateZoneRequest {
        name: domain_name.to_owned(),
        account: CfAccountRef {
            id: cf_account_id.to_owned(),
        },
    };

    let resp = client
        .post(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "Cloudflare create zone failed ({status}): {body}"
        )));
    }

    let body: CfApiResponse<CfZone> = resp
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Failed to parse CF create zone response: {e}")))?;

    body.result
        .ok_or_else(|| AppError::Internal("Cloudflare create zone returned no result".to_owned()))
}

/// Delete a DNS record from a Cloudflare zone.
pub async fn delete_dns_record(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
    record_id: &str,
) -> Result<(), AppError> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/dns_records/{record_id}");

    let resp = client
        .delete(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;

    if !resp.status().is_success() {
        let status = resp.status();
        // 404 = record doesn't exist, treat as success
        if status.as_u16() == 404 {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "Cloudflare delete DNS record failed ({status}): {body}"
        )));
    }

    Ok(())
}

// ── Raw envelopes (zones page, token check) ─────────────────────────────

/// A Cloudflare v4 response kept whole: the HTTP status and the error codes
/// matter to the token check (9109 from an IP allowlist vs a missing
/// permission, 1000 for an invalid token), so non-2xx answers are returned
/// rather than turned into an `AppError`. Only a transport failure is `Err`.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct CfEnvelope {
    #[serde(skip)]
    pub http_status: u16,
    #[serde(default)]
    pub success: bool,
    #[serde(default)]
    pub errors: Vec<crate::models::cloudflare::CfApiError>,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    #[serde(default)]
    pub result_info: Option<serde_json::Value>,
}

impl CfEnvelope {
    /// The first error as "code: message", for messages shown to the user.
    #[must_use]
    pub fn error_text(&self) -> String {
        self.errors
            .first()
            .map(|e| format!("{}: {}", e.code, e.message))
            .unwrap_or_else(|| format!("HTTP {}", self.http_status))
    }

    /// A failed envelope as an error: Cloudflare's 4xx (token, permission,
    /// IP allowlist) is the operator's to fix, a 5xx is an outage.
    fn into_error(self, what: &str) -> AppError {
        if (400..500).contains(&self.http_status) {
            AppError::Validation(format!(
                "Cloudflare rejected the {what} request (HTTP {}). Check the API token's permissions, zone scope and IP allowlist. Cloudflare said: {}",
                self.http_status,
                self.error_text()
            ))
        } else {
            AppError::Internal(format!("Cloudflare {what} failed: {}", self.error_text()))
        }
    }
}

/// GET `path` (relative to the v4 base, starting with `/`) and return the
/// envelope whatever the status.
pub async fn get_envelope(
    client: &reqwest::Client,
    token: &str,
    path: &str,
) -> Result<CfEnvelope, AppError> {
    let resp = client
        .get(format!("{CF_API_BASE}{path}"))
        .bearer_auth(token)
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let mut env: CfEnvelope = serde_json::from_str(&text).unwrap_or_default();
    env.http_status = status;
    Ok(env)
}

/// How many DNS records a zone holds (one request: `per_page=1` and the
/// reported `total_count`).
pub async fn zone_record_count(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
) -> Result<Option<u64>, AppError> {
    let env = get_envelope(client, token, &format!("/zones/{zone_id}/dns_records?per_page=1")).await?;
    Ok(env
        .success
        .then(|| env.result_info.as_ref().and_then(|i| i.get("total_count")).and_then(serde_json::Value::as_u64))
        .flatten())
}

/// All DNS records of a zone, every page (the single `per_page=500` page of
/// [`list_dns_records`] silently dropped the rest on big zones).
pub async fn list_all_dns_records(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
) -> Result<Vec<CfDnsRecord>, AppError> {
    let mut out = Vec::new();
    let mut page = 1u32;
    loop {
        let env = get_envelope(client, token, &format!("/zones/{zone_id}/dns_records?per_page=500&page={page}")).await?;
        if !env.success {
            return Err(env.into_error("list DNS records"));
        }
        if let Some(items) = env.result.clone() {
            let recs: Vec<CfDnsRecord> = serde_json::from_value(items)
                .map_err(|e| AppError::Internal(format!("Failed to parse CF DNS records response: {e}")))?;
            out.extend(recs);
        }
        match crate::services::cloudflare_zones::next_page(env.result_info.as_ref(), page) {
            Some(next) => page = next,
            None => break,
        }
    }
    Ok(out)
}

/// The public address this server reaches the Cloudflare API from over one
/// address family (`v6 = false` → IPv4), from Cloudflare's own trace
/// endpoint. `None` when that family has no route.
pub async fn egress_ip(v6: bool) -> Option<String> {
    let local: std::net::IpAddr = if v6 {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    };
    let client = reqwest::Client::builder()
        .local_address(local)
        .timeout(std::time::Duration::from_secs(6))
        .build()
        .ok()?;
    let body = client
        .get("https://api.cloudflare.com/cdn-cgi/trace")
        .send()
        .await
        .ok()?
        .text()
        .await
        .ok()?;
    body.lines()
        .find_map(|l| l.strip_prefix("ip="))
        .map(|s| s.trim().to_owned())
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
}

// ── IP Access rules (Bot Protection, from Amira Pro) ───────────────────

/// Cloudflare's refusal as a message for the owner (4xx: theirs to fix).
fn cf_upstream_error(what: &str, status: reqwest::StatusCode, body: &str) -> AppError {
    let detail = body.trim();
    let detail = if detail.len() > 400 { &detail[..400] } else { detail };
    // 9109 "Cannot use the access token from location: <ip>": the token's
    // IP allowlist lacks the address the panel called from.
    if let Some(ip) = detail.split_once("access token from location:").map(|(_, rest)| {
        rest.split(['"', '}']).next().unwrap_or("").trim().to_owned()
    }) {
        return AppError::Validation(format!(
            "Cloudflare refused this server's address {ip} (error 9109): the API token has an IP allowlist that does not include it. Add BOTH this server's IPv4 and IPv6 addresses to the token's Client IP Address Filtering (Cloudflare page → Token shows them), or remove the filter."
        ));
    }
    if status.is_client_error() {
        AppError::Validation(format!(
            "Cloudflare rejected the {what} request ({status}). Check the API token's permissions, zone scope and IP allowlist. Cloudflare said: {detail}"
        ))
    } else {
        AppError::Internal(format!("Cloudflare {what} failed ({status}): {detail}"))
    }
}

/// What the token needs for IP Access rules.
const ACCESS_RULES_PERMISSION: &str =
    "The Cloudflare API token needs the permission Zone → Firewall Services → Edit for this zone \
     (Cloudflare dashboard → My Profile → API Tokens → edit the token).";

/// Create a zone IP Access rule: `mode` `managed_challenge` or `block`,
/// `target` `ip`, `ip_range`, `asn` (value `AS123`) or `country` (`CN`).
/// Returns the rule id.
pub async fn create_access_rule(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
    mode: &str,
    target: &str,
    value: &str,
    notes: &str,
) -> Result<String, AppError> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/firewall/access_rules/rules");
    let body = serde_json::json!({
        "mode": mode,
        "configuration": { "target": target, "value": value },
        "notes": notes,
    });
    let resp = client
        .post(&url)
        .bearer_auth(token)
        .timeout(std::time::Duration::from_secs(20))
        .json(&body)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        if status.as_u16() == 403 || text.contains("\"code\":10000") {
            return Err(AppError::Validation(format!("{ACCESS_RULES_PERMISSION} Cloudflare said: {}", text.chars().take(300).collect::<String>())));
        }
        return Err(cf_upstream_error("create IP Access rule", status, &text));
    }
    let v: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| AppError::Internal(format!("Failed to parse the Cloudflare answer: {e}")))?;
    v["result"]["id"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| AppError::Internal(format!("Cloudflare returned no rule id: {}", text.chars().take(300).collect::<String>())))
}

/// Delete a zone IP Access rule (already gone = done).
pub async fn delete_access_rule(
    client: &reqwest::Client,
    token: &str,
    zone_id: &str,
    rule_id: &str,
) -> Result<(), AppError> {
    let url = format!("{CF_API_BASE}/zones/{zone_id}/firewall/access_rules/rules/{rule_id}");
    let resp = client
        .delete(&url)
        .bearer_auth(token)
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Cloudflare API request failed: {e}")))?;
    let status = resp.status();
    if status.is_success() || status.as_u16() == 404 {
        return Ok(());
    }
    let text = resp.text().await.unwrap_or_default();
    if status.as_u16() == 403 {
        return Err(AppError::Validation(format!("{ACCESS_RULES_PERMISSION} Cloudflare said: {}", text.chars().take(300).collect::<String>())));
    }
    Err(cf_upstream_error("delete IP Access rule", status, &text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_record_error_is_recognised() {
        let body = r#"Cloudflare create DNS record failed (400 Bad Request): {"result":null,"success":false,"errors":[{"code":81058,"message":"An identical record already exists."}],"messages":[]}"#;
        assert!(is_identical_record_error(&AppError::Internal(body.to_owned())));
        let other = r#"Cloudflare create DNS record failed (400 Bad Request): {"success":false,"errors":[{"code":81053,"message":"An A, AAAA, or CNAME record with that host already exists."}]}"#;
        assert!(!is_identical_record_error(&AppError::Internal(other.to_owned())));
        assert!(!is_identical_record_error(&AppError::NotFound));
    }

    #[test]
    fn written_records_carry_the_owner_comment() {
        let rec = CfCreateRecord {
            record_type: "A".into(),
            name: "solo.example.com".into(),
            content: "192.0.2.1".into(),
            ttl: 300,
            proxied: false,
            priority: None,
        };
        let body = with_owner_comment(&rec);
        assert_eq!(body["comment"], OWNER_COMMENT);
        assert_eq!(body["type"], "A");
        assert!(body.get("priority").is_none());
    }
}
