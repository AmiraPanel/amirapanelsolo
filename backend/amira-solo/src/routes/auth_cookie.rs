use axum::http::header::{CACHE_CONTROL, COOKIE, PRAGMA, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};

use crate::error::AppError;

/// The refresh cookie is sent ONLY to the panel's API: its `Path` is the
/// API's, so the browser does not send it with requests for
/// `/terminal/<port>/…` and `/code/<port>/…`, which MiraServe proxies on the
/// panel's own origin to a loopback port. (`__Host-` requires `Path=/`, so
/// the name is `__Secure-`.)
pub const REFRESH_COOKIE: &str = "__Secure-amira_panel_refresh";
const REFRESH_COOKIE_PATH: &str = "/api/v1/";
/// The name before 1.29 (`Path=/`): still read once, then cleared.
pub const LEGACY_REFRESH_COOKIE: &str = "__Host-amira_panel_refresh";

pub fn refresh_token(headers: &HeaderMap) -> Result<String, AppError> {
    refresh_token_named(headers, REFRESH_COOKIE).or_else(|_| refresh_token_named(headers, LEGACY_REFRESH_COOKIE))
}

fn refresh_token_named(headers: &HeaderMap, cookie: &str) -> Result<String, AppError> {
    for header in headers.get_all(COOKIE) {
        let Ok(value) = header.to_str() else {
            continue;
        };
        for part in value.split(';') {
            let Some((name, value)) = part.trim().split_once('=') else {
                continue;
            };
            if name == cookie && is_valid_refresh_token(value) {
                return Ok(value.to_owned());
            }
        }
    }
    Err(AppError::Unauthorized)
}

pub fn set_refresh_cookie(
    headers: &mut HeaderMap,
    token: &str,
    max_age_seconds: u64,
) -> Result<(), AppError> {
    if !is_valid_refresh_token(token) {
        return Err(AppError::Internal(
            "generated refresh token has an invalid cookie format".to_owned(),
        ));
    }
    let value = HeaderValue::from_str(&format!(
        "{REFRESH_COOKIE}={token}; Path={REFRESH_COOKIE_PATH}; Max-Age={max_age_seconds}; HttpOnly; SameSite=Strict; Secure"
    ))
    .map_err(|_| AppError::Internal("failed to construct refresh cookie".to_owned()))?;
    headers.insert(SET_COOKIE, value);
    clear_legacy(headers);
    insert_no_store(headers);
    Ok(())
}

/// The `Path=/` cookie of an older version goes (it reached /terminal and
/// /code).
fn clear_legacy(headers: &mut HeaderMap) {
    headers.append(
        SET_COOKIE,
        HeaderValue::from_static("__Host-amira_panel_refresh=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict; Secure"),
    );
}

pub fn clear_refresh_cookie(headers: &mut HeaderMap) -> Result<(), AppError> {
    let value = HeaderValue::from_str(&format!(
        "{REFRESH_COOKIE}=; Path={REFRESH_COOKIE_PATH}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; SameSite=Strict; Secure"
    ))
    .map_err(|_| AppError::Internal("failed to clear refresh cookie".to_owned()))?;
    headers.insert(SET_COOKIE, value);
    clear_legacy(headers);
    insert_no_store(headers);
    Ok(())
}

pub fn no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    insert_no_store(&mut headers);
    headers
}

fn insert_no_store(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

/// Cookie-backed authentication endpoints accept JSON requests from the same
/// browser origin. `Sec-Fetch-Site` cannot be forged by page JavaScript, and
/// JSON forces a CORS preflight in older browsers that omit Fetch Metadata.
pub fn require_same_origin_browser_request(headers: &HeaderMap) -> Result<(), AppError> {
    if headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|site| site != "same-origin")
    {
        return Err(AppError::Forbidden);
    }
    let is_json = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err(AppError::BadRequest(
            "application/json is required".to_owned(),
        ));
    }
    Ok(())
}

fn is_valid_refresh_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_only_exact_well_formed_cookie() {
        let token = "a".repeat(43);
        let mut headers = HeaderMap::new();
        headers.insert(
            COOKIE,
            HeaderValue::from_str(&format!(
                "prefix_{REFRESH_COOKIE}=wrong; {REFRESH_COOKIE}={token}"
            ))
            .unwrap(),
        );
        assert_eq!(refresh_token(&headers).unwrap(), token);
    }

    /// The cookie is the API's only.
    #[test]
    fn the_refresh_cookie_is_sent_to_the_api_only_and_the_old_one_is_read_once_then_cleared() {
        let token = "b".repeat(43);
        let mut out = HeaderMap::new();
        set_refresh_cookie(&mut out, &token, 60).unwrap();
        let set: Vec<&str> = out.get_all(SET_COOKIE).iter().map(|v| v.to_str().unwrap()).collect();
        assert!(set[0].starts_with("__Secure-amira_panel_refresh=") && set[0].contains("; Path=/api/v1/;"), "{set:?}");
        assert!(set.iter().any(|c| c.starts_with("__Host-amira_panel_refresh=;") && c.contains("Max-Age=0")), "{set:?}");
        let mut old = HeaderMap::new();
        old.insert(COOKIE, HeaderValue::from_str(&format!("{LEGACY_REFRESH_COOKIE}={token}")).unwrap());
        assert_eq!(refresh_token(&old).unwrap(), token);
    }

    #[test]
    fn browser_auth_requests_require_same_origin_json() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(require_same_origin_browser_request(&headers).is_ok());

        headers.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
        assert!(require_same_origin_browser_request(&headers).is_err());
    }
}
