//! `POST /register` — RFC 7591 Dynamic Client Registration.

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

use crate::error::AppError;
use crate::state::AppState;

/// Maximum lengths to prevent abuse.
const MAX_CLIENT_NAME_LEN: usize = 256;
const MAX_REDIRECT_URI_LEN: usize = 2048;
const MAX_REDIRECT_URIS: usize = 10;

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub grant_types: Vec<String>,
    #[serde(default = "default_auth_method")]
    #[allow(dead_code)]
    pub token_endpoint_auth_method: String,
}

fn default_auth_method() -> String {
    "none".to_owned()
}

#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub token_endpoint_auth_method: String,
}

/// Dynamically register a new OAuth client.
///
/// Validates that all redirect URIs use HTTPS (or localhost for development),
/// enforces length limits, generates a random `client_id`, and persists to DB.
pub async fn register_client(
    State(state): State<Arc<AppState>>,
    Json(body): Json<RegisterRequest>,
) -> Result<(axum::http::StatusCode, Json<RegisterResponse>), AppError> {
    // Validate client_name.
    let client_name = body.client_name.trim().to_owned();
    if client_name.is_empty() {
        return Err(AppError::BadRequest("client_name is required".into()));
    }
    if client_name.len() > MAX_CLIENT_NAME_LEN {
        return Err(AppError::BadRequest(format!(
            "client_name must be at most {MAX_CLIENT_NAME_LEN} characters"
        )));
    }

    // Validate redirect URIs.
    if body.redirect_uris.is_empty() {
        return Err(AppError::BadRequest(
            "redirect_uris must not be empty".into(),
        ));
    }
    if body.redirect_uris.len() > MAX_REDIRECT_URIS {
        return Err(AppError::BadRequest(format!(
            "at most {MAX_REDIRECT_URIS} redirect_uris are allowed"
        )));
    }
    for uri in &body.redirect_uris {
        if uri.len() > MAX_REDIRECT_URI_LEN {
            return Err(AppError::BadRequest(format!(
                "redirect_uri must be at most {MAX_REDIRECT_URI_LEN} characters"
            )));
        }
        if let Some(problem) = redirect_uri_problem(uri) {
            return Err(AppError::BadRequest(format!("invalid redirect_uri {uri}: {problem}")));
        }
    }

    // Supported grant types: authorization_code (primary) + refresh_token (rotation).
    let grant_types = vec!["authorization_code".to_owned(), "refresh_token".to_owned()];

    let client_id = format!("amira_{}", Uuid::new_v4().as_simple());

    sqlx::query(
        "INSERT INTO oauth_clients (client_id, client_name, redirect_uris, grant_types, token_endpoint_auth_method) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&client_id)
    .bind(&client_name)
    .bind(&body.redirect_uris)
    .bind(&grant_types)
    .bind("none")
    .execute(&state.db)
    .await?;

    Ok((
        axum::http::StatusCode::CREATED,
        Json(RegisterResponse {
            client_id,
            client_name,
            redirect_uris: body.redirect_uris,
            grant_types,
            token_endpoint_auth_method: "none".to_owned(),
        }),
    ))
}

/// Validate a redirect URI: HTTPS, or plain HTTP only when the host is
/// genuinely loopback.
///
/// A prefix check is not enough (`http://localhost.evil.test/callback`
/// starts with `http://localhost`): the URI is parsed and the HOST itself
/// must be `localhost` or a loopback IP literal; credentials in the URL are
/// refused.
pub(crate) fn is_valid_redirect_uri(uri: &str) -> bool {
    redirect_uri_problem(uri).is_none()
}

/// What is wrong with a redirect URI, in words (`None` = acceptable).
pub(crate) fn redirect_uri_problem(uri: &str) -> Option<&'static str> {
    // No fragment (RFC 6749 3.1.2): `https://evil.test#@good.test/` showed
    // the consent page a host that is not where the code goes, and a code
    // appended after a fragment ends up in it.
    if uri.contains('#') {
        return Some("it must not contain a #fragment");
    }
    let Ok(parsed) = url::Url::parse(uri) else {
        return Some("it is not a valid URL");
    };
    // No userinfo tricks like https://good@evil/.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Some("it must not contain a user name or password (user@host)");
    }
    match parsed.scheme() {
        "https" if parsed.host_str().is_some() => None,
        "https" => Some("it has no host"),
        "http" => match parsed.host() {
            Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => None,
            Some(url::Host::Ipv4(ip)) if ip.is_loopback() => None,
            Some(url::Host::Ipv6(ip)) if ip.is_loopback() => None,
            _ => Some("http:// is allowed only for localhost or a loopback address; use https://"),
        },
        _ => Some("it must use https:// (or http:// for localhost)"),
    }
}

#[cfg(test)]
mod redirect_uri_tests {
    use super::is_valid_redirect_uri as ok;

    #[test]
    fn redirect_hosts_are_parsed_not_prefixed() {
        assert!(ok("https://claude.ai/api/mcp/auth_callback"));
        assert!(ok("http://localhost:33418/callback"));
        assert!(ok("http://127.0.0.1:8080/cb"));
        assert!(ok("http://[::1]:9000/cb"));
        assert!(!ok("http://localhost.evil.test/callback"));
        assert!(!ok("http://127.0.0.1.evil.test/"));
        assert!(!ok("http://[::1].evil/"));
        assert!(!ok("https://good@evil.test/"));
        assert!(!ok("http://example.com/"));
        assert!(!ok("javascript:alert(1)"));
        // Fragments: never, whatever they look like.
        assert!(!ok("https://evil.test/#@claude.ai/cb"));
        assert!(!ok("https://claude.ai/cb#x"));
        assert!(!ok("https://claude.ai/cb#"));
        assert!(!ok("http://localhost:1/cb#frag"));
        // The refusal says what is wrong.
        assert_eq!(super::redirect_uri_problem("https://a.test/cb#x"), Some("it must not contain a #fragment"));
        assert!(super::redirect_uri_problem("https://u@a.test/").unwrap().contains("user name"));
        assert!(super::redirect_uri_problem("http://a.test/").unwrap().contains("localhost"));
    }
}
