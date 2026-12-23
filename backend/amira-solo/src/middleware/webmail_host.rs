//! Host isolation between the panel API and the webmail API.
//!
//! Defence in depth (the nginx webmail server block proxies only the webmail
//! API, branding and health as well): a browser
//! on the webmail origin must not reach the panel API through it, and the
//! panel's origin does not serve the webmail API.
//!
//! - Request for a webmail host (`webmail.*`, `wm.*`, or the host of the
//!   `webmail_url` setting): only `/api/v1/webmail/*`, `/api/v1/branding*`
//!   and `/api/v1/health` answer; everything else is 404.
//! - Any other host: `/api/v1/webmail/*` is 404.
//! - Exceptions: `localhost` / loopback addresses (development), and a
//!   webmail host that *is* the panel hostname (webmail served from the
//!   panel's own name).
//!
//! nginx passes the browser's `Host` header through (`proxy_set_header Host`). An
//! `X-Forwarded-Host` (if anything adds one) is checked as well, and every
//! host the request names must allow the path, so a forged header can only
//! narrow what a request may reach, never widen it.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;
use tokio::sync::RwLock;

use crate::state::AppState;

/// How often the panel / webmail host names are re-read from the database.
const REFRESH: Duration = Duration::from_secs(60);

/// What a request's host is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// localhost / loopback: development, everything answers.
    Local,
    /// The panel hostname.
    Panel,
    /// A webmail host.
    Webmail,
    /// The panel hostname, which is also the configured webmail host.
    Both,
    /// Anything else (an IP address, another name): panel API only.
    Other,
}

/// The configured names, lowercased, without port.
#[derive(Debug, Clone, Default)]
pub struct Names {
    pub panel: String,
    pub webmail: Option<String>,
}

/// Host part of a `Host`-style value: lowercased, port and IPv6 brackets
/// removed, trailing dot dropped.
#[must_use]
pub fn host_only(value: &str) -> String {
    let v = value.trim();
    let host = if let Some(rest) = v.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if v.matches(':').count() == 1 {
        v.split(':').next().unwrap_or(v)
    } else {
        // Bare IPv6 (or nothing to strip).
        v
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Host names the request carries: `Host` and every `X-Forwarded-Host`
/// entry. Empty when there is none.
#[must_use]
pub fn request_hosts(headers: &HeaderMap) -> Vec<String> {
    let mut out = Vec::new();
    for name in [axum::http::header::HOST.as_str(), "x-forwarded-host"] {
        for v in headers.get_all(name) {
            let Ok(s) = v.to_str() else {
                // Unreadable host: treat as an unknown name.
                out.push(String::from("\u{fffd}"));
                continue;
            };
            out.extend(s.split(',').map(host_only).filter(|h| !h.is_empty()));
        }
    }
    out
}

fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "::1") || host.ends_with(".localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Classify one host name.
#[must_use]
pub fn classify(host: &str, names: &Names) -> HostKind {
    if is_local(host) {
        return HostKind::Local;
    }
    let panel = !names.panel.is_empty() && host == names.panel;
    let webmail = names.webmail.as_deref().is_some_and(|w| w == host) || host.starts_with("webmail.") || host.starts_with("wm.");
    // Both: webmail_url names the panel host, or the panel itself lives on
    // a webmail-looking name (webmail.example.com).
    match (panel, webmail) {
        (true, true) => HostKind::Both,
        (true, false) => HostKind::Panel,
        (false, true) => HostKind::Webmail,
        (false, false) => HostKind::Other,
    }
}

fn under(path: &str, prefix: &str) -> bool {
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

/// `/api/v1/webmail` and everything below it.
#[must_use]
pub fn is_webmail_path(path: &str) -> bool {
    under(path, "/api/v1/webmail")
}

/// Paths a webmail host answers.
#[must_use]
pub fn allowed_on_webmail_host(path: &str) -> bool {
    is_webmail_path(path) || under(path, "/api/v1/branding") || path == "/api/v1/health"
}

/// Whether `path` may be served for a host of `kind`.
#[must_use]
pub fn path_allowed(kind: HostKind, path: &str) -> bool {
    match kind {
        HostKind::Local | HostKind::Both => true,
        HostKind::Webmail => allowed_on_webmail_host(path),
        HostKind::Panel | HostKind::Other => !is_webmail_path(path),
    }
}

/// Decision for a whole request: every host it names must allow the path.
/// A request without any host is treated as a panel-side request.
#[must_use]
pub fn request_allowed(hosts: &[String], path: &str, names: &Names) -> bool {
    if hosts.is_empty() {
        return path_allowed(HostKind::Other, path);
    }
    hosts.iter().all(|h| path_allowed(classify(h, names), path))
}

/// Host of a configured webmail URL (`https://webmail.example.com/...`).
#[must_use]
pub fn webmail_host_from_url(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(url).or_else(|_| url::Url::parse(&format!("https://{url}"))).ok()?;
    parsed.host_str().map(host_only).filter(|h| !h.is_empty())
}

struct Cache {
    names: Names,
    at: Option<Instant>,
}

fn cache() -> &'static Arc<RwLock<Cache>> {
    static CACHE: OnceLock<Arc<RwLock<Cache>>> = OnceLock::new();
    CACHE.get_or_init(|| Arc::new(RwLock::new(Cache { names: Names::default(), at: None })))
}

async fn load_names(db: &PgPool) -> Result<Names, sqlx::Error> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT key, value FROM panel_settings WHERE key IN ('hostname', 'webmail_url')")
            .fetch_all(db)
            .await?;
    let mut names = Names::default();
    for (k, v) in rows {
        match k.as_str() {
            "hostname" => names.panel = host_only(&v),
            "webmail_url" => names.webmail = webmail_host_from_url(&v),
            _ => {}
        }
    }
    Ok(names)
}


pub(crate) async fn current_names(db: &PgPool) -> Names {
    {
        let c = cache().read().await;
        if c.at.is_some_and(|t| t.elapsed() < REFRESH) {
            return c.names.clone();
        }
    }
    let mut c = cache().write().await;
    if c.at.is_some_and(|t| t.elapsed() < REFRESH) {
        return c.names.clone();
    }
    match load_names(db).await {
        Ok(n) => c.names = n,
        // Keep the last known names; retry after the next interval.
        Err(e) => tracing::warn!(error = %e, "could not read the panel / webmail host names"),
    }
    c.at = Some(Instant::now());
    c.names.clone()
}

/// Request extension: every host the request names is a webmail host, so
/// only the webmail API, branding and health answer it. The panel's
/// Cloudflare Access enforcement (`middleware::access_jwt`) skips these: the
/// webmail has its own login, and the panel's Access application does not
/// cover the webmail host name.
#[derive(Debug, Clone, Copy)]
pub struct WebmailHostRequest;

/// Middleware: 404 for paths the request's host must not serve.
pub async fn isolate(State(state): State<Arc<AppState>>, mut req: Request, next: Next) -> Response {
    let hosts = request_hosts(req.headers());
    let path = req.uri().path().to_owned();
    // Loopback-only requests for panel paths need no name lookup.
    let needs_names = is_webmail_path(&path) || hosts.iter().any(|h| !is_local(h));
    if needs_names {
        let names = current_names(&state.db).await;
        if !request_allowed(&hosts, &path, &names) {
            return (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({ "error": "Not found", "code": "not_found" })))
                .into_response();
        }
        if !hosts.is_empty() && hosts.iter().all(|h| classify(h, &names) == HostKind::Webmail) {
            req.extensions_mut().insert(WebmailHostRequest);
        }
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(panel: &str, webmail: Option<&str>) -> Names {
        Names { panel: panel.to_owned(), webmail: webmail.map(str::to_owned) }
    }

    fn hosts(v: &[&str]) -> Vec<String> {
        v.iter().map(|h| host_only(h)).collect()
    }

    #[test]
    fn host_values_are_normalised() {
        assert_eq!(host_only("Webmail.Example.COM:443"), "webmail.example.com");
        assert_eq!(host_only("panel.example.com."), "panel.example.com");
        assert_eq!(host_only("[::1]:3083"), "::1");
        assert_eq!(host_only("2001:db8::1"), "2001:db8::1");
        assert_eq!(host_only("127.0.0.1:3001"), "127.0.0.1");
        let mut h = HeaderMap::new();
        h.insert("host", "panel.example.com:3083".parse().unwrap());
        h.insert("x-forwarded-host", "webmail.example.com, other.example".parse().unwrap());
        assert_eq!(request_hosts(&h), vec!["panel.example.com", "webmail.example.com", "other.example"]);
        assert_eq!(webmail_host_from_url("https://Mail.Example.com/webmail"), Some("mail.example.com".into()));
        assert_eq!(webmail_host_from_url("webmail.example.com"), Some("webmail.example.com".into()));
        assert_eq!(webmail_host_from_url(""), None);
    }

    #[test]
    fn classification() {
        let n = names("panel.example.com", None);
        assert_eq!(classify("localhost", &n), HostKind::Local);
        assert_eq!(classify("127.0.0.1", &n), HostKind::Local);
        assert_eq!(classify("::1", &n), HostKind::Local);
        assert_eq!(classify("panel.example.com", &n), HostKind::Panel);
        assert_eq!(classify("webmail.example.com", &n), HostKind::Webmail);
        assert_eq!(classify("wm.example.com", &n), HostKind::Webmail);
        assert_eq!(classify("webmailer.example.com", &n), HostKind::Other);
        assert_eq!(classify("203.0.113.5", &n), HostKind::Other);
        // A custom webmail name from the webmail_url setting.
        let custom = names("panel.example.com", Some("mail.example.com"));
        assert_eq!(classify("mail.example.com", &custom), HostKind::Webmail);
        // Webmail configured on the panel's own name.
        let same = names("panel.example.com", Some("panel.example.com"));
        assert_eq!(classify("panel.example.com", &same), HostKind::Both);
        // The panel itself on a webmail.* name.
        let wm_panel = names("webmail.example.com", None);
        assert_eq!(classify("webmail.example.com", &wm_panel), HostKind::Both);
    }

    #[test]
    fn webmail_host_serves_only_webmail_branding_and_health() {
        let n = names("panel.example.com", None);
        let wm = hosts(&["webmail.example.com"]);
        for ok in [
            "/api/v1/webmail",
            "/api/v1/webmail/auth/login",
            "/api/v1/webmail/messages/5/attachments/2",
            "/api/v1/branding",
            "/api/v1/branding/",
            "/api/v1/branding/panel-urls",
            "/api/v1/health",
        ] {
            assert!(request_allowed(&wm, ok, &n), "{ok} must answer on the webmail host");
        }
        for denied in [
            "/api/v1/auth/login",
            "/api/v1/admin/settings",
            "/api/v1/mcp",
            "/api/v1/version",
            "/api/v1/webmailx",
            "/api/v1/brandingx",
            "/api/v1/health/x",
            "/.well-known/oauth-authorization-server",
            "/oauth/token",
            "/",
        ] {
            assert!(!request_allowed(&wm, denied, &n), "{denied} must be 404 on the webmail host");
        }
    }

    #[test]
    fn panel_host_does_not_serve_webmail() {
        let n = names("panel.example.com", None);
        for host in ["panel.example.com:3083", "203.0.113.5", "customer.example.org"] {
            let h = hosts(&[host]);
            assert!(!request_allowed(&h, "/api/v1/webmail/auth/me", &n), "{host}");
            assert!(!request_allowed(&h, "/api/v1/webmail", &n), "{host}");
            assert!(request_allowed(&h, "/api/v1/auth/login", &n), "{host}");
            assert!(request_allowed(&h, "/api/v1/branding/panel-urls", &n), "{host}");
        }
        // No Host header at all: panel side.
        assert!(!request_allowed(&[], "/api/v1/webmail/auth/me", &n));
        assert!(request_allowed(&[], "/api/v1/health", &n));
    }

    #[test]
    fn exceptions_for_dev_and_shared_name() {
        let n = names("panel.example.com", None);
        for host in ["localhost:5173", "127.0.0.1:3001", "[::1]:3083"] {
            let h = hosts(&[host]);
            assert!(request_allowed(&h, "/api/v1/webmail/auth/me", &n), "{host}");
            assert!(request_allowed(&h, "/api/v1/admin/settings", &n), "{host}");
        }
        let same = names("panel.example.com", Some("panel.example.com"));
        let h = hosts(&["panel.example.com"]);
        assert!(request_allowed(&h, "/api/v1/webmail/auth/me", &same));
        assert!(request_allowed(&h, "/api/v1/admin/settings", &same));
    }

    #[test]
    fn forwarded_host_can_only_narrow() {
        let n = names("panel.example.com", None);
        // Webmail host claiming to be the panel: still webmail-only.
        let h = hosts(&["webmail.example.com", "panel.example.com"]);
        assert!(!request_allowed(&h, "/api/v1/admin/settings", &n));
        // Panel host claiming to be webmail: webmail API still refused.
        let h = hosts(&["panel.example.com", "webmail.example.com"]);
        assert!(!request_allowed(&h, "/api/v1/webmail/auth/me", &n));
        // Webmail host with a loopback forwarded host does not get the panel API.
        let h = hosts(&["webmail.example.com", "localhost"]);
        assert!(!request_allowed(&h, "/api/v1/admin/settings", &n));
    }
}
