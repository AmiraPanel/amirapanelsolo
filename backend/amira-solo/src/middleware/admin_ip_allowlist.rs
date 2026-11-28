//! Admin IP allowlist — restrict the administrator to a set of source IPs.
//!
//! Applies to `/api/v1/admin/*` (route layer) AND to every request, sign-in
//! and token refresh of an `admin` account ([`admin_request_allowed`], called
//! from the auth middleware and the auth routes): MCP, the owner's own
//! routes, terminal, OAuth consent. `/api/v1/admin/*` is covered for every
//! caller, API keys included (the route layer runs before authentication;
//! same as Amira Pro). The admin account's API keys are covered on every
//! route too. Only OAuth tokens (AI connectors, which call from their
//! provider's addresses) are covered just when `admin_ip_allowlist_api` is
//! `true`.
//!
//! Recovery when locked out: requests from the server itself (loopback, e.g.
//! an SSH tunnel) are always allowed; or clear the list on the server:
//! `sudo -u postgres psql amira_solo -c "UPDATE panel_settings SET value = '[]'
//! WHERE key = 'admin_allowed_ips'"` (takes effect within 30 s).
//!
//! This middleware is what enforces the `admin_allowed_ips` panel setting.
//!
//! Semantics:
//! * Empty list (`[]`, the default) → the feature is **off**, every request passes.
//! * Non-empty list → the client IP must fall inside one of the entries.
//! * Loopback (`127.0.0.1` / `::1`) is **always** allowed, so a local operator
//!   (or a curl from the box itself) can always repair a bad list.
//!
//! The client IP comes from [`crate::middleware::rate_limit::extract_display_ip`],
//! the same helper the rate limiter uses: Solo's production topology is
//! nginx → `127.0.0.1:3080`, so the TCP peer is always loopback and the real
//! client only appears in `X-Real-IP` / `X-Forwarded-For`. Those headers are
//! trusted **only** when the peer is loopback, so they cannot be spoofed by a
//! direct connection.

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ipnetwork::IpNetwork;
use sqlx::PgPool;
use tokio::sync::RwLock;

use crate::error::AppError;
use crate::middleware::rate_limit::extract_display_ip;
use crate::state::AppState;

/// The `panel_settings` key holding the allowlist (a JSON array of strings).
pub const ADMIN_ALLOWED_IPS_KEY: &str = "admin_allowed_ips";

/// How long a loaded allowlist is reused before re-reading the DB.
///
/// Short enough that an out-of-band edit takes effect quickly, long enough that
/// the allowlist is not a database round-trip on every admin request. Saves
/// through the settings endpoint call [`invalidate`] and take effect at once.
const CACHE_TTL: Duration = Duration::from_secs(30);

/// Upper bound on entries, so a pathological list cannot make every admin
/// request walk thousands of networks.
const MAX_ENTRIES: usize = 256;

struct CachedAllowlist {
    networks: Arc<Vec<IpNetwork>>,
    loaded_at: Option<Instant>,
}

static CACHE: LazyLock<RwLock<CachedAllowlist>> = LazyLock::new(|| {
    RwLock::new(CachedAllowlist {
        networks: Arc::new(Vec::new()),
        loaded_at: None,
    })
});

/// Drop the cached allowlist so the next request reloads it from the database.
///
/// Called after a settings save so a new list applies immediately rather than
/// after up to [`CACHE_TTL`].
pub async fn invalidate() {
    CACHE.write().await.loaded_at = None;
}

/// Read the raw `admin_allowed_ips` setting value (`"[]"` when unset).
pub async fn load_raw_setting(db: &PgPool) -> Result<String, AppError> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
            .bind(ADMIN_ALLOWED_IPS_KEY)
            .fetch_optional(db)
            .await?;
    Ok(value.unwrap_or_else(|| "[]".to_owned()))
}

/// Return the current allowlist, refreshing the cache when stale.
///
/// A database error is deliberately **not** fatal: failing closed would lock
/// the operator out of the panel exactly when the database is unhealthy, so a
/// failed reload keeps serving the last known list.
async fn current_allowlist(db: &PgPool) -> Arc<Vec<IpNetwork>> {
    {
        let guard = CACHE.read().await;
        if let Some(loaded_at) = guard.loaded_at {
            if loaded_at.elapsed() < CACHE_TTL {
                return Arc::clone(&guard.networks);
            }
        }
    }

    let raw = match load_raw_setting(db).await {
        Ok(raw) => raw,
        Err(e) => {
            tracing::error!(error = %e, "admin IP allowlist reload failed; keeping cached list");
            return Arc::clone(&CACHE.read().await.networks);
        }
    };

    // A malformed stored value fails CLOSED to loopback only (as Pro): the
    // operator meant to restrict access, so "no restriction" is the wrong
    // fallback. Loopback (the server itself, an SSH tunnel) can repair it.
    let networks = match parse_allowlist(&raw) {
        Ok(nets) => nets,
        Err(e) => {
            tracing::error!(
                error = %e,
                "admin_allowed_ips is malformed; only loopback may use the admin account until it is fixed"
            );
            loopback_only()
        }
    };

    let networks = Arc::new(networks);
    let mut guard = CACHE.write().await;
    guard.networks = Arc::clone(&networks);
    guard.loaded_at = Some(Instant::now());
    networks
}

/// The allowlist used when the stored value cannot be parsed.
fn loopback_only() -> Vec<IpNetwork> {
    ["127.0.0.0/8", "::1/128"]
        .iter()
        .filter_map(|n| IpNetwork::from_str(n).ok())
        .collect()
}

/// `panel_settings` key: `true` makes the allowlist cover the admin's API
/// keys and OAuth (MCP connector) tokens too. Off by default: hosted AI
/// connectors call from their provider's addresses.
pub const ADMIN_ALLOWLIST_API_KEY: &str = "admin_ip_allowlist_api";

/// Whether a request of an `admin` account from `client_ip` may proceed.
/// `via_key_or_oauth`: authenticated by an API key or an OAuth token.
pub async fn admin_request_allowed(db: &PgPool, client_ip: &str, via_key_or_oauth: bool) -> bool {
    let allowlist = current_allowlist(db).await;
    if allowlist.is_empty() {
        return true;
    }
    if via_key_or_oauth {
        let covered: Option<String> = sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = $1")
            .bind(ADMIN_ALLOWLIST_API_KEY)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
        if !covered.is_some_and(|v| v.trim().eq_ignore_ascii_case("true")) {
            return true;
        }
    }
    let ok = ip_is_allowed(client_ip, &allowlist);
    if !ok {
        tracing::warn!(client_ip, via_key_or_oauth, "admin account request denied by admin_allowed_ips");
    }
    ok
}

/// The 403 an `admin` principal gets from a non-allowed address.
#[must_use]
pub fn denied_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({
            "error": "your IP address is not permitted to use the administrator account",
        })),
    )
        .into_response()
}

/// Parse the stored setting into networks.
///
/// Accepts the JSON array the panel writes (`["1.2.3.4","10.0.0.0/8"]`) and,
/// as a convenience for hand-edited values, a comma/whitespace/newline
/// separated list. Bare addresses become host routes (`/32`, `/128`).
pub fn parse_allowlist(raw: &str) -> Result<Vec<IpNetwork>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let entries: Vec<String> = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<String>>(trimmed)
            .map_err(|e| format!("not a JSON array of strings: {e}"))?
    } else {
        trimmed
            .split([',', ' ', '\t', '\n', '\r'])
            .map(str::to_owned)
            .collect()
    };

    let mut networks = Vec::new();
    for entry in entries {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let net = IpNetwork::from_str(entry)
            .map_err(|_| format!("'{entry}' is not a valid IP address or CIDR range"))?;
        networks.push(net);
        if networks.len() > MAX_ENTRIES {
            return Err(format!("at most {MAX_ENTRIES} entries are allowed"));
        }
    }

    Ok(networks)
}

/// Whether `client_ip` is permitted by `allowlist`.
///
/// An empty allowlist means the feature is disabled (everything allowed).
/// Loopback is always allowed. An unparseable client IP (the
/// `"unknown"` fallback) is denied whenever the allowlist is active — we cannot
/// prove it is on the list.
#[must_use]
pub fn ip_is_allowed(client_ip: &str, allowlist: &[IpNetwork]) -> bool {
    if allowlist.is_empty() {
        return true;
    }

    let Ok(ip) = IpAddr::from_str(client_ip.trim()) else {
        return false;
    };

    if ip.is_loopback() {
        return true;
    }

    // An IPv4-mapped IPv6 peer (::ffff:1.2.3.4) must match IPv4 entries.
    let canonical = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };

    allowlist
        .iter()
        .any(|net| net.contains(canonical) || net.contains(ip))
}

/// Axum middleware enforcing the admin IP allowlist.
pub async fn admin_ip_allowlist(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let allowlist = current_allowlist(&state.db).await;
    if allowlist.is_empty() {
        return next.run(req).await;
    }

    let client_ip = extract_display_ip(&req);
    if ip_is_allowed(&client_ip, &allowlist) {
        return next.run(req).await;
    }

    tracing::warn!(
        client_ip = %client_ip,
        path = %req.uri().path(),
        "admin request denied by admin_allowed_ips allowlist"
    );

    (
        StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({
            "error": "your IP address is not permitted to access the admin API",
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(raw: &str) -> Vec<IpNetwork> {
        parse_allowlist(raw).expect("valid allowlist")
    }

    #[test]
    fn a_malformed_list_leaves_only_loopback() {
        assert!(parse_allowlist("not-an-ip").is_err());
        let list = loopback_only();
        assert!(!list.is_empty());
        assert!(ip_is_allowed("127.0.0.1", &list));
        assert!(ip_is_allowed("::1", &list));
        assert!(!ip_is_allowed("203.0.113.9", &list));
    }

    #[test]
    fn empty_list_disables_the_feature() {
        for raw in ["", "[]", "  ", "[ ]"] {
            let list = nets(raw);
            assert!(list.is_empty(), "{raw:?} should parse to no entries");
            assert!(ip_is_allowed("203.0.113.9", &list));
        }
    }

    #[test]
    fn bare_addresses_become_host_routes() {
        let list = nets(r#"["203.0.113.9"]"#);
        assert!(ip_is_allowed("203.0.113.9", &list));
        assert!(!ip_is_allowed("203.0.113.10", &list));
    }

    #[test]
    fn ipv4_cidr_matching() {
        let list = nets(r#"["10.0.0.0/8", "192.168.1.0/24"]"#);
        assert!(ip_is_allowed("10.4.5.6", &list));
        assert!(ip_is_allowed("192.168.1.77", &list));
        assert!(!ip_is_allowed("192.168.2.77", &list));
        assert!(!ip_is_allowed("11.0.0.1", &list));
    }

    #[test]
    fn ipv6_address_and_cidr_matching() {
        let list = nets(r#"["2001:db8:2:111c::1", "2001:db8::/32"]"#);
        assert!(ip_is_allowed("2001:db8:2:111c::1", &list));
        assert!(ip_is_allowed("2001:db8:dead:beef::5", &list));
        assert!(!ip_is_allowed("2001:db9::1", &list));
    }

    #[test]
    fn loopback_is_always_allowed() {
        let list = nets(r#"["203.0.113.9"]"#);
        assert!(ip_is_allowed("127.0.0.1", &list));
        assert!(ip_is_allowed("::1", &list));
        // Even a loopback range the operator never listed.
        assert!(ip_is_allowed("127.0.0.53", &list));
    }

    #[test]
    fn ipv4_mapped_ipv6_matches_ipv4_entries() {
        let list = nets(r#"["203.0.113.0/24"]"#);
        assert!(ip_is_allowed("::ffff:203.0.113.9", &list));
        assert!(!ip_is_allowed("::ffff:198.51.100.9", &list));
    }

    #[test]
    fn unresolvable_client_ip_is_denied_when_active() {
        let list = nets(r#"["203.0.113.9"]"#);
        // `extract_display_ip` yields this when there is no ConnectInfo.
        assert!(!ip_is_allowed("unknown", &list));
        assert!(!ip_is_allowed("", &list));
        // ...but a disabled allowlist still lets it through.
        assert!(ip_is_allowed("unknown", &[]));
    }

    #[test]
    fn comma_separated_lists_are_accepted() {
        let list = nets("203.0.113.9, 10.0.0.0/8\n192.0.2.1");
        assert_eq!(list.len(), 3);
        assert!(ip_is_allowed("10.1.2.3", &list));
    }

    #[test]
    fn invalid_entries_are_rejected() {
        assert!(parse_allowlist(r#"["not-an-ip"]"#).is_err());
        assert!(parse_allowlist(r#"["10.0.0.0/33"]"#).is_err());
        assert!(parse_allowlist(r#"["203.0.113.9""#).is_err());
        assert!(parse_allowlist("{}").is_err());
    }

    #[test]
    fn entry_count_is_bounded() {
        let many: Vec<String> = (0..MAX_ENTRIES + 2)
            .map(|i| format!("10.0.{}.{}", i / 256, i % 256))
            .collect();
        let raw = serde_json::to_string(&many).unwrap();
        assert!(parse_allowlist(&raw).is_err());
    }
}
