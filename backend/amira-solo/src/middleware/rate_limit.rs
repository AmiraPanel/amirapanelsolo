use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use dashmap::DashMap;

use crate::state::AppState;

/// Sliding-window rate limiter backed by a `DashMap` of per-IP timestamp queues.
///
/// Each IP address maintains a `VecDeque<Instant>` recording the timestamps of
/// recent requests. When a new request arrives the queue is pruned of entries
/// older than the configured window, and the request is allowed only if the
/// remaining count is below the configured maximum.
///
/// A background task runs every 5 minutes to evict stale entries and prevent
/// unbounded memory growth from IPs that stop sending traffic.
#[derive(Clone)]
pub struct RateLimiter {
    /// Per-IP request timestamp queues (key = IP string).
    ip_counters: Arc<DashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    /// Create a new rate limiter and spawn a background cleanup task.
    pub fn new() -> Self {
        let limiter = Self {
            ip_counters: Arc::new(DashMap::new()),
        };

        // Background cleanup every 5 minutes to prevent memory leak from
        // IPs that made requests once and never returned.
        let counters = limiter.ip_counters.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(300));
            loop {
                interval.tick().await;
                let cutoff = Instant::now() - Duration::from_secs(120);
                counters.retain(|_, v| {
                    v.retain(|t| *t > cutoff);
                    !v.is_empty()
                });
            }
        });

        limiter
    }

    /// Check whether `ip` is within the rate limit of `max_requests` per
    /// `window_secs` seconds.
    ///
    /// Returns `Ok(())` if the request is allowed, or `Err(retry_after_secs)`
    /// with the number of seconds the client should wait before retrying.
    pub fn check_ip(&self, ip: &str, max_requests: u32, window_secs: u64) -> Result<(), u64> {
        let now = Instant::now();
        let window = Duration::from_secs(window_secs);

        let mut entry = self.ip_counters.entry(ip.to_owned()).or_default();
        let queue = entry.value_mut();

        // Remove expired entries from the front of the queue.
        while let Some(front) = queue.front() {
            if now.duration_since(*front) > window {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= max_requests as usize {
            // Rate limit exceeded -- compute a meaningful Retry-After value.
            let oldest = queue
                .front()
                .expect("queue is non-empty after length check");
            let retry_after = window
                .as_secs()
                .saturating_sub(now.duration_since(*oldest).as_secs());
            Err(retry_after.max(1))
        } else {
            queue.push_back(now);
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Extract the client IP address for **rate limiting** purposes.
///
/// Always uses the actual TCP peer address from `ConnectInfo` to prevent
/// attackers from bypassing rate limits by spoofing `X-Forwarded-For` or
/// `X-Real-IP` headers. Even when behind a trusted reverse proxy, the peer
/// address is the most reliable signal for rate limiting because it cannot
/// be forged at the TCP level.
///
/// For display/logging of the "real" client IP behind a proxy, use
/// [`extract_display_ip`] instead.
pub(crate) fn extract_ip(req: &Request<Body>) -> String {
    // Solo's production topology is nginx (443) → 127.0.0.1:3090, so the TCP
    // peer is ALWAYS loopback. Keying limits on it made every bucket global:
    // 5 login attempts/min shared by all users, and any unauthenticated client
    // could 429 the whole panel. `extract_display_ip` trusts X-Real-IP /
    // X-Forwarded-For only when the peer is loopback — exactly the right rule.
    extract_display_ip(req)
}

/// Extract the client IP address for **display and logging** purposes (and,
/// through [`extract_ip`], rate limiting and the admin IP allowlist).
///
/// See [`crate::services::real_ip`]: behind nginx the peer is loopback and
/// the client is nginx's own `X-Real-IP` (it overwrites a client's), else the
/// LAST `X-Forwarded-For` hop (nginx appends its peer to a client's list);
/// `CF-Connecting-IP` counts only from Cloudflare's addresses (or cloudflared
/// on loopback while a tunnel is set up). A direct (non-loopback) peer is
/// used as is. The previous rule took the FIRST `X-Forwarded-For` entry
/// when `X-Real-IP` was missing — the one the client typed.
pub(crate) fn extract_display_ip(req: &Request<Body>) -> String {
    crate::services::real_ip::client_ip(
        req.headers(),
        req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0),
    )
}

/// Build a `429 Too Many Requests` JSON response with a `Retry-After` header.
fn rate_limit_response(retry_after: u64) -> Response {
    let body = serde_json::json!({
        "error": "too many requests",
        "retry_after": retry_after,
    });
    let mut resp = (StatusCode::TOO_MANY_REQUESTS, axum::Json(body)).into_response();
    resp.headers_mut().insert(
        "Retry-After",
        retry_after
            .to_string()
            .parse()
            .expect("numeric string is a valid header value"),
    );
    resp
}

// ---------------------------------------------------------------------------
// Middleware functions
// ---------------------------------------------------------------------------

/// Rate limit for login endpoints: **5 requests / minute** per IP.
///
/// Tightened from 10/min to limit brute-force password guessing to at most
/// 7,200 attempts/day instead of 14,400.
pub async fn login_rate_limit(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    let ip = extract_ip(&req);
    let key = format!("login:{ip}");
    if let Err(retry_after) = state.rate_limiter.check_ip(&key, 5, 60) {
        return Err(rate_limit_response(retry_after));
    }
    Ok(next.run(req).await)
}

/// Rate limit for passkey sign-in: **30 requests / minute** per IP. A sign-in
/// is two requests and a passkey cannot be guessed; the cap only stops a
/// client from flooding the challenge table.
pub async fn passkey_rate_limit(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    let ip = extract_ip(&req);
    let key = format!("passkey:{ip}");
    if let Err(retry_after) = state.rate_limiter.check_ip(&key, 30, 60) {
        return Err(rate_limit_response(retry_after));
    }
    Ok(next.run(req).await)
}

/// Rate limit for TOTP setup/verify/disable: **5 requests / minute** per IP.
///
/// These routes need a session, but each one checks a 6-digit code (and
/// disable a password too): without a strict bucket a stolen session could
/// guess the code under the 600/min API limit.
pub async fn totp_rate_limit(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    let ip = extract_ip(&req);
    let key = format!("totp:{ip}");
    if let Err(retry_after) = state.rate_limiter.check_ip(&key, 5, 60) {
        return Err(rate_limit_response(retry_after));
    }
    // Per account too (the auth middleware runs first): guessing one
    // account's codes from many addresses is limited the same way.
    if let Some(user) = req.extensions().get::<crate::models::AuthUser>() {
        let key = format!("totp-acct:{}", user.id);
        if let Err(retry_after) = state.rate_limiter.check_ip(&key, 10, 60) {
            return Err(rate_limit_response(retry_after));
        }
    }
    Ok(next.run(req).await)
}

/// Rate limit for general API endpoints: **600 requests / minute** per IP.
///
/// Every route behind this limiter is authenticated; 100/min was low enough
/// that one admin with the monitoring page (polls several endpoints) plus a
/// second tab hit 429s. Credential guessing is throttled separately on /login.
pub async fn api_rate_limit(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    let ip = extract_ip(&req);
    let key = format!("api:{ip}");
    if let Err(retry_after) = state.rate_limiter.check_ip(&key, 600, 60) {
        return Err(rate_limit_response(retry_after));
    }
    Ok(next.run(req).await)
}

/// Rate limit for MCP endpoints: **30 requests / minute** per IP.
pub async fn mcp_rate_limit(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    let ip = extract_ip(&req);
    let key = format!("mcp:{ip}");
    if let Err(retry_after) = state.rate_limiter.check_ip(&key, 30, 60) {
        return Err(rate_limit_response(retry_after));
    }
    Ok(next.run(req).await)
}

/// Rate limit for OAuth client registration: **5 requests / minute** per IP.
pub async fn registration_rate_limit(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    let ip = extract_ip(&req);
    let key = format!("register:{ip}");
    if let Err(retry_after) = state.rate_limiter.check_ip(&key, 5, 60) {
        return Err(rate_limit_response(retry_after));
    }
    Ok(next.run(req).await)
}


/// Rate limit for file upload endpoints: **5 requests / minute** per IP.
pub async fn upload_rate_limit(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, Response> {
    let ip = extract_ip(&req);
    let key = format!("upload:{ip}");
    if let Err(retry_after) = state.rate_limiter.check_ip(&key, 5, 60) {
        return Err(rate_limit_response(retry_after));
    }
    Ok(next.run(req).await)
}
