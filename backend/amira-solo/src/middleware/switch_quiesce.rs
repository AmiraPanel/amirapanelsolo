//! While a switch between the web servers holds its lock, the panel refuses
//! every request that would change something (423 Locked): a roll back
//! restores the configuration of before the switch, so a change saved
//! meanwhile would be in the database but not in the configuration until the
//! next full apply.
//!
//! Reading is not affected; signing in and out is not either (no web server
//! configuration). The switch holds the lock for seconds to a minute.
//!
//! One MCP call is let through during a switch: `tools/call` of
//! `web_server_switch` with `action: "status"` (it only reads the switch's
//! own state), so an AI client can follow the switch it started
//! ([`is_switch_status_call`]). Every other MCP request — any other tool, any
//! other action, a batch, a body that is not exactly that — stays refused.

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// Paths that change no web server configuration and must keep working.
const ALWAYS: [&str; 6] = ["/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/auth/refresh", "/api/v1/auth/2fa", "/api/v1/auth/passkey", "/api/v1/health"];

#[must_use]
pub fn blocks(method: &Method, path: &str, switching: bool) -> bool {
    switching && !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) && path.starts_with("/api/") && !ALWAYS.iter().any(|p| path.starts_with(p))
}

/// A request to `/api/v1/admin/…` that carries no `Authorization: Bearer`
/// (every route there requires one). Pure.
#[must_use]
pub fn unauthenticated_admin_request(request: &Request) -> bool {
    request.uri().path().starts_with("/api/v1/admin/")
        && !request
            .headers()
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("Bearer ") && v.len() > "Bearer ".len())
}

/// The MCP endpoint (the `/mcp` route nested under `/api/v1`).
const MCP_PATH: &str = "/api/v1/mcp";
/// The largest MCP body looked at during a switch (the route's own limit).
const MCP_BODY_MAX: usize = 64 * 1024;

/// Whether an MCP request body is exactly one JSON-RPC `tools/call` of
/// `web_server_switch` with `action` `"status"` — the one call that reads
/// the switch's state and is let through while a switch runs. A batch, any
/// other method, tool or action (also a missing one) is not.
#[must_use]
pub fn is_switch_status_call(body: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else { return false };
    if !v.is_object() {
        return false;
    }
    v.get("method").and_then(serde_json::Value::as_str) == Some("tools/call")
        && v.pointer("/params/name").and_then(serde_json::Value::as_str) == Some("web_server_switch")
        && v.pointer("/params/arguments/action").and_then(serde_json::Value::as_str) == Some("status")
}

pub async fn refuse_during_switch(request: Request, next: Next) -> Response {
    gate(request, next, crate::services::webserver::switch_in_progress).await
}

/// `switching`: whether a switch holds its lock (asked only for a change).
async fn gate(request: Request, next: Next, switching: fn() -> bool) -> Response {
    if !blocks(request.method(), request.uri().path(), true) {
        return next.run(request).await;
    }
    // A request to an administrator route without any credentials is
    // answered as the auth layer answers it (401), never with the switch's
    // 423 (which would tell a signed-out caller what the server is doing).
    if unauthenticated_admin_request(&request) {
        return (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({ "error": "missing or malformed authorization header" }))).into_response();
    }
    // The switch's lock file is held: refused at once — except the MCP call
    // that follows the switch (web_server_switch action=status).
    if switching() {
        if request.method() != Method::POST || request.uri().path() != MCP_PATH {
            return locked();
        }
        let (parts, body) = request.into_parts();
        let Ok(bytes) = axum::body::to_bytes(body, MCP_BODY_MAX).await else { return locked() };
        if !is_switch_status_call(&bytes) {
            return locked();
        }
        return next.run(Request::from_parts(parts, axum::body::Body::from(bytes))).await;
    }
    // An upgrade runs: until it commits, a roll back would put the host's
    // configuration back to its snapshot.
    if crate::services::webserver::upgrade_in_progress() {
        return upgrading();
    }
    // A changing request holds the maintenance lock
    // (shared, across processes) for its WHOLE run; the switch takes it
    // exclusively before its snapshot, so it waits for these requests to
    // end, and no new one starts until the switch is done.
    match crate::services::maintenance::shared_entry().await {
        Ok(held) => {
            let response = next.run(request).await;
            drop(held);
            response
        }
        Err(crate::error::AppError::Locked(_)) => locked(),
        Err(e) => e.into_response(),
    }
}

fn upgrading() -> Response {
    // Logged at most once a minute: an upgrade that was interrupted keeps
    // the fence until it is run again, and the log must say how.
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    if due_to_log(&LAST, now, 60) {
        tracing::warn!(
            fence = crate::services::webserver::UPGRADE_FENCE,
            "changes refused: an upgrade is running or was interrupted before it committed; if none runs, run `{}` to recover it",
            crate::services::webserver::UPGRADE_COMMAND
        );
    }
    (StatusCode::LOCKED, axum::Json(upgrade_body())).into_response()
}

/// Whether a warning is due (`every` seconds since the last one logged),
/// marking it logged when it is. Only a warning that is logged moves the
/// mark, so refusals closer than `every` apart do not suppress it for good.
fn due_to_log(last: &std::sync::atomic::AtomicU64, now: u64, every: u64) -> bool {
    let seen = last.load(std::sync::atomic::Ordering::Relaxed);
    now.saturating_sub(seen) >= every
        && last.compare_exchange(seen, now, std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed).is_ok()
}

/// The 423 answer while an upgrade may still roll back.
fn upgrade_body() -> serde_json::Value {
    serde_json::json!({
        "error": format!(
            "The panel is being upgraded, or an upgrade was interrupted before it finished. Changes are refused until it has finished. If no upgrade is running, the server's administrator must run `{}` to recover it.",
            crate::services::webserver::UPGRADE_COMMAND
        ),
        "code": "panel_upgrade_running"
    })
}

fn locked() -> Response {
    (
        StatusCode::LOCKED,
        axum::Json(serde_json::json!({
            "error": "The web server is being switched (Nginx ⇄ MiraServe). Changes are refused until it has finished — try again in a minute.",
            "code": "web_server_switch_running"
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_warning_repeats_every_minute_under_steady_refusals() {
        let last = std::sync::atomic::AtomicU64::new(0);
        let t0 = 1_000_000;
        assert!(due_to_log(&last, t0, 60), "the first refusal logs");
        // A refusal every 30 s: logged again at 60 s, 120 s, … (not once ever).
        let logged: Vec<u64> = (1..=8).map(|i| t0 + i * 30).filter(|t| due_to_log(&last, *t, 60)).collect();
        assert_eq!(logged, vec![t0 + 60, t0 + 120, t0 + 180, t0 + 240]);
    }

    #[test]
    fn the_upgrade_answer_names_the_command_that_recovers() {
        let body = upgrade_body();
        assert!(body["error"].as_str().unwrap().contains("sudo amira-solo-upgrade"), "{body}");
        assert_eq!(body["code"], "panel_upgrade_running");
    }

    #[test]
    fn only_changes_are_refused_and_only_during_a_switch() {
        assert!(blocks(&Method::POST, "/api/v1/domains/x/redirects", true));
        assert!(blocks(&Method::DELETE, "/api/v1/domains/x", true));
        assert!(blocks(&Method::POST, "/api/v1/mcp", true));
        assert!(!blocks(&Method::POST, "/api/v1/domains/x/redirects", false));
        assert!(!blocks(&Method::GET, "/api/v1/domains", true));
        assert!(!blocks(&Method::POST, "/api/v1/auth/login", true));
        assert!(!blocks(&Method::POST, "/static/x", true));
    }

    /// Only `web_server_switch` with action `status`, as one JSON-RPC call.
    #[test]
    fn only_the_switch_status_call_passes_during_a_switch() {
        let call = |name: &str, args: serde_json::Value| {
            serde_json::to_vec(&serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } })).unwrap()
        };
        assert!(is_switch_status_call(&call("web_server_switch", serde_json::json!({ "action": "status" }))));
        assert!(!is_switch_status_call(&call("web_server_switch", serde_json::json!({ "action": "switch", "target": "nginx" }))));
        assert!(!is_switch_status_call(&call("web_server_switch", serde_json::json!({}))), "no action: not let through");
        assert!(!is_switch_status_call(&call("web_server_switch", serde_json::json!({ "action": "STATUS" }))));
        assert!(!is_switch_status_call(&call("server_reboot", serde_json::json!({ "action": "status" }))));
        assert!(!is_switch_status_call(&call("list_domains", serde_json::json!({ "action": "status" }))));
        let batch = format!("[{}]", String::from_utf8(call("web_server_switch", serde_json::json!({ "action": "status" }))).unwrap());
        assert!(!is_switch_status_call(batch.as_bytes()), "a batch is refused");
        let listing = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        assert!(!is_switch_status_call(listing));
        let other_method = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"name":"web_server_switch","arguments":{"action":"status"}}}"#;
        assert!(!is_switch_status_call(other_method));
        assert!(!is_switch_status_call(b"not json"));
        assert!(!is_switch_status_call(b""));
        assert_eq!(MCP_PATH, "/api/v1/mcp");
    }

    /// The middleware itself, with the lock held, on a real listener: the
    /// status call reaches the handler with its body intact; a switch,
    /// another tool and a change elsewhere get 423.
    #[tokio::test]
    async fn during_a_switch_the_middleware_lets_only_the_status_call_through() {
        let app = axum::Router::new()
            .route("/api/v1/mcp", axum::routing::post(|body: axum::body::Bytes| async move { (StatusCode::OK, body) }))
            .route("/api/v1/domains", axum::routing::post(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn(|req: Request, next: Next| gate(req, next, || true)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = reqwest::Client::new();
        let post = |path: &str, body: Vec<u8>| http.post(format!("http://{addr}{path}")).body(body).send();
        let call = |name: &str, action: &str| {
            serde_json::to_vec(&serde_json::json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": { "name": name, "arguments": { "action": action } } })).unwrap()
        };
        let status = call("web_server_switch", "status");
        let res = post("/api/v1/mcp", status.clone()).await.unwrap();
        assert_eq!(res.status().as_u16(), 200);
        assert_eq!(res.bytes().await.unwrap().as_ref(), status.as_slice(), "the handler gets the body unchanged");
        for body in [call("web_server_switch", "switch"), call("server_reboot", "status"), b"{}".to_vec()] {
            assert_eq!(post("/api/v1/mcp", body).await.unwrap().status().as_u16(), 423);
        }
        assert_eq!(post("/api/v1/domains", status).await.unwrap().status().as_u16(), 423, "the status body on another path does not pass");
    }

    #[test]
    fn a_signed_out_admin_request_is_401_not_423() {
        let req = |auth: Option<&str>, path: &str| {
            let mut b = axum::http::Request::builder().method("POST").uri(path);
            if let Some(a) = auth {
                b = b.header("authorization", a);
            }
            b.body(axum::body::Body::empty()).unwrap()
        };
        assert!(super::unauthenticated_admin_request(&req(None, "/api/v1/admin/server/web-server/switch")));
        assert!(super::unauthenticated_admin_request(&req(Some("Bearer "), "/api/v1/admin/x")));
        assert!(!super::unauthenticated_admin_request(&req(Some("Bearer abc"), "/api/v1/admin/x")));
        assert!(!super::unauthenticated_admin_request(&req(None, "/api/v1/webhooks/git/1")), "public routes stay quiesced");
    }
}
