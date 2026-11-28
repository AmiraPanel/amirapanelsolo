//! Webhook routes -- called by GitHub/GitLab/Gitea/Bitbucket, NOT by panel users.
//!
//! These routes are registered OUTSIDE the auth middleware, so the request
//! itself has to prove it knows the app's (or container's) webhook secret.
//! Two shapes are accepted:
//!
//! * `/deploy/{app_id}` — **preferred.** No secret in the URL; the caller must
//!   present a valid provider signature computed with the stored secret. This
//!   keeps the secret out of request paths, proxy logs, browser history and
//!   the provider's own webhook list, and it also authenticates the *body*.
//! * `/deploy/{app_id}/{secret}` — legacy, kept so webhooks configured before
//!   signature verification existed keep firing. The path secret is compared in
//!   constant time (never through SQL equality on user input), and a signature
//!   header, if present, must still verify.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use std::sync::Arc;
use uuid::Uuid;

use crate::models::app::App;
use crate::models::docker::DockerContainer;
use crate::services::{crypto, docker, git_deploy};
use crate::state::AppState;

/// Webhook routes -- registered OUTSIDE auth middleware.
pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/deploy/{app_id}", post(handle_webhook_signed))
        .route("/deploy/{app_id}/{secret}", post(handle_webhook_legacy))
        .route(
            "/docker-deploy/{container_id}",
            post(handle_docker_webhook_signed),
        )
        .route(
            "/docker-deploy/{container_id}/{secret}",
            post(handle_docker_webhook_legacy),
        )
}

// ── Provider signature verification ─────────────────────────────────

/// Outcome of checking the provider signature/token headers on a delivery.
#[derive(Debug, PartialEq, Eq)]
enum SignatureCheck {
    /// A provider header was present and verified against the stored secret.
    /// Carries the provider name for logging.
    Valid(&'static str),
    /// A provider header was present but did not verify.
    Invalid(&'static str),
    /// No recognised provider header was present at all.
    Absent,
}

/// Headers we accept as proof of the webhook secret, in priority order.
///
/// GitHub, Gitea and Forgejo all sign the raw body with HMAC-SHA256; Bitbucket
/// Server does the same under the older `X-Hub-Signature` name. GitLab does not
/// sign the body — it echoes the secret in `X-Gitlab-Token`, so that one is a
/// constant-time equality check instead.
fn verify_provider_signature(secret: &str, headers: &HeaderMap, body: &[u8]) -> SignatureCheck {
    const HMAC_HEADERS: &[(&str, &str)] = &[
        ("x-hub-signature-256", "github"),
        ("x-gitea-signature", "gitea"),
        ("x-forgejo-signature", "forgejo"),
        ("x-hub-signature", "bitbucket"),
    ];

    for (header, provider) in HMAC_HEADERS {
        let Some(value) = headers.get(*header).and_then(|v| v.to_str().ok()) else {
            continue;
        };
        // GitHub's header always carries the `sha256=` prefix; the others may
        // or may not. `verify_hex_hmac_sha256` accepts both spellings, and
        // `verify_github_signature` keeps GitHub strict about its prefix.
        let ok = if *provider == "github" {
            git_deploy::verify_github_signature(secret, body, value)
        } else {
            git_deploy::verify_hex_hmac_sha256(secret, body, value)
        };
        return if ok {
            SignatureCheck::Valid(provider)
        } else {
            SignatureCheck::Invalid(provider)
        };
    }

    if let Some(token) = headers.get("x-gitlab-token").and_then(|v| v.to_str().ok()) {
        return if git_deploy::verify_gitlab_token(secret, token) {
            SignatureCheck::Valid("gitlab")
        } else {
            SignatureCheck::Invalid("gitlab")
        };
    }

    SignatureCheck::Absent
}

/// Authorize a delivery to the signature-only (secret-less) route.
///
/// A valid provider signature is mandatory: without one there is nothing at all
/// authenticating the request, so anyone who learned the app id could trigger
/// deploys.
fn authorize_signed_route(
    secret: &str,
    headers: &HeaderMap,
    body: &[u8],
    target: &str,
) -> Result<(), StatusCode> {
    match verify_provider_signature(secret, headers, body) {
        SignatureCheck::Valid(provider) => {
            tracing::debug!(target_id = %target, provider, "Webhook signature verified");
            Ok(())
        }
        SignatureCheck::Invalid(provider) => {
            tracing::warn!(target_id = %target, provider, "Webhook signature verification failed");
            Err(StatusCode::UNAUTHORIZED)
        }
        SignatureCheck::Absent => {
            tracing::warn!(
                target_id = %target,
                "Webhook rejected: no provider signature header on the signature-only endpoint"
            );
            Err(StatusCode::UNAUTHORIZED)
        }
    }
}

/// Authorize a delivery to the legacy secret-in-URL route.
///
/// The path secret is compared in constant time against the stored value,
/// here and not in a SQL predicate, so the secret is not part of a query. A
/// signature header, when present, must still verify.
fn authorize_legacy_route(
    stored_secret: &str,
    url_secret: &str,
    headers: &HeaderMap,
    body: &[u8],
    target: &str,
) -> Result<(), StatusCode> {
    if !git_deploy::constant_time_eq(stored_secret.as_bytes(), url_secret.as_bytes()) {
        tracing::warn!(target_id = %target, "Webhook rejected: URL secret mismatch");
        // 404, as before: an unknown id and a wrong secret are indistinguishable.
        return Err(StatusCode::NOT_FOUND);
    }

    match verify_provider_signature(stored_secret, headers, body) {
        SignatureCheck::Valid(provider) => {
            tracing::debug!(target_id = %target, provider, "Webhook signature verified");
            Ok(())
        }
        SignatureCheck::Invalid(provider) => {
            tracing::warn!(target_id = %target, provider, "Webhook signature verification failed");
            Err(StatusCode::UNAUTHORIZED)
        }
        SignatureCheck::Absent => {
            tracing::info!(
                target_id = %target,
                "Webhook accepted on the legacy URL-secret endpoint without a signature header"
            );
            Ok(())
        }
    }
}

// ── App git-deploy webhooks ─────────────────────────────────────────

/// Load the app and its stored webhook secret, or the status to return.
async fn load_app_secret(state: &AppState, app_id: Uuid) -> Result<(App, String), StatusCode> {
    let app =
        sqlx::query_as::<_, App>(
            "SELECT * FROM apps WHERE id = $1 AND deploy_on_push = TRUE AND status IS DISTINCT FROM 'deleted'",
        )
            .bind(app_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "Webhook DB lookup failed");
                StatusCode::INTERNAL_SERVER_ERROR
            })?
            .ok_or(StatusCode::NOT_FOUND)?;

    let secret = app
        .webhook_secret
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or(StatusCode::NOT_FOUND)?;

    Ok((app, secret))
}

/// `POST /api/v1/webhooks/deploy/{app_id}` — signature-authenticated.
async fn handle_webhook_signed(
    State(state): State<Arc<AppState>>,
    Path(app_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let (app, secret) = load_app_secret(&state, app_id).await?;
    authorize_signed_route(&secret, &headers, &body, &app_id.to_string())?;
    if !account_active(&state, app.account_id).await? {
        return Ok(Json(serde_json::json!({ "status": "ignored", "reason": "account suspended" })));
    }
    dispatch_app_deploy(&state, app_id, &body).await
}

/// `POST /api/v1/webhooks/deploy/{app_id}/{secret}` — legacy URL-secret form.
async fn handle_webhook_legacy(
    State(state): State<Arc<AppState>>,
    Path((app_id, url_secret)): Path<(Uuid, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let (app, secret) = load_app_secret(&state, app_id).await?;
    authorize_legacy_route(&secret, &url_secret, &headers, &body, &app_id.to_string())?;
    if !account_active(&state, app.account_id).await? {
        return Ok(Json(serde_json::json!({ "status": "ignored", "reason": "account suspended" })));
    }
    dispatch_app_deploy(&state, app_id, &body).await
}

/// Whether the account behind a webhook may still deploy. A push to a
/// suspended account's repository is answered 200 "ignored" (the Git host
/// does not retry) and runs nothing: the webhook acts without a login, so it
/// was the one way a suspended account kept building and restarting apps
/// and containers on the server.
async fn account_active(state: &AppState, account_id: Uuid) -> Result<bool, StatusCode> {
    let status: Option<String> = sqlx::query_scalar("SELECT status FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Webhook account lookup failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    Ok(status.as_deref() == Some("active"))
}

/// Trigger the deploy once the delivery has been authorized.
async fn dispatch_app_deploy(
    state: &AppState,
    app_id: Uuid,
    body: &[u8],
) -> Result<Json<serde_json::Value>, StatusCode> {
    // Extract commit info from payload (best effort).
    let (commit_hash, commit_message) = extract_commit_info(body);

    let _event = git_deploy::trigger_deploy(
        &state.db,
        app_id,
        "webhook",
        commit_hash.as_deref(),
        commit_message.as_deref(),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, app_id = %app_id, "Failed to trigger webhook deploy");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(serde_json::json!({ "status": "deploy triggered" })))
}

/// Best-effort extraction of commit hash and message from GitHub/GitLab webhook payloads.
fn extract_commit_info(body: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(body) else {
        return (None, None);
    };

    // GitHub push event: "head_commit" object.
    if let Some(head_commit) = payload.get("head_commit") {
        let hash = head_commit
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_owned());
        let msg = head_commit
            .get("message")
            .and_then(|v| v.as_str())
            .map(|s| truncate(s, 500));
        return (hash, msg);
    }

    // GitLab push event: "commits" array, take the last entry.
    if let Some(commits) = payload.get("commits").and_then(|v| v.as_array()) {
        if let Some(last) = commits.last() {
            let hash = last
                .get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_owned());
            let msg = last
                .get("message")
                .and_then(|v| v.as_str())
                .map(|s| truncate(s, 500));
            return (hash, msg);
        }
    }

    // Fallback: try the "after" field (both GitHub and GitLab have this).
    let hash = payload
        .get("after")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());
    (hash, None)
}

/// Truncate a string to at most `max_len` bytes (on a char boundary).
fn truncate(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_owned()
    } else {
        // Find the nearest char boundary at or before max_len.
        let mut end = max_len;
        while !s.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        s[..end].to_owned()
    }
}

// ── Docker Dockerfile webhook ───────────────────────────────────────

/// Load the Dockerfile-based container and its stored webhook secret.
async fn load_container_secret(
    state: &AppState,
    container_id: Uuid,
) -> Result<(DockerContainer, String), StatusCode> {
    let container = sqlx::query_as::<_, DockerContainer>(
        "SELECT * FROM docker_containers WHERE id = $1 \
         AND deploy_on_push = TRUE AND source_type = 'dockerfile' AND status != 'deleted'",
    )
    .bind(container_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "Docker webhook DB lookup failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .ok_or(StatusCode::NOT_FOUND)?;

    let secret = container
        .webhook_secret
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or(StatusCode::NOT_FOUND)?;

    Ok((container, secret))
}

/// `POST /api/v1/webhooks/docker-deploy/{container_id}` — signature-authenticated.
async fn handle_docker_webhook_signed(
    State(state): State<Arc<AppState>>,
    Path(container_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let (container, secret) = load_container_secret(&state, container_id).await?;
    authorize_signed_route(&secret, &headers, &body, &container_id.to_string())?;
    dispatch_docker_deploy(&state, container, &body).await
}

/// `POST /api/v1/webhooks/docker-deploy/{container_id}/{secret}` — legacy form.
async fn handle_docker_webhook_legacy(
    State(state): State<Arc<AppState>>,
    Path((container_id, url_secret)): Path<(Uuid, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let (container, secret) = load_container_secret(&state, container_id).await?;
    authorize_legacy_route(
        &secret,
        &url_secret,
        &headers,
        &body,
        &container_id.to_string(),
    )?;
    dispatch_docker_deploy(&state, container, &body).await
}

/// Trigger the Docker rebuild once the delivery has been authorized.
async fn dispatch_docker_deploy(
    state: &AppState,
    container: DockerContainer,
    body: &[u8],
) -> Result<Json<serde_json::Value>, StatusCode> {
    let container_id = container.id;
    if !account_active(state, container.account_id).await? {
        return Ok(Json(serde_json::json!({ "status": "ignored", "reason": "account suspended" })));
    }

    // Check that the push is for the container's configured branch.
    if let Ok(payload) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(ref_str) = payload.get("ref").and_then(|v| v.as_str()) {
            let target_branch = container.git_branch.as_deref().unwrap_or("main");
            let expected_ref = format!("refs/heads/{target_branch}");
            if ref_str != expected_ref {
                tracing::info!(
                    container_id = %container_id,
                    pushed_ref = %ref_str,
                    expected = %expected_ref,
                    "Docker webhook: ignoring push to non-target branch"
                );
                return Ok(Json(
                    serde_json::json!({ "status": "ignored", "reason": "branch mismatch" }),
                ));
            }
        }
    }

    // Extract commit info.
    let (commit_hash, commit_message) = extract_commit_info(body);

    // Get encryption key.
    let encryption_key = {
        let backup_config = state.config.backups.as_ref().ok_or_else(|| {
            tracing::error!("Docker webhook: backups config not found");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
        let enc_key_hex = backup_config.encryption_key.as_ref().ok_or_else(|| {
            tracing::error!("Docker webhook: encryption_key not configured");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
        crypto::parse_encryption_key(enc_key_hex).map_err(|e| {
            tracing::error!(error = %e, "Docker webhook: failed to parse encryption key");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
    };

    let _event = docker::trigger_docker_deploy(
        &state.db,
        container_id,
        container.account_id,
        "webhook",
        commit_hash.as_deref(),
        commit_message.as_deref(),
        &encryption_key,
        state.docker_build_semaphore.clone(),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, container_id = %container_id, "Failed to trigger Docker webhook deploy");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(serde_json::json!({ "status": "deploy triggered" })))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    const SECRET: &str = "s3cr3t-webhook-value";
    const BODY: &[u8] = br#"{"ref":"refs/heads/main"}"#;

    fn hex_signature(secret: &str, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    #[test]
    fn github_signature_accepted() {
        let sig = format!("sha256={}", hex_signature(SECRET, BODY));
        let h = headers(&[("x-hub-signature-256", &sig)]);
        assert_eq!(
            verify_provider_signature(SECRET, &h, BODY),
            SignatureCheck::Valid("github")
        );
    }

    #[test]
    fn github_signature_without_prefix_rejected() {
        let sig = hex_signature(SECRET, BODY);
        let h = headers(&[("x-hub-signature-256", &sig)]);
        assert_eq!(
            verify_provider_signature(SECRET, &h, BODY),
            SignatureCheck::Invalid("github")
        );
    }

    #[test]
    fn gitea_and_forgejo_bare_hex_accepted() {
        let sig = hex_signature(SECRET, BODY);
        for header in ["x-gitea-signature", "x-forgejo-signature"] {
            let h = headers(&[(header, &sig)]);
            assert!(matches!(
                verify_provider_signature(SECRET, &h, BODY),
                SignatureCheck::Valid(_)
            ));
        }
    }

    #[test]
    fn bitbucket_hub_signature_accepted_with_or_without_prefix() {
        let bare = hex_signature(SECRET, BODY);
        let prefixed = format!("sha256={bare}");
        for sig in [bare.as_str(), prefixed.as_str()] {
            let h = headers(&[("x-hub-signature", sig)]);
            assert_eq!(
                verify_provider_signature(SECRET, &h, BODY),
                SignatureCheck::Valid("bitbucket")
            );
        }
    }

    #[test]
    fn gitlab_token_compared_against_secret() {
        let ok = headers(&[("x-gitlab-token", SECRET)]);
        assert_eq!(
            verify_provider_signature(SECRET, &ok, BODY),
            SignatureCheck::Valid("gitlab")
        );

        let bad = headers(&[("x-gitlab-token", "wrong")]);
        assert_eq!(
            verify_provider_signature(SECRET, &bad, BODY),
            SignatureCheck::Invalid("gitlab")
        );
    }

    #[test]
    fn tampered_body_invalidates_signature() {
        let sig = format!("sha256={}", hex_signature(SECRET, BODY));
        let h = headers(&[("x-hub-signature-256", &sig)]);
        assert_eq!(
            verify_provider_signature(SECRET, &h, br#"{"ref":"refs/heads/evil"}"#),
            SignatureCheck::Invalid("github")
        );
    }

    #[test]
    fn no_provider_header_is_absent() {
        let h = headers(&[("content-type", "application/json")]);
        assert_eq!(
            verify_provider_signature(SECRET, &h, BODY),
            SignatureCheck::Absent
        );
    }

    #[test]
    fn signed_route_requires_a_signature() {
        let none = headers(&[]);
        assert_eq!(
            authorize_signed_route(SECRET, &none, BODY, "app"),
            Err(StatusCode::UNAUTHORIZED)
        );

        let bad = headers(&[("x-hub-signature-256", "sha256=00")]);
        assert_eq!(
            authorize_signed_route(SECRET, &bad, BODY, "app"),
            Err(StatusCode::UNAUTHORIZED)
        );

        let good = headers(&[(
            "x-hub-signature-256",
            format!("sha256={}", hex_signature(SECRET, BODY)).as_str(),
        )]);
        assert_eq!(authorize_signed_route(SECRET, &good, BODY, "app"), Ok(()));
    }

    #[test]
    fn legacy_route_matches_secret_then_signature() {
        let none = headers(&[]);
        // Correct URL secret, no signature → still accepted (legacy behaviour).
        assert_eq!(
            authorize_legacy_route(SECRET, SECRET, &none, BODY, "app"),
            Ok(())
        );
        // Wrong URL secret → 404, same as an unknown id.
        assert_eq!(
            authorize_legacy_route(SECRET, "nope", &none, BODY, "app"),
            Err(StatusCode::NOT_FOUND)
        );
        // Correct URL secret but a broken signature → 401.
        let bad = headers(&[("x-gitlab-token", "wrong")]);
        assert_eq!(
            authorize_legacy_route(SECRET, SECRET, &bad, BODY, "app"),
            Err(StatusCode::UNAUTHORIZED)
        );
    }
}
