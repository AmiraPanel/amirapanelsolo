//! AutoSSL: a Let's Encrypt certificate without anyone pressing "Request
//! SSL" (ported from Amira Pro, `amira-api` `services::auto_ssl`).
//!
//! - A new domain or subdomain (`domain_created`, called by
//!   `domains::create_domain`) is tried as soon as public DNS points at this
//!   server, every 2 minutes for up to 30 minutes while DNS propagates.
//! - Every hour, domains still without a valid certificate that point here
//!   now (DNS fixed later, imported domains, a first attempt that failed)
//!   get one; a domain whose order failed waits a day before the next try,
//!   so Let's Encrypt's failed-validation limit is never reached.
//!
//! "Points here" is `acme_dns_check` (this server, its public NAT address or
//! Cloudflare's proxy), the same check the SSL page uses before ordering.
//! Uploaded certificates (`custom`) are never replaced (the renewer replaces
//! imported ones before they expire). Off with the panel setting
//! `auto_ssl_enabled = false`.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use sqlx::PgPool;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::config::Config;
use crate::services::acme_dns_check;

const NEW_DOMAIN_WINDOW: Duration = Duration::from_secs(30 * 60);
const NEW_DOMAIN_RETRY: Duration = Duration::from_secs(120);
const SWEEP_EVERY: Duration = Duration::from_secs(3600);
const FAILED_WAIT: Duration = Duration::from_secs(24 * 3600);
/// Certificates the hourly sweep issues at most (each reloads Nginx).
const SWEEP_MAX: usize = 5;

static QUEUE: OnceLock<mpsc::UnboundedSender<Uuid>> = OnceLock::new();

/// A domain was just created: give it a certificate once DNS points here.
pub fn domain_created(id: Uuid) {
    if let Some(tx) = QUEUE.get() {
        let _ = tx.send(id);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Issued,
    /// Public DNS does not point here (yet).
    NotReady,
    /// Has a valid certificate, an uploaded one, is suspended or gone, or
    /// AutoSSL is off.
    Skipped,
    Failed,
}

/// Start the AutoSSL worker (once; later calls do nothing).
pub fn spawn(db: PgPool, config: Config) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    if QUEUE.set(tx).is_err() {
        return;
    }
    tokio::spawn(async move {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let worker = Worker { db, config, http };
        // New domains: id -> (first seen, next try).
        let mut pending: HashMap<Uuid, (Instant, Instant)> = HashMap::new();
        let mut failed_at: HashMap<Uuid, Instant> = HashMap::new();
        let mut next_sweep = Instant::now() + Duration::from_secs(600);
        loop {
            tokio::select! {
                Some(id) = rx.recv() => {
                    // A moment for the server block and DNS records to settle.
                    let now = Instant::now();
                    pending.insert(id, (now, now + Duration::from_secs(20)));
                }
                () = tokio::time::sleep(Duration::from_secs(20)) => {}
            }
            let now = Instant::now();
            let due: Vec<Uuid> =
                pending.iter().filter(|(_, (_, at))| *at <= now).map(|(id, _)| *id).collect();
            for id in due {
                let outcome = worker.try_issue(id).await;
                let Some(&(first, _)) = pending.get(&id) else { continue };
                match outcome {
                    Outcome::NotReady if first.elapsed() < NEW_DOMAIN_WINDOW => {
                        pending.insert(id, (first, Instant::now() + NEW_DOMAIN_RETRY));
                    }
                    Outcome::Failed => {
                        failed_at.insert(id, Instant::now());
                        pending.remove(&id);
                    }
                    _ => {
                        pending.remove(&id);
                    }
                }
            }
            if Instant::now() >= next_sweep {
                worker.sweep(&mut failed_at, &pending).await;
                next_sweep = Instant::now() + SWEEP_EVERY;
            }
        }
    });
}

struct Worker {
    db: PgPool,
    config: Config,
    http: reqwest::Client,
}

impl Worker {
    async fn enabled(&self) -> bool {
        let value: Option<String> =
            sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'auto_ssl_enabled'")
                .fetch_optional(&self.db)
                .await
                .ok()
                .flatten();
        value.as_deref() != Some("false")
    }

    async fn sweep(&self, failed_at: &mut HashMap<Uuid, Instant>, pending: &HashMap<Uuid, (Instant, Instant)>) {
        if !self.enabled().await {
            return;
        }
        let candidates: Vec<Uuid> = sqlx::query_scalar(
            "SELECT d.id FROM domains d JOIN accounts a ON a.id = d.account_id \
             WHERE COALESCE(d.status, 'active') = 'active' AND a.status = 'active' \
               AND (d.ssl_enabled IS NOT TRUE OR d.ssl_expiry IS NULL OR d.ssl_expiry < NOW()) \
               AND COALESCE(d.ssl_issuer, '') <> 'custom' \
             ORDER BY d.created_at DESC LIMIT 100",
        )
        .fetch_all(&self.db)
        .await
        .unwrap_or_default();
        failed_at.retain(|_, at| at.elapsed() < FAILED_WAIT);
        let mut issued = 0;
        for id in candidates {
            if issued >= SWEEP_MAX {
                break;
            }
            if failed_at.contains_key(&id) || pending.contains_key(&id) {
                continue;
            }
            match self.try_issue(id).await {
                Outcome::Issued => issued += 1,
                Outcome::Failed => {
                    failed_at.insert(id, Instant::now());
                }
                Outcome::NotReady | Outcome::Skipped => {}
            }
        }
    }

    async fn try_issue(&self, id: Uuid) -> Outcome {
        let Some(ssl_config) = self.config.ssl.as_ref() else {
            return Outcome::Skipped;
        };
        if !self.enabled().await {
            return Outcome::Skipped;
        }
        let Ok(domain) = crate::services::domains::get_domain(&self.db, id).await else {
            return Outcome::Skipped;
        };
        if !needs_certificate(&domain, chrono::Utc::now()) {
            return Outcome::Skipped;
        }
        let addrs = acme_dns_check::ServerAddrs::discover(self.config.dns.as_ref()).await;
        // Only a name that points here: an order that cannot validate counts
        // against Let's Encrypt's failed-validation limit.
        if acme_dns_check::check(&domain.domain, &addrs).await != acme_dns_check::NameCheck::Here {
            return Outcome::NotReady;
        }
        tracing::info!(domain = %domain.domain, "AutoSSL: requesting a Let's Encrypt certificate");
        match crate::services::ssl::request_ssl(
            &self.db,
            id,
            ssl_config,
            &self.config.paths,
            self.config.dns.as_ref(),
            true,
        )
        .await
        {
            Ok(_) => {
                tracing::info!(domain = %domain.domain, "AutoSSL: certificate installed");
                crate::services::audit::log_action(
                    &self.db,
                    None,
                    "auto_ssl_issued",
                    Some("domain"),
                    Some(id),
                    Some(serde_json::json!({ "domain": domain.domain })),
                    None,
                    None,
                )
                .await;
                self.follow_tunnel().await;
                Outcome::Issued
            }
            // Deleted while the order ran: nothing to retry (no "trying
            // again" for a domain that no longer exists).
            Err(_) if crate::services::domains::get_domain(&self.db, id).await.is_err() => {
                tracing::info!(domain = %domain.domain, "AutoSSL: the domain was deleted; no certificate is requested");
                Outcome::Skipped
            }
            // MiraServe could not be asked what it supports (nothing is
            // written meanwhile): not ready, asked again soon.
            Err(crate::error::AppError::Unavailable(why)) => {
                tracing::warn!(domain = %domain.domain, reason = %why, "AutoSSL: the web server is not ready; trying again shortly");
                Outcome::NotReady
            }
            Err(e) if is_transient(&e.to_string()) => {
                // Let's Encrypt was slow or unreachable ("timed out waiting for an order
                // update", panel.example-hosting.com 2026-11-07): try again soon, not in a day.
                tracing::warn!(domain = %domain.domain, error = %e, "AutoSSL: certificate request timed out; trying again shortly");
                Outcome::NotReady
            }
            Err(e) => {
                tracing::warn!(domain = %domain.domain, error = %e, "AutoSSL: certificate request failed; next try in a day");
                Outcome::Failed
            }
        }
    }

    /// Sites behind a Cloudflare Tunnel switch their origin to HTTPS once
    /// they have a certificate (as after "Request SSL", routes/ssl.rs).
    async fn follow_tunnel(&self) {
        let Ok(key) = crate::services::cloudflare_zt::encryption_key(&self.config) else {
            return;
        };
        let ips = crate::services::cloudflare_tunnel::server_ips(&self.config);
        if let Err(e) =
            crate::services::cloudflare_tunnel::sync_site_origins(&self.db, &self.http, &ips, &key).await
        {
            tracing::warn!(error = %e, "AutoSSL: tunnel origin not updated after the certificate");
        }
    }
}

/// An active domain without a valid certificate, and not an uploaded one.
fn needs_certificate(domain: &crate::models::domain::Domain, now: chrono::DateTime<chrono::Utc>) -> bool {
    let has_valid = domain.ssl_enabled.unwrap_or(false)
        && domain.ssl_cert_path.as_deref().is_some_and(|p| !p.is_empty())
        && domain.ssl_expiry.is_some_and(|e| e > now);
    !has_valid
        && domain.ssl_issuer.as_deref() != Some("custom")
        && domain.status.as_deref().unwrap_or("active") == "active"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain() -> crate::models::domain::Domain {
        let now = chrono::Utc::now();
        crate::models::domain::Domain {
            id: Uuid::nil(),
            account_id: Uuid::nil(),
            domain: "example.com".into(),
            domain_type: "primary".into(),
            parent_domain_id: None,
            document_root: None,
            php_version: None,
            ssl_enabled: Some(false),
            ssl_cert_path: None,
            ssl_key_path: None,
            ssl_expiry: None,
            ssl_auto_renew: Some(true),
            ssl_issuer: None,
            status: Some("active".into()),
            created_at: now,
            updated_at: now,
            force_https: Some(true),
            plain_http_supported: false,
            site_offline: false,
            offline_reason: None,
            web_server_notice: None,
        }
    }

    #[test]
    fn only_domains_without_a_valid_own_certificate() {
        let now = chrono::Utc::now();
        assert!(needs_certificate(&domain(), now));

        let mut valid = domain();
        valid.ssl_enabled = Some(true);
        valid.ssl_cert_path = Some("/opt/amira-solo/ssl/certs/example.com/fullchain.pem".into());
        valid.ssl_expiry = Some(now + chrono::Duration::days(60));
        assert!(!needs_certificate(&valid, now));

        let mut expired = valid;
        expired.ssl_expiry = Some(now - chrono::Duration::days(1));
        assert!(needs_certificate(&expired, now));

        let mut uploaded = domain();
        uploaded.ssl_issuer = Some("custom".into());
        assert!(!needs_certificate(&uploaded, now));

        let mut suspended = domain();
        suspended.status = Some("suspended".into());
        assert!(!needs_certificate(&suspended, now));
    }
}

/// A certificate request that failed because Let's Encrypt (or the network)
/// was slow, not because validation was refused.
fn is_transient(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    e.contains("timed out") || e.contains("timeout") || e.contains("connection reset") || e.contains("error sending request")
}

#[cfg(test)]
mod transient_tests {
    use super::is_transient;

    #[test]
    fn order_timeouts_are_retried_soon() {
        assert!(is_transient("validation error: Let's Encrypt could not validate x (does it point to this server?): timed out waiting for an order update"));
        assert!(!is_transient("validation error: Let's Encrypt could not validate x: Invalid response from http://x/.well-known/acme-challenge/abc: 404"));
        assert!(!is_transient("rateLimited: too many certificates already issued"));
    }
}
