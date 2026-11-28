//! Load balancer configuration and management.
//!
//! Manages reverse-proxy load balancers via Nginx upstream blocks: creates/updates
//! upstream blocks using nginx::write_upstream_block and nginx::remove_upstream_block,
//! and manages proxy server blocks per domain.

use std::sync::LazyLock;

use regex_lite::Regex;
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::PathsConfig;
use crate::error::AppError;
use crate::models::load_balancer::*;
use crate::services::nginx;

// ── Compiled regexes ────────────────────────────────────────────────

static RE_LB_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_-]{1,64}$").unwrap());
static RE_CONTEXT_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9/_.-]+$").unwrap());
static RE_HOST_SAFE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9._-]+$").unwrap());
static RE_HEALTH_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9/_.\-?&=%]+$").unwrap());
static RE_DOMAIN_SAFE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9._-]+$").unwrap());

// ── Validation ──────────────────────────────────────────────────────

fn validate_lb_name(name: &str) -> Result<(), AppError> {
    if !RE_LB_NAME.is_match(name) {
        return Err(AppError::Validation(
            "Load balancer name must be 1-64 characters, alphanumeric/hyphens/underscores only"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_strategy(strategy: &str) -> Result<(), AppError> {
    match strategy {
        "roundrobin" | "leastconn" | "iphash" => Ok(()),
        _ => Err(AppError::Validation(
            "Strategy must be one of: roundrobin, leastconn, iphash".to_owned(),
        )),
    }
}

/// Validate context path. A balancer serves the whole domain (its site
/// proxies `location /` to the upstream), so only `/` is accepted: other
/// values were stored and silently ignored.
fn validate_context_path(path: &str) -> Result<(), AppError> {
    if path != "/" {
        return Err(AppError::Validation(
            "A load balancer serves the whole domain: the context path must be '/'".to_owned(),
        ));
    }
    if !path.starts_with('/') {
        return Err(AppError::Validation(
            "Context path must start with '/'".to_owned(),
        ));
    }
    if path.contains("..") {
        return Err(AppError::Validation(
            "Context path must not contain '..'".to_owned(),
        ));
    }
    // Whitelist safe characters to prevent config injection
    if !RE_CONTEXT_PATH.is_match(path) {
        return Err(AppError::Validation(
            "Context path contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_backend_address(addr: &str) -> Result<(), AppError> {
    // Must be host:port format
    let parts: Vec<&str> = addr.rsplitn(2, ':').collect();
    if parts.len() != 2 {
        return Err(AppError::Validation(
            "Backend address must be in host:port format (e.g. 10.0.0.1:8080)".to_owned(),
        ));
    }
    let port_str = parts[0];
    let port: u16 = port_str.parse().map_err(|_| {
        AppError::Validation("Backend port must be a number between 1 and 65535".to_owned())
    })?;
    if port == 0 {
        return Err(AppError::Validation(
            "Backend port must be between 1 and 65535".to_owned(),
        ));
    }
    // Validate host part is safe for config embedding
    let host = parts[1];
    if !RE_HOST_SAFE.is_match(host) {
        return Err(AppError::Validation(
            "Backend host contains invalid characters".to_owned(),
        ));
    }
    // Block cloud metadata and link-local addresses (in every spelling the
    // resolver accepts: 2852039166, 0xa9fea9fe and 0251.0376.0251.0376 are
    // all 169.254.169.254 to getaddrinfo/inet_aton).
    if backend_host_forbidden(host) {
        return Err(AppError::Validation(
            "Backend address is not allowed: link-local, cloud metadata and non-standard numeric addresses are refused (use a normal IPv4 address or host name)".to_owned(),
        ));
    }
    Ok(())
}

/// Where a customer's backend address points, judged without the network.
#[derive(Debug, PartialEq, Eq)]
enum CustomerHost {
    /// `127.0.0.1` / `localhost`: only on a port of the account's own apps
    /// or containers.
    OwnLoopbackCandidate,
    /// Never for a customer (other loopback, private, link-local, ...).
    Blocked(&'static str),
    /// A public IPv4 address.
    PublicIp,
    /// A DNS name: allowed when every address it resolves to is public.
    Name,
}

fn classify_customer_host(host: &str) -> CustomerHost {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" {
        return CustomerHost::OwnLoopbackCandidate;
    }
    if let Ok(v4) = lower.parse::<std::net::Ipv4Addr>() {
        if v4 == std::net::Ipv4Addr::LOCALHOST {
            return CustomerHost::OwnLoopbackCandidate;
        }
        if crate::services::net_guard::is_blocked_ip(&std::net::IpAddr::V4(v4)) {
            return CustomerHost::Blocked(
                "Private, loopback and internal addresses are not allowed: use a public address, or 127.0.0.1 with the port of one of your own apps",
            );
        }
        return CustomerHost::PublicIp;
    }
    let tld = lower.rsplit('.').next().unwrap_or("");
    if !lower.contains('.') || tld.is_empty() || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return CustomerHost::Blocked("Backend host must be a public IPv4 address or a full domain name (e.g. app.example.com)");
    }
    for suffix in [".localhost", ".local", ".internal", ".lan", ".home.arpa", ".localdomain"] {
        if lower.ends_with(suffix) {
            return CustomerHost::Blocked("Internal host names are not allowed");
        }
    }
    CustomerHost::Name
}

/// Is `port` recorded for one of the account's own apps or containers?
pub(crate) async fn account_owns_local_port(db: &PgPool, account_id: Uuid, port: u16) -> Result<bool, AppError> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM apps WHERE account_id = $1 AND port = $2 AND status IS DISTINCT FROM 'deleted') \
             OR EXISTS (SELECT 1 FROM docker_containers WHERE account_id = $1 AND port = $2 AND status IS DISTINCT FROM 'deleted') \
             OR EXISTS (SELECT 1 FROM compose_stacks WHERE account_id = $1 AND $2 = ANY(host_ports))",
    )
    .bind(account_id)
    .bind(i32::from(port))
    .fetch_one(db)
    .await?)
}

/// Whether `account_id` is the administrator's account.
pub(crate) async fn account_is_admin(db: &PgPool, account_id: Uuid) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT role = 'admin' FROM accounts WHERE id = $1")
        .bind(account_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// Customer policy for a backend: `Ok(None)` allowed, `Ok(Some(why))`
/// refused for good, `Err(why)` undecided right now (DNS failure).
async fn customer_backend_refusal(db: &PgPool, account_id: Uuid, addr: &str) -> Result<Option<String>, String> {
    let Some((host, port)) = addr.rsplit_once(':') else {
        return Ok(Some("Backend address must be in host:port format".to_owned()));
    };
    let Ok(port) = port.parse::<u16>() else {
        return Ok(Some("Backend port must be a number between 1 and 65535".to_owned()));
    };
    match classify_customer_host(host) {
        CustomerHost::PublicIp => Ok(None),
        CustomerHost::Blocked(why) => Ok(Some(why.to_owned())),
        CustomerHost::OwnLoopbackCandidate => match account_owns_local_port(db, account_id, port).await {
            Ok(true) => Ok(None),
            Ok(false) => Ok(Some(format!(
                "127.0.0.1:{port} is not one of your apps or containers: a load balancer may only reach your own app ports on this server"
            ))),
            Err(e) => Err(e.to_string()),
        },
        CustomerHost::Name => match crate::services::net_guard::resolve_public(host).await {
            Ok(_) => Ok(None),
            Err(e) if e.contains(crate::services::net_guard::BLOCKED_ADDRESS_MARKER) => Ok(Some(format!("Backend host {e}"))),
            Err(e) => Err(e),
        },
    }
}

/// Validate a backend address for a load balancer of `account_id`.
///
/// Nginx connects to backends from the server itself, so `127.0.0.1:<port>`
/// and private addresses are the server's internal services (the panel API,
/// databases, other accounts' apps), and the health check probes whatever
/// is named.
/// A caller acting as administrator is unrestricted; any other caller —
/// a hosting account, and an API key of the administrator's account minted
/// without the administrator scope (the caller's effective role counts, not
/// the balancer's owning account) — gets public
/// addresses, public host names (every address must be public) and
/// `127.0.0.1` only on ports the balancer's account's own apps/containers
/// are recorded on. (The background health check, which has no caller,
/// goes by the account: [`may_probe_backend`].)
pub async fn authorize_backend_address(
    db: &PgPool,
    account_id: Uuid,
    addr: &str,
    caller_is_admin: bool,
) -> Result<(), AppError> {
    validate_backend_address(addr)?;
    if caller_is_admin {
        return Ok(());
    }
    match customer_backend_refusal(db, account_id, addr).await {
        Ok(None) => Ok(()),
        Ok(Some(why)) | Err(why) => Err(AppError::Validation(why)),
    }
}

/// Whether the background health check may probe `addr` of a balancer of
/// `account_id`: the admin's always; a hosting account's only when the
/// customer policy allows it now and no address it resolves to is forbidden.
pub async fn may_probe_backend(db: &PgPool, account_id: Uuid, addr: &str) -> bool {
    if validate_backend_address(addr).is_err() {
        return false;
    }
    if let Ok(mut addrs) = tokio::net::lookup_host(addr).await {
        if addrs.any(|a| backend_ip_forbidden(a.ip())) {
            return false;
        }
    }
    account_is_admin(db, account_id).await
        || matches!(customer_backend_refusal(db, account_id, addr).await, Ok(None))
}

/// Bump when the customer backend policy gets stricter.
const LB_BACKEND_POLICY_VERSION: &str = "1";

/// Once per [`LB_BACKEND_POLICY_VERSION`] (at startup): switch off (never
/// delete) every enabled backend of a non-admin account's balancer that the
/// policy refuses for good, and rewrite that balancer's Nginx config.
/// Backends whose name cannot be resolved right now are left alone.
pub async fn revalidate_backends_once(db: &PgPool, paths: &PathsConfig) {
    let done: Option<String> =
        sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'lb_backend_policy_version'")
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    if done.as_deref() == Some(LB_BACKEND_POLICY_VERSION) {
        return;
    }
    revalidate_customer_backends(db, paths, None).await;
    let _ = sqlx::query(
        "INSERT INTO panel_settings (key, value, updated_at) VALUES ('lb_backend_policy_version', $1, NOW()) \
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()",
    )
    .bind(LB_BACKEND_POLICY_VERSION)
    .execute(db)
    .await;
}

/// A backend the policy switched off is said where the owner sees it (an
/// alert of the panel: dashboard, Monitoring → Alerts, MCP
/// `monitor_get_alerts`), with the site and the reason — never only in the
/// log.
async fn notice_switched_off(db: &PgPool, backend_id: Uuid, address: &str, why: &str) {
    let domain: Option<String> = sqlx::query_scalar(
        "SELECT d.domain FROM lb_backends b JOIN load_balancers l ON l.id = b.lb_id JOIN domains d ON d.id = l.domain_id WHERE b.id = $1",
    )
    .bind(backend_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let site = domain.as_deref().unwrap_or("a deleted site");
    let message = format!(
        "Load balancer of {site}: backend {address} was switched off ({why}). Hosting accounts may only balance to public addresses or to their own apps' ports; \
         the site answers 502 when no backend is left. Point the balancer at an allowed backend and switch it on again."
    );
    if let Err(e) = sqlx::query("INSERT INTO alerts (alert_type, severity, message, metadata) VALUES ('load_balancer', 'warning', $1, $2)")
        .bind(&message)
        .bind(serde_json::json!({ "domain": site, "backend": address, "backend_id": backend_id.to_string(), "reason": why }))
        .execute(db)
        .await
    {
        tracing::error!(error = %e, "the notice about a switched-off load balancer backend could not be stored");
    }
}

/// Re-check the stored backends of one balancer (`lb_id`) and switch off
/// those the customer policy refuses for good. Returns how many.
async fn switch_off_refused_backends(db: &PgPool, lb_id: Uuid) -> usize {
    let rows = sqlx::query_as::<_, (Uuid, Uuid, String)>(
        "SELECT b.id, l.account_id, b.address FROM lb_backends b \
           JOIN load_balancers l ON l.id = b.lb_id \
           JOIN accounts a ON a.id = l.account_id \
          WHERE b.enabled AND a.role <> 'admin' AND l.id = $1 AND l.status <> 'deleted'",
    )
    .bind(lb_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let mut n = 0;
    for (backend_id, account_id, address) in rows {
        let refusal = match validate_backend_address(&address) {
            Err(e) => Some(e.to_string()),
            Ok(()) => customer_backend_refusal(db, account_id, &address).await.ok().flatten(),
        };
        if let Some(why) = refusal {
            tracing::warn!(%backend_id, %address, why, "load balancer backend switched off by the customer backend policy");
            if sqlx::query("UPDATE lb_backends SET enabled = FALSE, last_health_error = $2, updated_at = NOW() WHERE id = $1")
                .bind(backend_id)
                .bind(format!("switched off: {why}"))
                .execute(db)
                .await
                .is_ok()
            {
                notice_switched_off(db, backend_id, &address, &why).await;
                n += 1;
            }
        }
    }
    n
}

/// Loopback backends of hosting accounts whose port no longer belongs to
/// them (the app, container or stack was deleted or moved) are switched
/// off and their balancers' Nginx config rewritten. Run after a workload is
/// deleted and every 10 minutes ([`run_backend_sweep`]).
pub fn spawn_recheck_loopback_backends(db: PgPool, paths: PathsConfig) {
    tokio::spawn(async move { revalidate_customer_backends(&db, &paths, Some(true)).await });
}

/// The paths the sweep runs with, for callers that release a port without
/// a `PathsConfig` at hand (Compose stacks).
static SWEEP_PATHS: std::sync::OnceLock<PathsConfig> = std::sync::OnceLock::new();

/// [`spawn_recheck_loopback_backends`] with the sweep's paths (the default
/// paths before the sweep started). Call it after the workload's row is
/// gone or updated: the re-check reads the rows to see who owns a port.
pub fn recheck_loopback_backends_soon(db: &PgPool) {
    let paths = SWEEP_PATHS.get().cloned().unwrap_or_default();
    spawn_recheck_loopback_backends(db.clone(), paths);
}

/// Periodic sweep of every hosting account's backends (loopback ports change
/// owner when workloads are deleted; DNS names can change addresses).
pub async fn run_backend_sweep(db: PgPool, paths: PathsConfig) {
    let _ = SWEEP_PATHS.set(paths.clone());
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(600));
    loop {
        tick.tick().await;
        revalidate_customer_backends(&db, &paths, None).await;
    }
}

/// Switch off every enabled backend of a non-admin balancer that the policy
/// refuses for good (`loopback_only`: only `127.0.0.1` / `localhost` ones)
/// and rewrite the touched balancers' Nginx config. Backends whose name
/// cannot be resolved right now are left alone.
async fn revalidate_customer_backends(db: &PgPool, paths: &PathsConfig, loopback_only: Option<bool>) {
    let rows = match sqlx::query_as::<_, (Uuid, Uuid, Uuid, String)>(
        "SELECT b.id, l.id, l.account_id, b.address FROM lb_backends b \
           JOIN load_balancers l ON l.id = b.lb_id \
           JOIN accounts a ON a.id = l.account_id \
          WHERE b.enabled AND a.role <> 'admin' AND l.status <> 'deleted' \
            AND ($1::boolean IS NOT TRUE OR b.address LIKE '127.0.0.1:%' OR lower(b.address) LIKE 'localhost%:%')",
    )
    .bind(loopback_only)
    .fetch_all(db)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "load balancer backend re-check skipped");
            return;
        }
    };
    let mut touched = std::collections::BTreeSet::new();
    for (backend_id, lb_id, account_id, address) in rows {
        let refusal = match validate_backend_address(&address) {
            Err(e) => Some(e.to_string()),
            Ok(()) => customer_backend_refusal(db, account_id, &address).await.ok().flatten(),
        };
        if let Some(why) = refusal {
            tracing::warn!(%backend_id, %address, why, "load balancer backend switched off by the customer backend policy");
            if sqlx::query("UPDATE lb_backends SET enabled = FALSE, last_health_error = $2, updated_at = NOW() WHERE id = $1")
                .bind(backend_id)
                .bind(format!("switched off: {why}"))
                .execute(db)
                .await
                .is_ok()
            {
                notice_switched_off(db, backend_id, &address, &why).await;
                touched.insert(lb_id);
            }
        }
    }
    for lb_id in touched {
        let lb = sqlx::query_as::<_, LoadBalancer>("SELECT * FROM load_balancers WHERE id = $1").bind(lb_id).fetch_optional(db).await;
        let Ok(Some(lb)) = lb else { continue };
        // A balancer deleted meanwhile keeps no upstream file.
        if lb.status == "deleted" {
            continue;
        }
        let domain = crate::services::domains::get_domain(db, lb.domain_id).await;
        let Ok(domain) = domain else { continue };
        let backends = sqlx::query_as::<_, LbBackend>("SELECT * FROM lb_backends WHERE lb_id = $1 ORDER BY created_at")
            .bind(lb_id)
            .fetch_all(db)
            .await
            .unwrap_or_default();
        // Sync even with no enabled backend left: the upstream is parked
        // (removing it broke nginx -t for the whole server).
        if let Err(e) = sync_live(db, &lb, &backends, &domain.domain, paths, None).await {
            tracing::warn!(error = %e, %lb_id, "load balancer config rewrite after the backend re-check failed");
        }
    }
}

/// Cloud metadata host names that resolve to the instance metadata service.
const METADATA_HOST_NAMES: &[&str] = &[
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
];

/// IPv4/IPv6 addresses a load balancer backend must never point at.
fn backend_ip_forbidden(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
                // Alibaba Cloud metadata.
                || v4 == std::net::Ipv4Addr::new(100, 100, 100, 200)
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                // AWS IPv6 metadata (fd00:ec2::254).
                || v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                || v6.to_ipv4_mapped().is_some_and(|v4| backend_ip_forbidden(v4.into()))
        }
    }
}

/// Whether a backend host (already checked against `RE_HOST_SAFE`) is a
/// link-local / metadata target or a numeric spelling we refuse to guess at.
fn backend_host_forbidden(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if host.is_empty() || METADATA_HOST_NAMES.contains(&host.as_str()) {
        return true;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return backend_ip_forbidden(v4.into());
    }
    // Not a dotted quad: a name must contain a letter outside hex-number
    // labels, or the resolver may read it as a number.
    let numeric_label = |label: &str| {
        label.chars().all(|c| c.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|hex| hex.chars().all(|c| c.is_ascii_hexdigit()))
    };
    host.split('.').all(numeric_label)
}

/// Validate health check URL: must start with `/`, safe chars, no `..` or `://`.
fn validate_health_url(url: &str) -> Result<(), AppError> {
    if !url.starts_with('/') {
        return Err(AppError::Validation(
            "Health check URL must start with '/'".to_owned(),
        ));
    }
    if url.contains("..") || url.contains("://") {
        return Err(AppError::Validation(
            "Health check URL must not contain '..' or '://'".to_owned(),
        ));
    }
    if !RE_HEALTH_URL.is_match(url) {
        return Err(AppError::Validation(
            "Health check URL contains invalid characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validate numeric parameters are within safe ranges.
fn validate_backend_params(
    weight: i32,
    max_connections: i32,
    init_timeout: i32,
    retry_timeout: i32,
) -> Result<(), AppError> {
    if !(1..=100).contains(&weight) {
        return Err(AppError::Validation(
            "Weight must be between 1 and 100".to_owned(),
        ));
    }
    if !(1..=10000).contains(&max_connections) {
        return Err(AppError::Validation(
            "Max connections must be between 1 and 10000".to_owned(),
        ));
    }
    if !(0..=3600).contains(&init_timeout) {
        return Err(AppError::Validation(
            "Init timeout must be between 0 and 3600".to_owned(),
        ));
    }
    if !(0..=3600).contains(&retry_timeout) {
        return Err(AppError::Validation(
            "Retry timeout must be between 0 and 3600".to_owned(),
        ));
    }
    Ok(())
}

/// Validate health check parameters.
fn validate_health_params(
    interval: Option<i32>,
    timeout: Option<i32>,
    retries: Option<i32>,
) -> Result<(), AppError> {
    if let Some(v) = interval {
        if !(5..=3600).contains(&v) {
            return Err(AppError::Validation(
                "Health check interval must be between 5 and 3600".to_owned(),
            ));
        }
    }
    if let Some(v) = timeout {
        if !(1..=120).contains(&v) {
            return Err(AppError::Validation(
                "Health check timeout must be between 1 and 120".to_owned(),
            ));
        }
    }
    if let Some(v) = retries {
        if !(1..=10).contains(&v) {
            return Err(AppError::Validation(
                "Health check retries must be between 1 and 10".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Validate domain name is safe for config/path embedding.
fn validate_domain_safe(domain: &str) -> Result<(), AppError> {
    if !RE_DOMAIN_SAFE.is_match(domain) {
        return Err(AppError::Validation(
            "Domain name contains characters not safe for config embedding".to_owned(),
        ));
    }
    Ok(())
}

// ── CRUD ────────────────────────────────────────────────────────────

/// List all active load balancers for a domain, with their backends.
pub async fn list_load_balancers(
    db: &PgPool,
    domain_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<LoadBalancerWithBackends>, AppError> {
    let lbs = sqlx::query_as::<_, LoadBalancer>(
        "SELECT * FROM load_balancers WHERE domain_id = $1 AND account_id = $2 AND status != 'deleted' ORDER BY created_at",
    )
    .bind(domain_id)
    .bind(account_id)
    .fetch_all(db)
    .await?;

    if lbs.is_empty() {
        return Ok(Vec::new());
    }

    // Batch-fetch all backends for these LBs in a single query
    let lb_ids: Vec<Uuid> = lbs.iter().map(|lb| lb.id).collect();
    let all_backends = sqlx::query_as::<_, LbBackend>(
        "SELECT * FROM lb_backends WHERE lb_id = ANY($1) ORDER BY created_at",
    )
    .bind(&lb_ids)
    .fetch_all(db)
    .await?;

    // Group backends by lb_id
    let mut result = Vec::with_capacity(lbs.len());
    for lb in lbs {
        let backends: Vec<LbBackend> = all_backends
            .iter()
            .filter(|b| b.lb_id == lb.id)
            .cloned()
            .collect();
        result.push(LoadBalancerWithBackends { lb, backends });
    }

    Ok(result)
}

/// Get a single load balancer with its backends.
pub async fn get_load_balancer(
    db: &PgPool,
    lb_id: Uuid,
    account_id: Uuid,
) -> Result<LoadBalancerWithBackends, AppError> {
    let lb = sqlx::query_as::<_, LoadBalancer>(
        "SELECT * FROM load_balancers WHERE id = $1 AND account_id = $2 AND status != 'deleted'",
    )
    .bind(lb_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let backends = sqlx::query_as::<_, LbBackend>(
        "SELECT * FROM lb_backends WHERE lb_id = $1 ORDER BY created_at",
    )
    .bind(lb.id)
    .fetch_all(db)
    .await?;

    Ok(LoadBalancerWithBackends { lb, backends })
}

/// Create a new load balancer with optional initial backends.
pub async fn create_load_balancer(
    db: &PgPool,
    account_id: Uuid,
    domain_id: Uuid,
    req: CreateLoadBalancerRequest,
    domain_name: &str,
    paths: &PathsConfig,
    caller_is_admin: bool,
) -> Result<LoadBalancerWithBackends, AppError> {
    validate_lb_name(&req.name)?;
    validate_strategy(&req.strategy)?;
    // A website goes to one app: not to a balancer while it is sent to a
    // local app. The domain's app lock is held until the rows and the
    // proxy are written.
    let _claim = crate::services::local_proxy::claim_for_proxy(db, domain_id).await?;
    if req.strategy == "iphash" {
        crate::services::webserver::require_nginx("lb_ip_hash")?;
    }
    validate_context_path(&req.context_path)?;
    validate_domain_safe(domain_name)?;

    if let Some(ref url) = req.health_check_url {
        validate_health_url(url)?;
    }
    validate_health_params(
        req.health_check_interval,
        req.health_check_timeout,
        req.health_check_retries,
    )?;

    for backend in &req.backends {
        authorize_backend_address(db, account_id, &backend.address, caller_is_admin).await?;
        validate_backend_params(
            backend.weight,
            backend.max_connections,
            backend.init_timeout,
            backend.retry_timeout,
        )?;
    }

    let lb = sqlx::query_as::<_, LoadBalancer>(
        r#"INSERT INTO load_balancers
            (account_id, domain_id, name, strategy, context_path,
             health_check_enabled, health_check_url, health_check_interval,
             health_check_timeout, health_check_retries, sticky_sessions)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
           RETURNING *"#,
    )
    .bind(account_id)
    .bind(domain_id)
    .bind(&req.name)
    .bind(&req.strategy)
    .bind(&req.context_path)
    .bind(req.health_check_enabled.unwrap_or(false))
    .bind(&req.health_check_url)
    .bind(req.health_check_interval)
    .bind(req.health_check_timeout)
    .bind(req.health_check_retries)
    .bind(req.sticky_sessions.unwrap_or(false))
    .fetch_one(db)
    .await?;

    let mut backends = Vec::new();
    for b in &req.backends {
        let backend = sqlx::query_as::<_, LbBackend>(
            r#"INSERT INTO lb_backends (lb_id, address, weight, max_connections, init_timeout, retry_timeout, label)
               VALUES ($1, $2, $3, $4, $5, $6, $7)
               RETURNING *"#,
        )
        .bind(lb.id)
        .bind(&b.address)
        .bind(b.weight)
        .bind(b.max_connections)
        .bind(b.init_timeout)
        .bind(b.retry_timeout)
        .bind(&b.label)
        .fetch_one(db)
        .await?;
        backends.push(backend);
    }

    // Apply Nginx config — status 'error' (previous config kept) on failure.
    if !backends.is_empty() {
        let _ = sync_live(db, &lb, &backends, domain_name, paths, None).await;
    }

    // Re-fetch to get potentially updated status
    get_load_balancer(db, lb.id, account_id).await
}

/// Update a load balancer's settings.
pub async fn update_load_balancer(
    db: &PgPool,
    lb_id: Uuid,
    account_id: Uuid,
    req: UpdateLoadBalancerRequest,
    domain_name: &str,
    paths: &PathsConfig,
) -> Result<LoadBalancerWithBackends, AppError> {
    if let Some(ref name) = req.name {
        validate_lb_name(name)?;
    }
    if let Some(ref strategy) = req.strategy {
        validate_strategy(strategy)?;
        if strategy == "iphash" {
            crate::services::webserver::require_nginx("lb_ip_hash")?;
        }
    }
    if let Some(ref path) = req.context_path {
        validate_context_path(path)?;
    }
    if let Some(ref url) = req.health_check_url {
        validate_health_url(url)?;
    }
    validate_health_params(
        req.health_check_interval,
        req.health_check_timeout,
        req.health_check_retries,
    )?;
    validate_domain_safe(domain_name)?;

    // Fetch existing to get current values for fields not being updated
    let existing = get_load_balancer(db, lb_id, account_id).await?;

    let lb = sqlx::query_as::<_, LoadBalancer>(
        r#"UPDATE load_balancers SET
            name = COALESCE($3, name),
            strategy = COALESCE($4, strategy),
            context_path = COALESCE($5, context_path),
            enabled = COALESCE($6, enabled),
            health_check_enabled = COALESCE($7, health_check_enabled),
            health_check_url = COALESCE($8, health_check_url),
            health_check_interval = COALESCE($9, health_check_interval),
            health_check_timeout = COALESCE($10, health_check_timeout),
            health_check_retries = COALESCE($11, health_check_retries),
            sticky_sessions = COALESCE($12, sticky_sessions),
            updated_at = NOW()
           WHERE id = $1 AND account_id = $2 AND status != 'deleted'
           RETURNING *"#,
    )
    .bind(lb_id)
    .bind(account_id)
    .bind(&req.name)
    .bind(&req.strategy)
    .bind(&req.context_path)
    .bind(req.enabled)
    .bind(req.health_check_enabled)
    .bind(&req.health_check_url)
    .bind(req.health_check_interval)
    .bind(req.health_check_timeout)
    .bind(req.health_check_retries)
    .bind(req.sticky_sessions)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    let backends = sqlx::query_as::<_, LbBackend>(
        "SELECT * FROM lb_backends WHERE lb_id = $1 ORDER BY created_at",
    )
    .bind(lb.id)
    .fetch_all(db)
    .await?;

    // Re-apply Nginx config, after switching off stored backends the
    // customer policy refuses now (a port released by a deleted app).
    let backends = if lb.enabled && switch_off_refused_backends(db, lb.id).await > 0 {
        sqlx::query_as::<_, LbBackend>("SELECT * FROM lb_backends WHERE lb_id = $1 ORDER BY created_at")
            .bind(lb.id)
            .fetch_all(db)
            .await?
    } else {
        backends
    };
    // The upstream name comes from the id, so a rename changes nothing
    // there; switched off or without backends it is parked. Failures keep
    // the previous config (status 'error').
    let _ = sync_live(db, &lb, &backends, domain_name, paths, None).await;

    get_load_balancer(db, lb.id, account_id).await
}

/// Soft-delete a load balancer and remove its Nginx config.
pub async fn delete_load_balancer(
    db: &PgPool,
    lb_id: Uuid,
    account_id: Uuid,
    domain_name: &str,
    paths: &PathsConfig,
) -> Result<(), AppError> {
    let existing = get_load_balancer(db, lb_id, account_id).await?;

    // The site goes back to a website and the upstream file goes, in one
    // tested transaction; on failure nothing changed and the balancer stays.
    sync_nginx(db, &existing.lb, &existing.backends, domain_name, paths, LbState::Remove, None).await?;

    sqlx::query(
        "UPDATE load_balancers SET status = 'deleted', updated_at = NOW() WHERE id = $1 AND account_id = $2",
    )
    .bind(lb_id)
    .bind(account_id)
    .execute(db)
    .await?;
    // Its backends stop counting anywhere (health checks, the policy sweep).
    sqlx::query("UPDATE lb_backends SET enabled = FALSE, updated_at = NOW() WHERE lb_id = $1")
        .bind(lb_id)
        .execute(db)
        .await?;

    Ok(())
}

/// Add a backend to an existing load balancer.
pub async fn add_backend(
    db: &PgPool,
    lb_id: Uuid,
    account_id: Uuid,
    req: CreateLbBackendRequest,
    domain_name: &str,
    paths: &PathsConfig,
    caller_is_admin: bool,
) -> Result<LbBackend, AppError> {
    authorize_backend_address(db, account_id, &req.address, caller_is_admin).await?;
    validate_backend_params(
        req.weight,
        req.max_connections,
        req.init_timeout,
        req.retry_timeout,
    )?;

    // Verify ownership
    let lb_with = get_load_balancer(db, lb_id, account_id).await?;

    let backend = sqlx::query_as::<_, LbBackend>(
        r#"INSERT INTO lb_backends (lb_id, address, weight, max_connections, init_timeout, retry_timeout, label)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           RETURNING *"#,
    )
    .bind(lb_id)
    .bind(&req.address)
    .bind(req.weight)
    .bind(req.max_connections)
    .bind(req.init_timeout)
    .bind(req.retry_timeout)
    .bind(&req.label)
    .fetch_one(db)
    .await?;

    // Regenerate Nginx config with new backend list
    let mut all_backends = lb_with.backends;
    all_backends.push(backend.clone());
    let _ = sync_live(db, &lb_with.lb, &all_backends, domain_name, paths, None).await;

    Ok(backend)
}

/// Update a backend server.
pub async fn update_backend(
    db: &PgPool,
    backend_id: Uuid,
    lb_id: Uuid,
    account_id: Uuid,
    req: UpdateLbBackendRequest,
    domain_name: &str,
    paths: &PathsConfig,
    caller_is_admin: bool,
) -> Result<LbBackend, AppError> {
    if let Some(ref addr) = req.address {
        authorize_backend_address(db, account_id, addr, caller_is_admin).await?;
    } else if req.enabled != Some(false) {
        // Any update that leaves the backend on (or switches it back on)
        // re-checks its stored address: it may have been switched off by the
        // policy, or its port may have gone to another account's app since.
        let stored: Option<String> = sqlx::query_scalar("SELECT address FROM lb_backends WHERE id = $1 AND lb_id = $2")
            .bind(backend_id)
            .bind(lb_id)
            .fetch_optional(db)
            .await?;
        let stored = stored.ok_or(AppError::NotFound)?;
        authorize_backend_address(db, account_id, &stored, caller_is_admin).await?;
    }
    // Validate any provided numeric params
    if let (Some(w), Some(mc), Some(it), Some(rt)) = (
        req.weight,
        req.max_connections,
        req.init_timeout,
        req.retry_timeout,
    ) {
        validate_backend_params(w, mc, it, rt)?;
    } else {
        // Validate individually
        if let Some(w) = req.weight {
            if !(1..=100).contains(&w) {
                return Err(AppError::Validation(
                    "Weight must be between 1 and 100".to_owned(),
                ));
            }
        }
        if let Some(mc) = req.max_connections {
            if !(1..=10000).contains(&mc) {
                return Err(AppError::Validation(
                    "Max connections must be between 1 and 10000".to_owned(),
                ));
            }
        }
        if let Some(it) = req.init_timeout {
            if !(0..=3600).contains(&it) {
                return Err(AppError::Validation(
                    "Init timeout must be between 0 and 3600".to_owned(),
                ));
            }
        }
        if let Some(rt) = req.retry_timeout {
            if !(0..=3600).contains(&rt) {
                return Err(AppError::Validation(
                    "Retry timeout must be between 0 and 3600".to_owned(),
                ));
            }
        }
    }

    // Verify ownership
    let lb_with = get_load_balancer(db, lb_id, account_id).await?;

    let backend = sqlx::query_as::<_, LbBackend>(
        r#"UPDATE lb_backends SET
            address = COALESCE($3, address),
            weight = COALESCE($4, weight),
            max_connections = COALESCE($5, max_connections),
            init_timeout = COALESCE($6, init_timeout),
            retry_timeout = COALESCE($7, retry_timeout),
            enabled = COALESCE($8, enabled),
            label = COALESCE($9, label),
            updated_at = NOW()
           WHERE id = $1 AND lb_id = $2
           RETURNING *"#,
    )
    .bind(backend_id)
    .bind(lb_id)
    .bind(&req.address)
    .bind(req.weight)
    .bind(req.max_connections)
    .bind(req.init_timeout)
    .bind(req.retry_timeout)
    .bind(req.enabled)
    .bind(&req.label)
    .fetch_optional(db)
    .await?
    .ok_or(AppError::NotFound)?;

    // Regenerate Nginx config
    let backends = sqlx::query_as::<_, LbBackend>(
        "SELECT * FROM lb_backends WHERE lb_id = $1 ORDER BY created_at",
    )
    .bind(lb_id)
    .fetch_all(db)
    .await?;

    // Switching off the last backend parks the upstream (it used to keep
    // the old server list).
    let _ = sync_live(db, &lb_with.lb, &backends, domain_name, paths, None).await;

    Ok(backend)
}

/// Remove a backend from a load balancer.
pub async fn remove_backend(
    db: &PgPool,
    backend_id: Uuid,
    lb_id: Uuid,
    account_id: Uuid,
    domain_name: &str,
    paths: &PathsConfig,
) -> Result<(), AppError> {
    // Verify ownership
    let lb_with = get_load_balancer(db, lb_id, account_id).await?;

    let result = sqlx::query("DELETE FROM lb_backends WHERE id = $1 AND lb_id = $2")
        .bind(backend_id)
        .bind(lb_id)
        .execute(db)
        .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }

    // Regenerate Nginx config without the removed backend
    let backends = sqlx::query_as::<_, LbBackend>(
        "SELECT * FROM lb_backends WHERE lb_id = $1 ORDER BY created_at",
    )
    .bind(lb_id)
    .fetch_all(db)
    .await?;

    // No backend left: the upstream is parked, never removed while the
    // site proxies to it.
    let _ = sync_live(db, &lb_with.lb, &backends, domain_name, paths, None).await;

    Ok(())
}

/// Run a health check on all backends of a load balancer.
pub async fn check_health(
    db: &PgPool,
    lb_id: Uuid,
    account_id: Uuid,
) -> Result<Vec<LbBackend>, AppError> {
    let lb_with = get_load_balancer(db, lb_id, account_id).await?;
    let owner_is_admin = account_is_admin(db, account_id).await;
    let timeout_secs = lb_with.lb.health_check_timeout.unwrap_or(5).clamp(1, 120) as u64;
    // A hosting account's balancer: host names connect only to public
    // addresses (the connection goes only to addresses that pass the
    // check). No redirects either way: a redirect is not checked.
    let client = if owner_is_admin {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| AppError::Internal(format!("Failed to create HTTP client: {e}")))?
    } else {
        crate::services::net_guard::public_only_probe_client(std::time::Duration::from_secs(timeout_secs)).map_err(AppError::Internal)?
    };

    let health_url = lb_with.lb.health_check_url.as_deref().unwrap_or("/health");

    let mut results = Vec::new();
    for backend in &lb_with.backends {
        if !backend.enabled {
            results.push(backend.clone());
            continue;
        }

        let url = format!("http://{}{}", connect_address(&backend.address), health_url);
        // The name is resolved here too: a host name may point at a
        // link-local or metadata address even though its spelling passed.
        let resolves_to_forbidden = match tokio::net::lookup_host(backend.address.as_str()).await {
            Ok(mut addrs) => addrs.any(|a| backend_ip_forbidden(a.ip())),
            Err(_) => false,
        };
        // A customer's backend is probed only when the customer policy
        // allows it now (the panel's own probe must not become a port scan
        // of loopback or the private network).
        let customer_refused = !owner_is_admin
            && !matches!(customer_backend_refusal(db, account_id, &backend.address).await, Ok(None));
        let probe = if validate_backend_address(&backend.address).is_err() || resolves_to_forbidden || customer_refused {
            None
        } else {
            Some(client.get(&url).send().await)
        };
        let (status, error_msg) = match probe {
            None => (
                "unhealthy".to_owned(),
                Some("address not allowed (internal, link-local or cloud metadata)".to_owned()),
            ),
            Some(Ok(resp)) if resp.status().is_success() => ("healthy".to_owned(), None),
            Some(Ok(resp)) => (
                "unhealthy".to_owned(),
                Some(format!("HTTP {}", resp.status())),
            ),
            Some(Err(e)) => ("unhealthy".to_owned(), Some(e.to_string())),
        };

        let updated = sqlx::query_as::<_, LbBackend>(
            r#"UPDATE lb_backends SET
                health_status = $2,
                last_health_check = NOW(),
                last_health_error = $3,
                updated_at = NOW()
               WHERE id = $1
               RETURNING *"#,
        )
        .bind(backend.id)
        .bind(&status)
        .bind(&error_msg)
        .fetch_one(db)
        .await?;

        results.push(updated);
    }

    Ok(results)
}

/// Remove the upstream files of a domain's balancers (domain deletion). Call
/// it AFTER the domain's server block is gone (nothing references them
/// then); the caller reloads Nginx once.
pub async fn remove_all_for_domain(
    db: &PgPool,
    domain_id: Uuid,
    domain_name: &str,
    paths: &PathsConfig,
) -> Result<(), AppError> {
    // Every balancer the domain ever had, deleted ones too (no upstream
    // file outlives the domain); removing a missing file is a no-op.
    let lbs = sqlx::query_as::<_, LoadBalancer>("SELECT * FROM load_balancers WHERE domain_id = $1")
        .bind(domain_id)
        .fetch_all(db)
        .await?;

    let _ = (paths, domain_name);
    // Only this domain's balancers (selected by domain id) and their own
    // id-named files, in one tested transaction.
    let names: Vec<String> = lbs.iter().map(|lb| lb_upstream_name(lb.id)).collect();
    if names.is_empty() {
        return Ok(());
    }
    let touched: Vec<String> = names.iter().map(|n| nginx::upstream_block_path(n)).collect();
    nginx::config_txn(&touched, || async {
        for n in &names {
            nginx::remove_upstream_block(n).await?;
        }
        Ok(())
    })
    .await?;
    sqlx::query("UPDATE load_balancers SET status = 'deleted', updated_at = NOW() WHERE domain_id = $1")
        .bind(domain_id)
        .execute(db)
        .await?;
    sqlx::query(
        "UPDATE lb_backends SET enabled = FALSE, updated_at = NOW() \
          WHERE lb_id IN (SELECT id FROM load_balancers WHERE domain_id = $1)",
    )
    .bind(domain_id)
    .execute(db)
    .await?;
    Ok(())
}

// ── Nginx Config Generation ──────────────────────────────────────────

/// The Nginx upstream name of a balancer: from its id, immutable and unique.
/// A name made of the domain and the balancer's name is not unique
/// (`a.b_c`/`a_b.c` with balancer `x`); each balancer has its own
/// upstream file.
pub(crate) fn lb_upstream_name(lb_id: Uuid) -> String {
    format!("amira_lb_{}", lb_id.simple())
}

/// The name releases before the fix used (only to move old files away).
pub(crate) fn legacy_upstream_name(domain: &str, lb_name: &str) -> String {
    format!("{}_{lb_name}", domain.replace('.', "_"))
}

/// One-time move to [`lb_upstream_name`] (at every start; idempotent): each
/// live balancer's site is moved to its id-named upstream in a tested
/// transaction, then a legacy upstream file is removed only when no site
/// proxies to it any more (a colliding legacy file may serve two sites).
/// Balancers written before `connect_address` keep a
/// `localhost:<port>` upstream line (Nginx resolves it to ::1 too). Once,
/// at start: every live balancer (an administrator's too) with such a
/// backend gets its upstream written again ([`normalise_upstream`]); the pass
/// counts as done only when every one worked (else it runs at the next start).
pub async fn resync_localhost_backends_once(db: &PgPool, paths: &PathsConfig) {
    const FLAG: &str = "lb_localhost_resync_v1";
    if sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM panel_settings WHERE key = $1)").bind(FLAG).fetch_one(db).await.unwrap_or(true) {
        return;
    }
    let lbs = sqlx::query_as::<_, LoadBalancer>(
        "SELECT * FROM load_balancers l WHERE l.status <> 'deleted' AND EXISTS \
           (SELECT 1 FROM lb_backends b WHERE b.lb_id = l.id AND b.enabled AND lower(split_part(b.address, ':', 1)) IN ('localhost', 'localhost.'))",
    )
    .fetch_all(db)
    .await;
    let Ok(lbs) = lbs else { return };
    let mut all_ok = true;
    for lb in &lbs {
        let Ok(domain) = crate::services::domains::get_domain(db, lb.domain_id).await else {
            all_ok = false;
            continue;
        };
        // A failed query is "not done", never an empty list.
        let backends = match sqlx::query_as::<_, LbBackend>("SELECT * FROM lb_backends WHERE lb_id = $1 ORDER BY created_at")
            .bind(lb.id)
            .fetch_all(db)
            .await
        {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(error = %e, lb = %lb.id, "the backends of a load balancer could not be read (retried at the next start)");
                all_ok = false;
                continue;
            }
        };
        if let Err(e) = normalise_upstream(lb, &backends, &domain.domain, paths).await {
            tracing::warn!(error = %e, lb = %lb.id, "a load balancer with a localhost backend was not rewritten (retried at the next start)");
            all_ok = false;
        }
    }
    if all_ok {
        let _ = sqlx::query("INSERT INTO panel_settings (key, value, category, updated_at) VALUES ($1, 'done', 'migrations', NOW()) ON CONFLICT (key) DO NOTHING")
            .bind(FLAG)
            .execute(db)
            .await;
        if !lbs.is_empty() {
            tracing::info!(balancers = lbs.len(), "load balancers with a localhost backend now send it to 127.0.0.1 only");
        }
    }
}

/// The localhost re-sync of one balancer: only its
/// upstream's addresses change, and only while it serves the site now —
/// which backend serves the site is never changed. Nginx: the site proxies to
/// this balancer's upstream → the upstream block is written again (tested,
/// put back when Nginx refuses or does not reload); else nothing. MiraServe:
/// the balancer's record exists → written again with 127.0.0.1 and activated
/// (the site's own record is not touched); else nothing. A parked or
/// switched-off balancer has no addresses to change.
async fn normalise_upstream(lb: &LoadBalancer, backends: &[LbBackend], domain: &str, paths: &PathsConfig) -> Result<(), AppError> {
    if live_state(lb, backends) != LbState::Serve {
        return Ok(());
    }
    let servers = upstream_servers(backends);
    if servers.is_empty() {
        return Ok(());
    }
    let upstream = lb_upstream_name(lb.id);
    let algorithm = strategy_to_nginx(&lb.strategy).unwrap_or("round_robin");
    if crate::services::webserver::is_miraserve() {
        if !crate::services::webserver::miraserve::lb_exists(&upstream).await {
            return Ok(());
        }
        crate::services::webserver::miraserve::write_lb_for(domain, &upstream, &servers, algorithm).await?;
        return nginx::reload_nginx().await;
    }
    if nginx::site_proxy_target(paths, domain).await.as_deref() != Some(upstream.as_str()) {
        return Ok(());
    }
    let touched = vec![nginx::upstream_block_path(&upstream)];
    nginx::config_txn_activated(&touched, || nginx::write_upstream_block(&upstream, &servers, algorithm)).await
}

pub async fn migrate_upstream_names(db: &PgPool, paths: &PathsConfig) {
    let lbs = sqlx::query_as::<_, LoadBalancer>("SELECT * FROM load_balancers WHERE status <> 'deleted'")
        .fetch_all(db)
        .await
        .unwrap_or_default();
    let mut legacy = std::collections::BTreeSet::new();
    for lb in &lbs {
        let Ok(domain) = crate::services::domains::get_domain(db, lb.domain_id).await else { continue };
        let old = legacy_upstream_name(&domain.domain, &lb.name);
        legacy.insert(old.clone());
        let on_old = nginx::site_proxy_target(paths, &domain.domain).await.as_deref() == Some(old.as_str());
        if !on_old && nginx::upstream_block_exists(&lb_upstream_name(lb.id)).await {
            continue;
        }
        let backends = sqlx::query_as::<_, LbBackend>("SELECT * FROM lb_backends WHERE lb_id = $1 ORDER BY created_at")
            .bind(lb.id)
            .fetch_all(db)
            .await
            .unwrap_or_default();
        if let Err(e) = sync_live(db, lb, &backends, &domain.domain, paths, Some(old)).await {
            tracing::warn!(error = %e, lb = %lb.id, "load balancer upstream not moved to its new name (retried at the next start)");
        }
    }
    // Legacy files no site uses any more.
    let domains: Vec<String> = sqlx::query_scalar("SELECT domain FROM domains").fetch_all(db).await.unwrap_or_default();
    let mut used = std::collections::BTreeSet::new();
    for d in &domains {
        if let Some(t) = nginx::site_proxy_target(paths, d).await {
            used.insert(t);
        }
    }
    for old in legacy.into_iter().filter(|n| !used.contains(n)) {
        if !nginx::upstream_block_exists(&old).await {
            continue;
        }
        let path = nginx::upstream_block_path(&old);
        if let Err(e) = nginx::config_txn(&[path], || nginx::remove_upstream_block(&old)).await {
            tracing::warn!(error = %e, upstream = %old, "legacy load balancer upstream not removed");
        }
    }
}

/// Map strategy name to Nginx upstream directive.
fn strategy_to_nginx(strategy: &str) -> Option<&'static str> {
    match strategy {
        "leastconn" => Some("least_conn"),
        "iphash" => Some("ip_hash"),
        "roundrobin" => None, // round-robin is Nginx default — no directive needed
        _ => None,
    }
}

/// What a balancer's Nginx configuration should be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LbState {
    /// Proxy the site to the upstream of the enabled backends.
    Serve,
    /// Switched off or no enabled backend: the upstream is parked (the site
    /// answers 502); never removed while the site proxies to it.
    Park,
    /// The balancer is deleted: the site becomes a website at its document
    /// root again, then the upstream file goes.
    Remove,
}

/// The state for a balancer that is not being deleted.
fn live_state(lb: &LoadBalancer, backends: &[LbBackend]) -> LbState {
    if lb.enabled && backends.iter().any(|b| b.enabled) { LbState::Serve } else { LbState::Park }
}

/// The address the web server and the probes connect to for a stored
/// backend: `localhost` (any case, with or without its trailing dot) is
/// `127.0.0.1` (Nginx resolves `localhost` to 127.0.0.1 AND ::1
/// where /etc/hosts says so; the port checks are for 127.0.0.1). Pure.
#[must_use]
pub fn connect_address(addr: &str) -> String {
    match addr.rsplit_once(':') {
        Some((host, port)) if host.trim_end_matches('.').eq_ignore_ascii_case("localhost") => format!("127.0.0.1:{port}"),
        _ => addr.to_owned(),
    }
}

/// `upstream` server lines for the enabled backends that pass the checks.
fn upstream_servers(backends: &[LbBackend]) -> Vec<(String, u16, Option<u32>)> {
    let mut out = Vec::new();
    for b in backends.iter().filter(|b| b.enabled) {
        // Stored rows predate some checks: skip any that fail them now.
        if validate_backend_address(&b.address).is_err() {
            tracing::warn!(address = %b.address, "skipping a load balancer backend that is not allowed");
            continue;
        }
        // write_upstream_block renders "{host}:{port}": the host alone goes
        // here (it used to be host:port, so every upstream line read
        // `server host:port:port;` and nginx -t rejected it).
        if let Some((host, Ok(port))) = connect_address(&b.address).rsplit_once(':').map(|(h, p)| (h.to_owned(), p.parse::<u16>())) {
            let weight = (b.weight > 1).then(|| b.weight as u32);
            out.push((host.to_owned(), port, weight));
        }
    }
    out
}

/// The domain as a plain website: (system user, PHP version, document root).
async fn website_of(db: &PgPool, domain_id: Uuid) -> Option<(String, String, String)> {
    let row: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT a.system_username, d.php_version, d.document_root FROM domains d \
           JOIN accounts a ON a.id = d.account_id WHERE d.id = $1",
    )
    .bind(domain_id)
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    match row? {
        (Some(user), Some(php), Some(root)) if !user.is_empty() && !root.is_empty() => Some((user, php, root)),
        _ => None,
    }
}

/// Bring a balancer's Nginx files to `state`, as one transaction: the
/// upstream file, the site's server block and (after a rename) the old
/// upstream file are written together, `nginx -t` is run and on failure all
/// of them are put back ([`nginx::config_txn`]). Nothing is ever left
/// referencing a removed upstream: a site's `proxy_pass` to a missing
/// upstream made the configuration invalid for the whole server.
async fn sync_nginx(
    db: &PgPool,
    lb: &LoadBalancer,
    backends: &[LbBackend],
    domain: &str,
    paths: &PathsConfig,
    state: LbState,
    legacy: Option<String>,
) -> Result<(), AppError> {
    validate_domain_safe(domain)?;
    // The site written is the balancer's own domain, never another name the
    // caller passed.
    let owner: Option<String> = sqlx::query_scalar("SELECT domain FROM domains WHERE id = $1")
        .bind(lb.domain_id)
        .fetch_optional(db)
        .await?;
    if owner.as_deref() != Some(domain) {
        return Err(AppError::Forbidden);
    }
    let upstream = lb_upstream_name(lb.id);
    let old_upstream = legacy.filter(|n| *n != upstream);
    if crate::services::webserver::is_miraserve() {
        return sync_miraserve(db, lb, backends, domain, paths, state, &upstream, old_upstream.as_deref()).await;
    }
    let current = nginx::site_proxy_target(paths, domain).await;
    let on_this = |name: &str| current.as_deref() == Some(name);
    let site_on_old = old_upstream.as_deref().is_some_and(on_this);

    let servers = if state == LbState::Serve { upstream_servers(backends) } else { Vec::new() };
    let mut state = if state == LbState::Serve && servers.is_empty() { LbState::Park } else { state };
    // Deleting: the site goes back to its document root when it proxies to
    // this balancer; without the data for that, it stays parked instead.
    let website = if state == LbState::Remove && (on_this(&upstream) || site_on_old) {
        let w = website_of(db, lb.domain_id).await;
        if w.is_none() {
            tracing::warn!(domain, "load balancer removed but the site cannot be rebuilt as a website: its upstream stays parked");
            state = LbState::Park;
        }
        w
    } else {
        None
    };

    let touched = vec![
        format!("{}/{domain}.conf", paths.nginx_sites_available),
        nginx::upstream_block_path(&upstream),
    ];
    let algorithm = strategy_to_nginx(&lb.strategy).unwrap_or("round_robin");

    nginx::config_txn(&touched, || async {
        match state {
            LbState::Serve => {
                nginx::write_upstream_block(&upstream, &servers, algorithm).await?;
                nginx::create_upstream_proxy_server_block(paths, domain, &upstream).await?;
            }
            LbState::Park => {
                nginx::write_parked_upstream_block(&upstream).await?;
                // A site still on its legacy upstream name moves to the new one.
                if site_on_old {
                    nginx::create_upstream_proxy_server_block(paths, domain, &upstream).await?;
                }
            }
            LbState::Remove => {
                if let Some((user, php, root)) = &website {
                    nginx::regenerate_server_block(paths, domain, user, php, Some(root), None, None, None).await?;
                }
                nginx::remove_upstream_block(&upstream).await?;
            }
        }
        // A legacy file is removed by migrate_upstream_names once no site
        // uses it (it may be shared by a colliding site).
        Ok(())
    })
    .await
}

/// The health check MiraServe runs for a balancer (`None`: off). Nginx has
/// no active health check; there the panel probes on its own.
fn miraserve_health(lb: &LoadBalancer) -> Option<crate::services::webserver::miraserve::StoredHealth> {
    lb.health_check_enabled.then(|| {
        let url = lb.health_check_url.as_deref().unwrap_or("/");
        // A full URL or a path: MiraServe takes the path.
        let path = url.split_once("://").map_or(url, |(_, rest)| rest.find('/').map_or("/", |i| &rest[i..]));
        crate::services::webserver::miraserve::StoredHealth {
            path: if path.starts_with('/') { path.to_owned() } else { format!("/{path}") },
            interval_secs: lb.health_check_interval.and_then(|v| u32::try_from(v).ok()).unwrap_or(10).max(2),
            timeout_secs: lb.health_check_timeout.and_then(|v| u32::try_from(v).ok()),
            retries: lb.health_check_retries.and_then(|v| u32::try_from(v).ok()),
        }
    })
}

/// [`sync_nginx`] on the MiraServe variant. The balancer is a record of the
/// site (services::webserver::miraserve) that becomes the site's proxy block;
/// MiraServe checks the whole configuration before the reload, and a refused
/// one is rolled back there. Parked (switched off, no usable backend): the
/// site answers 502. Removed: the site is written again as what the
/// database says it is (its files, or an app on the domain).
#[allow(clippy::too_many_arguments)]
async fn sync_miraserve(
    db: &PgPool,
    lb: &LoadBalancer,
    backends: &[LbBackend],
    domain: &str,
    paths: &PathsConfig,
    state: LbState,
    upstream: &str,
    legacy: Option<&str>,
) -> Result<(), AppError> {
    use crate::services::webserver::{self, miraserve};
    let servers = if state == LbState::Serve { upstream_servers(backends) } else { Vec::new() };
    let state = if state == LbState::Serve && servers.is_empty() { LbState::Park } else { state };
    if let Some(old) = legacy {
        let _ = miraserve::remove_lb(old).await;
    }
    match state {
        LbState::Serve | LbState::Park => {
            let algorithm = strategy_to_nginx(&lb.strategy).unwrap_or("round_robin");
            miraserve::write_lb_for(domain, upstream, &servers, algorithm).await?;
            miraserve::set_lb_health(upstream, miraserve_health(lb)).await?;
            // The site's own record is a proxy; with a balancer record the
            // port is not used.
            let port = servers.first().map_or(miraserve::PARKED_PORT, |(_, p, _)| *p);
            nginx::create_proxy_server_block(paths, domain, port, None, None).await?;
            nginx::reload_nginx().await?;
            webserver::ensure_site_served(domain)
        }
        LbState::Remove => {
            miraserve::remove_lb(upstream).await?;
            let others: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM load_balancers WHERE domain_id = $1 AND id <> $2 AND status != 'deleted'",
            )
            .bind(lb.domain_id)
            .bind(lb.id)
            .fetch_one(db)
            .await
            .unwrap_or(0);
            if others == 0 {
                webserver::record_site_kind(domain, None).await;
                match webserver::switch::restore_site(paths, db, domain).await {
                    Ok(kind) => tracing::info!(domain, kind, "site written again after its load balancer was deleted"),
                    Err(e) => tracing::warn!(domain, error = %e, "the site could not be written again after its load balancer was deleted"),
                }
            }
            nginx::reload_nginx().await
        }
    }
}

/// Write the web server configuration of every load balancer again (after a
/// switch to the other web server). Returns `(domain, error)` for the ones
/// that could not be applied.
pub async fn reapply_all(db: &PgPool, paths: &PathsConfig) -> Vec<(String, String)> {
    let lbs = sqlx::query_as::<_, LoadBalancer>("SELECT * FROM load_balancers WHERE status <> 'deleted'")
        .fetch_all(db)
        .await
        .unwrap_or_default();
    let mut failed = Vec::new();
    for lb in &lbs {
        let Ok(domain) = crate::services::domains::get_domain(db, lb.domain_id).await else { continue };
        let backends = sqlx::query_as::<_, LbBackend>("SELECT * FROM lb_backends WHERE lb_id = $1 ORDER BY created_at")
            .bind(lb.id)
            .fetch_all(db)
            .await
            .unwrap_or_default();
        if let Err(e) = sync_live(db, lb, &backends, &domain.domain, paths, None).await {
            failed.push((domain.domain.clone(), e.to_string()));
        }
    }
    failed
}

/// [`sync_nginx`] for a live balancer, recording the outcome in its status.
async fn sync_live(
    db: &PgPool,
    lb: &LoadBalancer,
    backends: &[LbBackend],
    domain: &str,
    paths: &PathsConfig,
    legacy: Option<String>,
) -> Result<(), AppError> {
    let result = sync_nginx(db, lb, backends, domain, paths, live_state(lb, backends), legacy).await;
    let status = if result.is_ok() { "active" } else { "error" };
    if let Err(e) = &result {
        tracing::warn!(error = %e, lb = %lb.id, "load balancer Nginx config not applied (the previous config was kept)");
    }
    if lb.status != status {
        let _ = sqlx::query("UPDATE load_balancers SET status = $2 WHERE id = $1 AND status <> 'deleted'")
            .bind(lb.id)
            .bind(status)
            .execute(db)
            .await;
    }
    result
}

#[cfg(test)]
mod backend_address_tests {
    use super::*;

    /// A `localhost` backend is written and probed as 127.0.0.1,
    /// never resolved (to ::1 as well) by the web server.
    #[test]
    fn localhost_backends_connect_to_127_0_0_1() {
        for a in ["localhost:3000", "LOCALHOST:3000", "localhost.:3000", "LocalHost.:3000"] {
            assert_eq!(connect_address(a), "127.0.0.1:3000", "{a}");
        }
        for a in ["127.0.0.1:3000", "app.example.com:443", "203.0.113.5:80", "mylocalhost.com:80"] {
            assert_eq!(connect_address(a), a);
        }
        assert_eq!(upstream_servers(&[backend("localhost:3000", true, 1)]), vec![("127.0.0.1".to_owned(), 3000, None)]);
    }

    fn lb(enabled: bool) -> LoadBalancer {
        LoadBalancer {
            id: Uuid::nil(),
            account_id: Uuid::nil(),
            domain_id: Uuid::nil(),
            name: "lb1".into(),
            strategy: "roundrobin".into(),
            context_path: "/".into(),
            enabled,
            health_check_enabled: false,
            health_check_url: None,
            health_check_interval: None,
            health_check_timeout: None,
            health_check_retries: None,
            sticky_sessions: false,
            status: "active".into(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    fn backend(address: &str, enabled: bool, weight: i32) -> LbBackend {
        LbBackend {
            id: Uuid::nil(),
            lb_id: Uuid::nil(),
            address: address.into(),
            weight,
            max_connections: 100,
            init_timeout: 0,
            retry_timeout: 0,
            enabled,
            health_status: "unknown".into(),
            last_health_check: None,
            last_health_error: None,
            label: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    /// A balancer switched off or without an enabled backend
    /// is parked (its upstream answers 502), never removed while the site
    /// proxies to it; backends that fail the checks never reach the file.
    #[test]
    fn balancer_without_backends_is_parked() {
        let on = vec![backend("127.0.0.1:3000", true, 1), backend("10.0.0.5:8080", true, 3)];
        assert_eq!(live_state(&lb(true), &on), LbState::Serve);
        assert_eq!(live_state(&lb(false), &on), LbState::Park);
        assert_eq!(live_state(&lb(true), &[backend("127.0.0.1:3000", false, 1)]), LbState::Park);
        assert_eq!(live_state(&lb(true), &[]), LbState::Park);
        let servers = upstream_servers(&on);
        assert_eq!(servers, vec![("127.0.0.1".to_owned(), 3000, None), ("10.0.0.5".to_owned(), 8080, Some(3))]);
        // A stored metadata backend is skipped (its balancer is then parked).
        assert!(upstream_servers(&[backend("169.254.169.254:80", true, 1)]).is_empty());
    }

    /// Upstream names come from the balancer id, so two domains
    /// whose sanitised names collide never share an upstream file.
    #[test]
    fn upstream_names_cannot_collide() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        assert_ne!(lb_upstream_name(a), lb_upstream_name(b));
        assert_eq!(legacy_upstream_name("a.b_c", "x"), legacy_upstream_name("a_b.c", "x"));
        let n = lb_upstream_name(a);
        assert!(n.starts_with("amira_lb_") && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    }

    /// Only "/" (the whole domain) is accepted.
    #[test]
    fn context_path_is_the_whole_domain() {
        assert!(validate_context_path("/").is_ok());
        assert!(validate_context_path("/lb/").is_err());
        assert!(validate_context_path("/api").is_err());
    }

    #[test]
    fn normal_backends_are_accepted() {
        for addr in ["10.0.0.1:8080", "127.0.0.1:3000", "app.example.com:80", "192.168.1.5:443"] {
            assert!(validate_backend_address(addr).is_ok(), "{addr}");
        }
    }

    #[test]
    fn metadata_and_link_local_backends_are_refused() {
        for addr in [
            "169.254.169.254:80",
            "169.254.1.1:8080",
            "100.100.100.200:80",
            "0.0.0.0:80",
            "metadata.google.internal:80",
            "METADATA:80",
            "instance-data.ec2.internal.:80",
            // Numeric spellings getaddrinfo/inet_aton read as 169.254.169.254.
            "2852039166:80",
            "0xa9fea9fe:80",
            "0251.0376.0251.0376:80",
            "169.254.43518:80",
        ] {
            assert!(validate_backend_address(addr).is_err(), "{addr} must be refused");
        }
    }

    #[test]
    fn ipv6_link_local_and_mapped_metadata_are_forbidden() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert!(backend_ip_forbidden(ip("fe80::1")));
        assert!(backend_ip_forbidden(ip("fd00:ec2::254")));
        assert!(backend_ip_forbidden(ip("::ffff:169.254.169.254")));
        assert!(!backend_ip_forbidden(ip("2001:db8::1")));
        assert!(!backend_ip_forbidden(ip("10.1.2.3")));
    }
}

#[cfg(test)]
mod upstream_tests {
    use super::*;

    /// Only the caller's own role (an API
    /// key's effective role) exempts a backend, not the balancer's account.
    #[tokio::test]
    async fn only_an_admin_caller_skips_the_backend_policy() {
        let db = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(300))
            .connect_lazy("postgres://nobody@%2Fnonexistent-socket-dir:1/none")
            .unwrap();
        let admin_account = Uuid::nil();
        assert!(authorize_backend_address(&db, admin_account, "10.0.0.5:80", false).await.is_err(), "a limited key of the admin's account");
        assert!(authorize_backend_address(&db, admin_account, "10.0.0.5:80", true).await.is_ok());
        let src = include_str!("load_balancer.rs");
        let f = &src[src.find("pub async fn authorize_backend_address").unwrap()..];
        assert!(!f[..f.find("\n}\n").unwrap()].contains("account_is_admin"));
    }

    fn backend(address: &str, weight: i32) -> LbBackend {
        LbBackend {
            id: Uuid::nil(),
            lb_id: Uuid::nil(),
            address: address.to_owned(),
            weight,
            max_connections: 0,
            init_timeout: 0,
            retry_timeout: 0,
            enabled: true,
            health_status: "unknown".to_owned(),
            last_health_check: None,
            last_health_error: None,
            label: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    /// The first VM switch to Nginx with a load balancer: Nginx refused
    /// `server 127.0.0.1:18081:18081;` ("invalid port in upstream").
    #[test]
    fn a_backend_is_written_with_its_port_once() {
        // (A bracketed IPv6 address is not a backend main's checks accept
        // — validate_backend_address — so a stored one is skipped.)
        let list = upstream_servers(&[backend("127.0.0.1:18081", 1), backend("app.internal:8080", 3), backend("[2001:db8::5]:9000", 1)]);
        assert_eq!(list, vec![("127.0.0.1".to_owned(), 18081, None), ("app.internal".to_owned(), 8080, Some(3))]);
        let text = nginx::render_upstream_block("example_com_main", &list, "least_conn");
        assert_eq!(
            text,
            "# Managed by Amira Solo\nupstream example_com_main {\n    least_conn;\n    server 127.0.0.1:18081;\n    server app.internal:8080 weight=3;\n}\n"
        );
        // An address without a port is left out, not written half.
        assert!(upstream_servers(&[backend("127.0.0.1", 1)]).is_empty());
    }
}
