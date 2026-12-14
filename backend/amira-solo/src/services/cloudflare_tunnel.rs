//! Cloudflare Tunnel: serve the panel, webmail and sites through an outbound
//! `cloudflared` connection — for servers at home or behind NAT (no public
//! IP needed) and to hide any server's origin address. Port of amira-api's
//! services::cloudflare_tunnel for Amira Solo (nginx instead of
//! OpenLiteSpeed, one global Cloudflare token, background upkeep in
//! `tasks::cloudflare_task`).
//!
//! # Moving parts
//!
//! - **The tunnel** is remotely managed (`config_src: cloudflare`): created
//!   with the server's Cloudflare token, its ingress rules live in Cloudflare
//!   and cloudflared fetches them. One tunnel per server ([`TunnelRow`]).
//! - **cloudflared** runs as the systemd unit `amira-cloudflared` with the
//!   tunnel token in a root-only environment file. Everything that needs
//!   root goes through the helper (installer/cloudflare-helper.sh, exact
//!   sudo rules in installer/solo/lib/sudoers.sh): `install` (pinned .deb,
//!   sha256-checked), `set-token` (token on stdin), `restart`, `remove`,
//!   `firewall web|panel close|open` (tunnel-only mode) and `real-ip`.
//! - **Routes** ([`RouteRow`]): for each hostname the panel adds an ingress
//!   rule and a proxied CNAME `<tunnel-id>.cfargotunnel.com`. DNS follows the
//!   same never-overwrite rule as the Cloudflare DNS sync: an identical CNAME
//!   is adopted, a free name gets a new CNAME, A/AAAA records that point at
//!   THIS server are replaced only with the admin's explicit consent (and put
//!   back when the route is removed), anything else is left unchanged and
//!   reported. Ingress rules the panel does not manage are kept.
//!
//! # Origins
//!
//! cloudflared reaches nginx on loopback exactly the way a visitor would:
//! `https://127.0.0.1:443` with the hostname as SNI (`originServerName`) for
//! sites with a certificate and for the panel and webmail (nginx serves the
//! panel vhost `amira-solo-panel.conf` and Roundcube's `webmail.conf` on 443
//! by name), `http://127.0.0.1:80` for sites without one. TLS verification
//! is off on these loopback hops (`noTLSVerify`): nothing can intercept
//! 127.0.0.1, and a host that still has the installer's self-signed
//! certificate keeps working. Let's Encrypt HTTP-01 keeps working through the
//! tunnel: Cloudflare forwards `/.well-known/acme-challenge/` like any other
//! path and nginx serves it on 443 (panel vhost include) as on 80.
//!
//! The code editor (code-server) cannot go through a tunnel: every session
//! gets its own nginx listener on a public port 11000-11999 (internal port +
//! 1000, services::terminal), and Cloudflare Tunnel publishes hostnames on
//! 443 only. Web terminals (ttyd) are locations inside the panel vhost and
//! work through the tunnel with the panel host.
//!
//! # Tunnel-only mode
//!
//! Closes public 80/443 in ufw (optionally the panel's fallback port 3080 and
//! the code-server range 11000-11999 too) once sites are routed; SSH, mail
//! and DNS ports are never touched. On Solo the panel itself is served on
//! 443, so the panel host must be routed first. Reversible.

use std::collections::HashSet;
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::error::AppError;
use crate::services::cloudflare_zt::{self as zt, AdminToken, CfError, Feature};
use crate::services::real_ip;

/// Root-owned copy of installer/cloudflare-helper.sh.
pub const HELPER: &str = "/usr/local/lib/amira-solo/cloudflare-helper.sh";
/// The cloudflared release the helper installs (installer/cloudflare-helper.sh).
pub const PINNED_VERSION: &str = "2026.10.0";
/// systemd unit the helper writes.
pub const SERVICE: &str = "amira-cloudflared";
/// cloudflared's metrics/readiness listener (`--metrics`).
pub const METRICS_ADDR: &str = "127.0.0.1:20241";
const CLOUDFLARED_BIN: &str = "/usr/bin/cloudflared";
/// Ports nginx answers on (sites, the panel vhost and webmail).
const WEB_HTTP: &str = "http://127.0.0.1:80";
const WEB_HTTPS: &str = "https://127.0.0.1:443";

/// Config changes (ingress + DNS) one at a time.
static CHANGE_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct TunnelRow {
    pub id: Uuid,
    pub cf_account_id: String,
    pub tunnel_id: String,
    pub tunnel_name: String,
    pub created_by_panel: bool,
    pub tunnel_only: bool,
    pub tunnel_only_panel: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A record the admin agreed to replace with the tunnel CNAME.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplacedRecord {
    #[serde(rename = "type")]
    pub record_type: String,
    pub content: String,
    pub proxied: bool,
    #[serde(default = "one")]
    pub ttl: i64,
}

const fn one() -> i64 {
    1
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct RouteRow {
    pub id: Uuid,
    pub hostname: String,
    pub kind: String,
    pub domain_id: Option<Uuid>,
    pub service: String,
    pub origin_server_name: Option<String>,
    pub no_tls_verify: bool,
    pub zone_id: Option<String>,
    pub zone_name: Option<String>,
    pub dns_record_id: Option<String>,
    pub dns_created: bool,
    pub replaced_records: sqlx::types::Json<Vec<ReplacedRecord>>,
    pub status: String,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub async fn tunnel_row(db: &PgPool) -> Result<Option<TunnelRow>, AppError> {
    Ok(sqlx::query_as::<_, TunnelRow>(
        "SELECT id, cf_account_id, tunnel_id, tunnel_name, created_by_panel, tunnel_only, tunnel_only_panel, created_at, updated_at \
         FROM cf_tunnels LIMIT 1",
    )
    .fetch_optional(db)
    .await?)
}

pub async fn route_rows(db: &PgPool) -> Result<Vec<RouteRow>, AppError> {
    Ok(
        sqlx::query_as::<_, RouteRow>("SELECT * FROM cf_tunnel_routes ORDER BY kind, hostname")
            .fetch_all(db)
            .await?,
    )
}

async fn require_tunnel(db: &PgPool) -> Result<TunnelRow, AppError> {
    tunnel_row(db).await?.ok_or_else(|| {
        AppError::Validation("No Cloudflare Tunnel is set up on this server yet.".to_owned())
    })
}

// ---------------------------------------------------------------------------
// The root helper and local state
// ---------------------------------------------------------------------------

/// Run the helper through its sudo rule. `stdin` is written and closed
/// (secrets never go on the command line).
pub async fn helper(
    args: &[&str],
    stdin: Option<&str>,
    timeout: Duration,
) -> Result<String, AppError> {
    let mut cmd = crate::sudo::Sudo::new();
    cmd.arg("-n").arg(HELPER).args(args);
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| zt::unavailable(format!("could not run {HELPER} {}: {e}", args.join(" "))))?;
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(input.as_bytes()).await.map_err(|e| {
            zt::unavailable(format!(
                "{HELPER} {}: writing its input failed: {e}",
                args.join(" ")
            ))
        })?;
        drop(pipe);
    }
    let out = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| {
            zt::unavailable(format!(
                "{HELPER} {} did not finish within {}s",
                args.join(" "),
                timeout.as_secs()
            ))
        })?
        .map_err(|e| zt::unavailable(format!("{HELPER} {}: {e}", args.join(" "))))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if out.status.success() {
        return Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let reason = stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("no error output")
        .trim()
        .trim_start_matches("[cloudflare-helper] ")
        .to_owned();
    Err(AppError::Validation(format!(
        "The server could not {} — {reason}",
        describe(args)
    )))
}

fn describe(args: &[&str]) -> String {
    match args {
        ["install", ..] => format!("install cloudflared {PINNED_VERSION}"),
        ["set-token"] => "store the tunnel token and start cloudflared".to_owned(),
        ["restart"] => "restart cloudflared".to_owned(),
        ["remove"] => "stop and remove the cloudflared service".to_owned(),
        ["firewall", what, action] => format!("{action} the {what} ports in the firewall"),
        ["real-ip"] => "update nginx's trusted proxy list".to_owned(),
        other => other.join(" "),
    }
}

/// cloudflared on this server.
#[derive(Debug, Clone, Serialize)]
pub struct CloudflaredState {
    pub installed: bool,
    pub version: Option<String>,
    pub pinned_version: &'static str,
    pub service_active: bool,
}

/// `cloudflared version 2026.10.0 (built 2026-10-05-1743 UTC)` → `2026.10.0`.
#[must_use]
pub fn parse_version(out: &str) -> Option<String> {
    let mut words = out.split_whitespace();
    while let Some(w) = words.next() {
        if w == "version" {
            return words.next().map(str::to_owned);
        }
    }
    None
}

pub async fn cloudflared_state() -> CloudflaredState {
    let installed = tokio::fs::metadata(CLOUDFLARED_BIN).await.is_ok();
    let version = if installed {
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::process::Command::new(CLOUDFLARED_BIN)
                .arg("--version")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(|o| parse_version(&String::from_utf8_lossy(&o.stdout)))
    } else {
        None
    };
    let service_active = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new("systemctl")
            .args(["is-active", "--quiet", SERVICE])
            .kill_on_drop(true)
            .status(),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .is_some_and(|s| s.success());
    CloudflaredState {
        installed,
        version,
        pinned_version: PINNED_VERSION,
        service_active,
    }
}

/// cloudflared's `/ready`: `(ready, connections)`; `(None, None)` when it
/// does not answer.
pub async fn local_ready(http: &reqwest::Client) -> (Option<bool>, Option<u32>) {
    #[derive(Deserialize)]
    struct Ready {
        #[serde(rename = "readyConnections", default)]
        ready_connections: u32,
    }
    let Ok(resp) = http
        .get(format!("http://{METRICS_ADDR}/ready"))
        .timeout(Duration::from_secs(3))
        .send()
        .await
    else {
        return (None, None);
    };
    let ok = resp.status().is_success();
    let conns = resp.json::<Ready>().await.ok().map(|r| r.ready_connections);
    (Some(ok && conns.unwrap_or(0) > 0), conns)
}

// ---------------------------------------------------------------------------
// Cloudflare API: tunnels
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CfTunnelConn {
    #[serde(default)]
    pub colo_name: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_version: Option<String>,
    #[serde(default)]
    pub opened_at: Option<String>,
    #[serde(default)]
    pub origin_ip: Option<String>,
    #[serde(default)]
    pub is_pending_reconnect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfTunnel {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub deleted_at: Option<String>,
    #[serde(default)]
    pub connections: Vec<CfTunnelConn>,
    #[serde(default, skip_serializing)]
    pub token: Option<String>,
}

fn acc_path(account_id: &str) -> String {
    format!("/accounts/{}", urlencoding::encode(account_id))
}

pub async fn list_tunnels(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
) -> Result<Vec<CfTunnel>, CfError> {
    zt::get(
        http,
        token,
        &format!(
            "{}/cfd_tunnel?is_deleted=false&per_page=100",
            acc_path(account_id)
        ),
    )
    .await
}

pub async fn get_tunnel(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    tunnel_id: &str,
) -> Result<CfTunnel, CfError> {
    zt::get(
        http,
        token,
        &format!(
            "{}/cfd_tunnel/{}",
            acc_path(account_id),
            urlencoding::encode(tunnel_id)
        ),
    )
    .await
}

async fn create_remote_tunnel(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    name: &str,
) -> Result<CfTunnel, CfError> {
    zt::call(
        http,
        token,
        reqwest::Method::POST,
        &format!("{}/cfd_tunnel", acc_path(account_id)),
        Some(&json!({ "name": name, "config_src": "cloudflare" })),
    )
    .await
}

async fn tunnel_token(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    tunnel_id: &str,
) -> Result<String, CfError> {
    zt::get(
        http,
        token,
        &format!(
            "{}/cfd_tunnel/{}/token",
            acc_path(account_id),
            urlencoding::encode(tunnel_id)
        ),
    )
    .await
}

/// The tunnel's remote configuration (`config` object; `{}` when none yet).
pub async fn get_config(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    tunnel_id: &str,
) -> Result<Value, CfError> {
    let v: Value = zt::get(
        http,
        token,
        &format!(
            "{}/cfd_tunnel/{}/configurations",
            acc_path(account_id),
            urlencoding::encode(tunnel_id)
        ),
    )
    .await?;
    Ok(v.get("config")
        .filter(|c| c.is_object())
        .cloned()
        .unwrap_or_else(|| json!({})))
}

async fn put_config(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    tunnel_id: &str,
    config: &Value,
) -> Result<(), CfError> {
    zt::call::<Value>(
        http,
        token,
        reqwest::Method::PUT,
        &format!(
            "{}/cfd_tunnel/{}/configurations",
            acc_path(account_id),
            urlencoding::encode(tunnel_id)
        ),
        Some(&json!({ "config": config })),
    )
    .await
    .map(|_| ())
}

async fn delete_remote_tunnel(
    http: &reqwest::Client,
    token: &str,
    account_id: &str,
    tunnel_id: &str,
) -> Result<(), CfError> {
    let base = format!(
        "{}/cfd_tunnel/{}",
        acc_path(account_id),
        urlencoding::encode(tunnel_id)
    );
    // Stale connections block the delete; clearing them is harmless.
    let _ = zt::call::<Value>(
        http,
        token,
        reqwest::Method::DELETE,
        &format!("{base}/connections"),
        None,
    )
    .await;
    zt::call::<Value>(http, token, reqwest::Method::DELETE, &base, None)
        .await
        .map(|_| ())
}

/// One connector (cloudflared process) and its connections.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Connector {
    pub id: String,
    pub version: Option<String>,
    pub origin_ip: Option<String>,
    pub opened_at: Option<String>,
    pub colos: Vec<String>,
}

/// Group a tunnel's connections by connector (`client_id`).
#[must_use]
pub fn connectors(conns: &[CfTunnelConn]) -> Vec<Connector> {
    let mut out: Vec<Connector> = Vec::new();
    for c in conns.iter().filter(|c| !c.is_pending_reconnect) {
        let id = c
            .client_id
            .clone()
            .or_else(|| c.id.clone())
            .unwrap_or_else(|| "?".to_owned());
        let entry = if let Some(i) = out.iter().position(|x| x.id == id) {
            &mut out[i]
        } else {
            out.push(Connector {
                id,
                version: c.client_version.clone(),
                origin_ip: c.origin_ip.clone(),
                opened_at: c.opened_at.clone(),
                colos: Vec::new(),
            });
            out.last_mut().expect("just pushed")
        };
        if let Some(colo) = &c.colo_name {
            if !entry.colos.contains(colo) {
                entry.colos.push(colo.clone());
            }
        }
        if let (Some(a), Some(b)) = (&c.opened_at, &entry.opened_at) {
            if a < b {
                entry.opened_at = Some(a.clone());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Ingress rules
// ---------------------------------------------------------------------------

/// The ingress rule cloudflared gets for a route.
#[must_use]
pub fn rule_for(route: &RouteRow) -> Value {
    let mut rule = json!({ "hostname": route.hostname, "service": route.service });
    if route.service.starts_with("https://") {
        let mut origin = serde_json::Map::new();
        if let Some(sni) = &route.origin_server_name {
            origin.insert("originServerName".into(), json!(sni));
        }
        if route.no_tls_verify {
            origin.insert("noTLSVerify".into(), json!(true));
        }
        if !origin.is_empty() {
            rule["originRequest"] = Value::Object(origin);
        }
    }
    rule
}

/// The configuration with the panel's rules: rules for `managed` hostnames
/// (the panel's current routes plus any being removed) are replaced by
/// `rules`, which go first (exact hostnames, so they never shadow a foreign
/// wildcard); other rules are kept in order; the last rule is a catch-all —
/// the existing one when there was one, else `http_status:404`. Other config
/// keys (`warp-routing`, `originRequest`) are kept.
#[must_use]
pub fn merged_config(current: &Value, managed: &HashSet<String>, rules: Vec<Value>) -> Value {
    let mut config = if current.is_object() {
        current.clone()
    } else {
        json!({})
    };
    let existing: Vec<Value> = config
        .get("ingress")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut catch_all: Option<Value> = None;
    let mut foreign: Vec<Value> = Vec::new();
    for r in existing {
        let host = r
            .get("hostname")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase);
        match host {
            None if r.get("path").is_none() => catch_all = Some(r),
            Some(h) if managed.contains(&h) => {}
            _ => foreign.push(r),
        }
    }
    let mut ingress = rules;
    ingress.extend(foreign);
    ingress.push(catch_all.unwrap_or_else(|| json!({ "service": "http_status:404" })));
    config["ingress"] = Value::Array(ingress);
    config
}

/// Rules of a configuration the panel does not manage (for the UI).
#[must_use]
pub fn unmanaged_rules(config: &Value, managed: &HashSet<String>) -> Vec<Value> {
    config
        .get("ingress")
        .and_then(Value::as_array)
        .map(|rules| {
            rules
                .iter()
                .filter(|r| {
                    let host = r.get("hostname").and_then(Value::as_str).map(str::to_ascii_lowercase);
                    match host {
                        Some(h) => !managed.contains(&h),
                        None => r.get("path").is_some() || r.get("service").and_then(Value::as_str) != Some("http_status:404"),
                    }
                })
                .map(|r| json!({ "hostname": r.get("hostname"), "path": r.get("path"), "service": r.get("service") }))
                .collect()
        })
        .unwrap_or_default()
}

/// Which local service a custom route may point at: loopback only.
pub fn validate_custom_service(service: &str) -> Result<String, AppError> {
    let s = service.trim();
    let err = || {
        AppError::Validation(format!(
            "'{s}' is not a local service: use http://127.0.0.1:<port> or https://127.0.0.1:<port> (localhost and [::1] work too)"
        ))
    };
    let url = url::Url::parse(s).map_err(|_| err())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.port().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(err());
    }
    let loopback = match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    if !loopback || (url.path() != "/" && !url.path().is_empty()) || url.query().is_some() {
        return Err(err());
    }
    Ok(format!(
        "{}://{}:{}",
        url.scheme(),
        url.host_str().unwrap_or("127.0.0.1"),
        url.port().unwrap_or(80)
    ))
}

// ---------------------------------------------------------------------------
// DNS
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRec {
    pub id: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub proxied: bool,
    #[serde(default = "one")]
    pub ttl: i64,
}

/// What is at a hostname in Cloudflare DNS, relative to the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsState {
    Ok,
    Missing,
    PointsHere,
    /// A CNAME to a different Cloudflare Tunnel (e.g. the app still runs
    /// on the old server): moving it needs confirmation, like PointsHere.
    OtherTunnel,
    Conflict,
    NoZone,
}

/// Classify the A/AAAA/CNAME records at a name.
#[must_use]
pub fn classify_dns(records: &[DnsRec], cname_target: &str, server_ips: &[String]) -> DnsState {
    let web: Vec<&DnsRec> = records
        .iter()
        .filter(|r| matches!(r.record_type.as_str(), "A" | "AAAA" | "CNAME"))
        .collect();
    if web.is_empty() {
        return DnsState::Missing;
    }
    let norm = |s: &str| s.trim().trim_end_matches('.').to_ascii_lowercase();
    if web
        .iter()
        .all(|r| r.record_type == "CNAME" && norm(&r.content) == norm(cname_target))
    {
        return DnsState::Ok;
    }
    let here = |r: &&DnsRec| {
        matches!(r.record_type.as_str(), "A" | "AAAA")
            && server_ips.iter().any(|ip| {
                real_ip::parse_ip(ip).is_some_and(|a| real_ip::parse_ip(&r.content) == Some(a))
            })
    };
    if web.iter().all(here) {
        return DnsState::PointsHere;
    }
    if let [only] = web.as_slice() {
        if only.record_type == "CNAME" && norm(&only.content).ends_with(".cfargotunnel.com") {
            return DnsState::OtherTunnel;
        }
    }
    DnsState::Conflict
}

async fn records_at(
    http: &reqwest::Client,
    token: &str,
    zone_id: &str,
    name: &str,
) -> Result<Vec<DnsRec>, CfError> {
    zt::get(
        http,
        token,
        &format!(
            "/zones/{}/dns_records?name={}&per_page=100",
            urlencoding::encode(zone_id),
            urlencoding::encode(name)
        ),
    )
    .await
}

async fn create_record(
    http: &reqwest::Client,
    token: &str,
    zone_id: &str,
    body: &Value,
) -> Result<DnsRec, CfError> {
    zt::call(
        http,
        token,
        reqwest::Method::POST,
        &format!("/zones/{}/dns_records", urlencoding::encode(zone_id)),
        Some(body),
    )
    .await
}

async fn delete_record(
    http: &reqwest::Client,
    token: &str,
    zone_id: &str,
    id: &str,
) -> Result<(), CfError> {
    match zt::call::<Value>(
        http,
        token,
        reqwest::Method::DELETE,
        &format!(
            "/zones/{}/dns_records/{}",
            urlencoding::encode(zone_id),
            urlencoding::encode(id)
        ),
        None,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() => Ok(()),
        Err(e) => Err(e),
    }
}

/// The CNAME target of a tunnel.
#[must_use]
pub fn cname_target(tunnel_id: &str) -> String {
    format!("{tunnel_id}.cfargotunnel.com")
}

/// This server's public addresses, as configured (`[dns] server_ipv4/6`
/// and `[security] server_ips`), plus the public address behind NAT.
#[must_use]
pub fn server_ips(config: &crate::config::Config) -> Vec<String> {
    server_ips_from(config.dns.as_ref(), &config.security.server_ips)
}

/// [`server_ips`] from its parts, for callers that only hold `[dns]`.
#[must_use]
pub fn server_ips_from(dns: Option<&crate::config::DnsConfig>, extra: &[String]) -> Vec<String> {
    let mut ips: Vec<String> = Vec::new();
    let mut push = |ip: &str| {
        let ip = ip.trim();
        if !ip.is_empty() && real_ip::parse_ip(ip).is_some() && !ips.iter().any(|x| x == ip) {
            ips.push(ip.to_owned());
        }
    };
    if let Some(dns) = dns {
        push(&dns.server_ipv4);
        // Behind NAT, the public address the records carry.
        push(&crate::services::public_ip::record_ipv4(dns));
        if let Some(v6) = dns.server_ipv6.as_deref() {
            push(v6);
        }
    }
    for ip in extra {
        push(ip);
    }
    ips
}

// ---------------------------------------------------------------------------
// Hostnames this server serves
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    Site,
    Panel,
    Webmail,
    CodeEditor,
    Custom,
}

impl RouteKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Site => "site",
            Self::Panel => "panel",
            Self::Webmail => "webmail",
            Self::CodeEditor => "code_editor",
            Self::Custom => "custom",
        }
    }
}

/// A hostname the panel knows, before DNS is looked at.
#[derive(Debug, Clone)]
pub struct Known {
    pub hostname: String,
    pub kind: RouteKind,
    pub domain_id: Option<Uuid>,
    pub owner: Option<String>,
    pub ssl: bool,
}

pub const CODE_EDITOR_REASON: &str = "The code editor runs on its own ports (11000-11999, one per session) with the panel's certificate; Cloudflare Tunnel publishes hostnames on port 443 only. Keep ports 11000-11999 open to use the editor, or use the web terminal (it works through the tunnel with the panel host).";

/// A host name the panel can route: a DNS name with a dot, not an address.
fn routable_host(h: &str) -> Option<String> {
    let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
    (h.contains('.') && real_ip::parse_ip(&h).is_none() && zt::normalize_hostname(&h).is_ok())
        .then_some(h)
}

/// The host of the `webmail_url` setting (`https://webmail.example.com`).
#[must_use]
pub fn webmail_host_from_url(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url.trim()).ok()?;
    routable_host(parsed.host_str()?)
}

/// The panel host (`hostname` setting), the webmail host (`webmail_url`,
/// set by the setup wizard to `https://webmail.<apex>`) and every site.
pub async fn known_hostnames(db: &PgPool) -> Result<Vec<Known>, AppError> {
    let mut out: Vec<Known> = Vec::new();
    let panel = crate::services::settings::get_panel_hostname(db).await;
    let panel = routable_host(&panel);
    if let Some(panel) = &panel {
        out.push(Known {
            hostname: panel.clone(),
            kind: RouteKind::Panel,
            domain_id: None,
            owner: None,
            ssl: true,
        });
        out.push(Known {
            hostname: panel.clone(),
            kind: RouteKind::CodeEditor,
            domain_id: None,
            owner: None,
            ssl: true,
        });
    }
    let webmail: Option<String> =
        sqlx::query_scalar("SELECT value FROM panel_settings WHERE key = 'webmail_url'")
            .fetch_optional(db)
            .await?;
    if let Some(h) = webmail.as_deref().and_then(webmail_host_from_url) {
        if Some(&h) != panel.as_ref() {
            out.push(Known {
                hostname: h,
                kind: RouteKind::Webmail,
                domain_id: None,
                owner: None,
                ssl: true,
            });
        }
    }
    let rows: Vec<(Uuid, String, Option<bool>, Option<String>)> = sqlx::query_as(
        "SELECT d.id, lower(d.domain), d.ssl_enabled, a.username FROM domains d LEFT JOIN accounts a ON a.id = d.account_id \
         WHERE COALESCE(d.status, 'active') <> 'deleting' ORDER BY d.domain",
    )
    .fetch_all(db)
    .await?;
    for (id, name, ssl, owner) in rows {
        if out.iter().any(|k| k.hostname == name) {
            continue;
        }
        out.push(Known {
            hostname: name,
            kind: RouteKind::Site,
            domain_id: Some(id),
            owner,
            ssl: ssl.unwrap_or(false),
        });
    }
    Ok(out)
}

/// The ingress origin for a known hostname.
#[must_use]
pub fn origin_for(known: &Known, origin: &str) -> (String, Option<String>) {
    let https = match origin {
        "http" => false,
        "https" => true,
        _ => !matches!(known.kind, RouteKind::Site) || known.ssl,
    };
    if https {
        (WEB_HTTPS.to_owned(), Some(known.hostname.clone()))
    } else {
        (WEB_HTTP.to_owned(), None)
    }
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct TunnelStatus {
    pub id: String,
    pub name: String,
    pub account_id: String,
    pub created_by_panel: bool,
    pub status: String,
    pub connectors: Vec<Connector>,
    pub local_ready: Option<bool>,
    pub local_connections: Option<u32>,
    pub tunnel_only: bool,
    pub tunnel_only_panel: bool,
    pub cname_target: String,
}

pub async fn tunnel_status(
    http: &reqwest::Client,
    token: Option<&str>,
    row: &TunnelRow,
) -> TunnelStatus {
    let remote = match token {
        Some(t) => get_tunnel(http, t, &row.cf_account_id, &row.tunnel_id)
            .await
            .ok(),
        None => None,
    };
    let (local_ready, local_connections) = local_ready(http).await;
    TunnelStatus {
        id: row.tunnel_id.clone(),
        name: row.tunnel_name.clone(),
        account_id: row.cf_account_id.clone(),
        created_by_panel: row.created_by_panel,
        status: remote
            .as_ref()
            .and_then(|t| t.status.clone())
            .unwrap_or_else(|| "unknown".to_owned()),
        connectors: remote
            .as_ref()
            .map(|t| connectors(&t.connections))
            .unwrap_or_default(),
        local_ready,
        local_connections,
        tunnel_only: row.tunnel_only,
        tunnel_only_panel: row.tunnel_only_panel,
        cname_target: cname_target(&row.tunnel_id),
    }
}

// ---------------------------------------------------------------------------
// Create / connect / remove
// ---------------------------------------------------------------------------

/// A tunnel name: letters, digits, `-`, `_`, `.`; 1-64 characters.
pub fn validate_name(name: &str) -> Result<String, AppError> {
    let n = name.trim();
    if n.is_empty()
        || n.len() > 64
        || !n
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AppError::Validation(
            "Tunnel name: 1-64 letters, digits, '-', '_' or '.'".to_owned(),
        ));
    }
    Ok(n.to_owned())
}

/// Create (or connect to) the tunnel, install cloudflared, store the token
/// and start the service.
pub async fn create(
    db: &PgPool,
    http: &reqwest::Client,
    tok: &AdminToken,
    admin_id: Uuid,
    name: &str,
    account_id: &str,
    existing: Option<&str>,
) -> Result<Vec<String>, AppError> {
    let _guard = CHANGE_LOCK.lock().await;
    if tunnel_row(db).await?.is_some() {
        return Err(AppError::Conflict(
            "A tunnel is already set up on this server; remove it first.".to_owned(),
        ));
    }
    let account_id = account_id.trim();
    if account_id.is_empty() || !account_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(AppError::Validation(
            "Choose the Cloudflare account for the tunnel.".to_owned(),
        ));
    }
    let mut notes = Vec::new();
    // 1. cloudflared first: nothing is created in Cloudflare if it cannot be installed.
    helper(&["install"], None, Duration::from_secs(300)).await?;
    notes.push(format!(
        "cloudflared {PINNED_VERSION} installed (sha256 verified)"
    ));

    // 2. The tunnel.
    let (tunnel, created_by_panel) = match existing.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => {
            let t = get_tunnel(http, &tok.token, account_id, id)
                .await
                .map_err(|e| e.into_app("read that tunnel", Feature::Tunnel))?;
            if t.deleted_at.is_some() {
                return Err(AppError::Validation(
                    "That tunnel was deleted in Cloudflare.".to_owned(),
                ));
            }
            notes.push(format!(
                "Connected to the existing tunnel {} ({})",
                t.name, t.id
            ));
            (t, false)
        }
        None => {
            let name = validate_name(name)?;
            let t = create_remote_tunnel(http, &tok.token, account_id, &name)
                .await
                .map_err(|e| e.into_app("create the tunnel", Feature::Tunnel))?;
            notes.push(format!("Created the tunnel {} ({})", t.name, t.id));
            (t, true)
        }
    };
    let token = match tunnel.token.clone().filter(|t| !t.is_empty()) {
        Some(t) => t,
        None => tunnel_token(http, &tok.token, account_id, &tunnel.id)
            .await
            .map_err(|e| e.into_app("read the tunnel token", Feature::Tunnel))?,
    };
    if token.len() > 4096
        || !token.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=' | b'.' | b'+' | b'/')
        })
    {
        return Err(AppError::Validation(
            "Cloudflare returned a tunnel token in an unexpected format.".to_owned(),
        ));
    }

    // 3. A configuration with at least the catch-all, so the connector has
    //    something valid to serve before the first route.
    if created_by_panel {
        let cfg = merged_config(&json!({}), &HashSet::new(), Vec::new());
        put_config(http, &tok.token, account_id, &tunnel.id, &cfg)
            .await
            .map_err(|e| e.into_app("write the tunnel configuration", Feature::Tunnel))?;
    }

    // 4. Token and service.
    if let Err(e) = helper(&["set-token"], Some(&token), Duration::from_secs(60)).await {
        if created_by_panel {
            let _ = delete_remote_tunnel(http, &tok.token, account_id, &tunnel.id).await;
        }
        return Err(e);
    }
    notes.push(
        "Token stored (root-only) and cloudflared started as the amira-cloudflared service"
            .to_owned(),
    );

    sqlx::query(
        "INSERT INTO cf_tunnels (cf_account_id, tunnel_id, tunnel_name, created_by_panel, created_by) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(account_id)
    .bind(&tunnel.id)
    .bind(&tunnel.name)
    .bind(created_by_panel)
    .bind(admin_id)
    .execute(db)
    .await?;

    // 5. The web server now trusts cloudflared on loopback for visitor IPs.
    real_ip::reload(db).await;
    match apply_real_ip(db).await {
        Ok(()) => notes.push(
            "The web server now takes visitor addresses from cloudflared (127.0.0.1)".to_owned(),
        ),
        Err(e) => notes.push(format!("Visitor addresses: {e}")),
    }
    Ok(notes)
}

/// Restart cloudflared.
pub async fn restart() -> Result<(), AppError> {
    helper(&["restart"], None, Duration::from_secs(60))
        .await
        .map(|_| ())
}

/// Remove routes (and the DNS records the panel created), stop cloudflared,
/// and optionally delete the tunnel in Cloudflare.
pub async fn remove(
    db: &PgPool,
    http: &reqwest::Client,
    tok: Option<&AdminToken>,
    delete_remote: bool,
) -> Result<Vec<String>, AppError> {
    let _guard = CHANGE_LOCK.lock().await;
    let row = require_tunnel(db).await?;
    if row.tunnel_only {
        return Err(AppError::Validation(
            "Tunnel-only mode is on: turn it off first, so the sites are reachable directly before the tunnel goes away.".to_owned(),
        ));
    }
    let mut notes = Vec::new();
    let routes = route_rows(db).await?;
    if let Some(tok) = tok {
        for r in &routes {
            notes.extend(undo_dns(db, http, &tok.token, r).await);
        }
    } else if !routes.is_empty() {
        notes.push(
            "No Cloudflare token: DNS records for the routes were left in Cloudflare".to_owned(),
        );
    }
    sqlx::query("DELETE FROM cf_tunnel_routes")
        .execute(db)
        .await?;
    helper(&["remove"], None, Duration::from_secs(60)).await?;
    notes.push("cloudflared stopped; its service and token removed from this server".to_owned());
    if delete_remote {
        match tok {
            Some(tok) => match delete_remote_tunnel(http, &tok.token, &row.cf_account_id, &row.tunnel_id).await {
                Ok(()) => notes.push(format!("Tunnel {} deleted in Cloudflare", row.tunnel_name)),
                Err(e) => notes.push(format!("The tunnel could not be deleted in Cloudflare ({e}); delete it in the Zero Trust dashboard")),
            },
            None => notes.push("No Cloudflare token: the tunnel was kept in Cloudflare".to_owned()),
        }
    } else {
        notes.push(format!("Tunnel {} kept in Cloudflare (its configuration still lists rules the panel no longer serves)", row.tunnel_name));
    }
    sqlx::query("DELETE FROM cf_tunnels").execute(db).await?;
    real_ip::reload(db).await;
    if let Err(e) = apply_real_ip(db).await {
        notes.push(format!("Visitor addresses: {e}"));
    }
    Ok(notes)
}

// ---------------------------------------------------------------------------
// Routes: preview and apply
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct RouteRequest {
    pub hostname: String,
    pub enabled: bool,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub replace_records: bool,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RoutePreview {
    pub hostname: String,
    pub enabled: bool,
    pub actions: Vec<String>,
    pub warnings: Vec<String>,
    pub needs_replace_confirmation: bool,
    pub blocked: bool,
    pub ingress_rule: Option<Value>,
}

/// A planned route change.
struct Plan {
    preview: RoutePreview,
    route: Option<RouteRow>,
    zone: Option<(String, String)>,
    records: Vec<DnsRec>,
    dns: DnsState,
    known: Option<Known>,
}

fn new_route(known: &Known, service: String, sni: Option<String>) -> RouteRow {
    let now = Utc::now();
    RouteRow {
        id: Uuid::new_v4(),
        hostname: known.hostname.clone(),
        kind: known.kind.as_str().to_owned(),
        domain_id: known.domain_id,
        service,
        origin_server_name: sni,
        no_tls_verify: true,
        zone_id: None,
        zone_name: None,
        dns_record_id: None,
        dns_created: false,
        replaced_records: sqlx::types::Json(Vec::new()),
        status: "active".to_owned(),
        last_error: None,
        created_at: now,
        updated_at: now,
    }
}

async fn plan(
    db: &PgPool,
    http: &reqwest::Client,
    server_ips: &[String],
    tok: &AdminToken,
    row: &TunnelRow,
    req: &RouteRequest,
) -> Result<Plan, AppError> {
    let hostname = zt::normalize_hostname(&req.hostname)?;
    let existing: Option<RouteRow> =
        sqlx::query_as("SELECT * FROM cf_tunnel_routes WHERE hostname = $1")
            .bind(&hostname)
            .fetch_optional(db)
            .await?;
    let mut p = RoutePreview {
        hostname: hostname.clone(),
        enabled: req.enabled,
        ..RoutePreview::default()
    };

    if !req.enabled {
        let Some(route) = existing else {
            p.actions.push(format!(
                "{hostname} is not served through the tunnel; nothing to do."
            ));
            return Ok(Plan {
                preview: p,
                route: None,
                zone: None,
                records: Vec::new(),
                dns: DnsState::Missing,
                known: None,
            });
        };
        p.actions
            .push(format!("Remove the tunnel rule for {hostname}."));
        if route.dns_created {
            p.actions.push(format!(
                "Delete the CNAME {hostname} → {} the panel created.",
                cname_target(&row.tunnel_id)
            ));
        } else if route.dns_record_id.is_some() {
            p.warnings.push(format!(
                "The CNAME at {hostname} existed before the panel used it and is left in place: until DNS points elsewhere, visitors get a 404 from Cloudflare."
            ));
        }
        for r in route.replaced_records.iter() {
            p.actions.push(format!(
                "Put back {hostname} {} {}{}.",
                r.record_type,
                r.content,
                if r.proxied { " (proxied)" } else { "" }
            ));
        }
        if row.tunnel_only && matches!(route.kind.as_str(), "site" | "panel" | "webmail") {
            p.warnings.push(format!(
                "Tunnel-only mode is on: after this, {hostname} is not reachable at all until you turn tunnel-only mode off."
            ));
        }
        return Ok(Plan {
            preview: p,
            route: Some(route),
            zone: None,
            records: Vec::new(),
            dns: DnsState::Missing,
            known: None,
        });
    }

    // Enable.
    let known_all = known_hostnames(db).await?;
    let known = if let Some(svc) = req.service.as_deref().filter(|s| !s.trim().is_empty()) {
        let service = validate_custom_service(svc)?;
        if known_all
            .iter()
            .any(|k| k.hostname == hostname && !matches!(k.kind, RouteKind::CodeEditor))
        {
            return Err(AppError::Validation(format!("{hostname} is served by this panel already; use its own switch instead of a custom route.")));
        }
        let k = Known {
            hostname: hostname.clone(),
            kind: RouteKind::Custom,
            domain_id: None,
            owner: None,
            ssl: service.starts_with("https"),
        };
        let route = new_route(
            &k,
            service.clone(),
            service.starts_with("https://").then(|| hostname.clone()),
        );
        (k, route)
    } else {
        let Some(k) = known_all
            .iter()
            .find(|k| k.hostname == hostname && !matches!(k.kind, RouteKind::CodeEditor))
            .cloned()
        else {
            return Err(AppError::Validation(format!(
                "{hostname} is not a site, the panel or the webmail host on this server. To route another local service, give its address (custom route)."
            )));
        };
        let (service, sni) = origin_for(&k, req.origin.as_deref().unwrap_or("auto"));
        let route = new_route(&k, service, sni);
        (k, route)
    };
    let (known, mut route) = known;
    if let Some(prev) = &existing {
        route.id = prev.id;
        route.created_at = prev.created_at;
        route.dns_record_id.clone_from(&prev.dns_record_id);
        route.dns_created = prev.dns_created;
        route.replaced_records = prev.replaced_records.clone();
    }
    let rule = rule_for(&route);
    p.ingress_rule = Some(rule.clone());
    p.actions.push(format!(
        "Add the tunnel rule {hostname} → {}{}.",
        route.service,
        route
            .origin_server_name
            .as_deref()
            .map(|s| format!(" (TLS name {s}, certificate not checked on this loopback hop)"))
            .unwrap_or_default()
    ));
    if matches!(known.kind, RouteKind::Site) && !known.ssl && route.service.starts_with("http://") {
        p.warnings.push(format!(
            "{hostname} has no certificate on this server: Cloudflare serves HTTPS to visitors and reaches the site over plain HTTP on 127.0.0.1. Let's Encrypt can issue one through the tunnel."
        ));
    }

    let zone = zt::zone_for_hostname(http, &tok.token, &hostname)
        .await
        .map_err(|e| e.into_app("look up the zone", Feature::Dns))?;
    let Some(zone) = zone else {
        p.blocked = true;
        p.actions.push(format!(
            "{hostname} is in no zone of this Cloudflare account: add the domain to Cloudflare (or use a token that can see it) first."
        ));
        return Ok(Plan {
            preview: p,
            route: Some(route),
            zone: None,
            records: Vec::new(),
            dns: DnsState::NoZone,
            known: Some(known),
        });
    };
    let target = cname_target(&row.tunnel_id);
    let records = records_at(http, &tok.token, &zone.0, &hostname)
        .await
        .map_err(|e| e.into_app("read the DNS records", Feature::Dns))?;
    let dns = classify_dns(&records, &target, server_ips);
    match dns {
        DnsState::Ok => p.actions.push(format!(
            "DNS: {hostname} already points to the tunnel ({target}); kept."
        )),
        DnsState::Missing => p.actions.push(format!(
            "DNS: create the proxied CNAME {hostname} → {target} in {}.",
            zone.1
        )),
        DnsState::PointsHere => {
            let list: Vec<String> = records
                .iter()
                .filter(|r| matches!(r.record_type.as_str(), "A" | "AAAA"))
                .map(|r| format!("{} {}", r.record_type, r.content))
                .collect();
            if req.replace_records {
                p.actions.push(format!(
                    "DNS: replace {} (this server's address) with the proxied CNAME {hostname} → {target}; the old record(s) are put back when the route is removed.",
                    list.join(", ")
                ));
            } else {
                p.needs_replace_confirmation = true;
                p.actions.push(format!(
                    "DNS: {hostname} points at this server ({}). To serve it through the tunnel, the record(s) must be replaced by the CNAME — confirm to replace them.",
                    list.join(", ")
                ));
            }
        }
        DnsState::OtherTunnel => {
            let old = records
                .iter()
                .find(|r| r.record_type == "CNAME")
                .map(|r| r.content.clone())
                .unwrap_or_default();
            if req.replace_records {
                p.actions.push(format!(
                    "DNS: move {hostname} from the other tunnel ({old}) to this one: its CNAME becomes {target}. Whatever serves it through the other tunnel stops receiving traffic; the old record is put back when the route is removed."
                ));
            } else {
                p.needs_replace_confirmation = true;
                p.actions.push(format!(
                    "DNS: {hostname} is served by another Cloudflare Tunnel ({old}). To serve it from this server, its CNAME must point at this tunnel instead — confirm to move it."
                ));
            }
        }
        DnsState::Conflict => {
            p.blocked = true;
            let list: Vec<String> = records
                .iter()
                .map(|r| format!("{} {}", r.record_type, r.content))
                .collect();
            p.actions.push(format!(
                "DNS: {hostname} points somewhere else ({}); left unchanged. Change or delete that record in Cloudflare first if the tunnel should serve this name.",
                list.join(", ")
            ));
        }
        DnsState::NoZone => {}
    }
    if records.iter().any(|r| r.record_type == "CNAME") && dns == DnsState::Ok && existing.is_none()
    {
        p.warnings.push("This CNAME was not created by the panel, so the panel will not delete it when the route is removed.".to_owned());
    }
    route.zone_id = Some(zone.0.clone());
    route.zone_name = Some(zone.1.clone());
    Ok(Plan {
        preview: p,
        route: Some(route),
        zone: Some(zone),
        records,
        dns,
        known: Some(known),
    })
}

pub async fn preview(
    db: &PgPool,
    http: &reqwest::Client,
    server_ips: &[String],
    tok: &AdminToken,
    req: &RouteRequest,
) -> Result<RoutePreview, AppError> {
    let row = require_tunnel(db).await?;
    Ok(plan(db, http, server_ips, tok, &row, req).await?.preview)
}

/// Apply a route change.
/// Keep each site's tunnel origin in step with its certificate.
///
/// With a certificate, a site's port 80 only redirects to HTTPS, so a route
/// that still sent the site's traffic to `http://127.0.0.1:80` looped
/// forever (`301` to the same URL): requesting Let's Encrypt for a site
/// served through the tunnel took it offline. Without one, an HTTPS origin
/// would reach the wrong certificate's site. A site route whose origin is
/// the plain web server (`WEB_HTTP`/`WEB_HTTPS`) is re-applied with the
/// origin its domain needs now; custom origins are left alone. Called right
/// after the panel changes a certificate and every 30 seconds (renewals,
/// imports, MCP). Returns how many routes were changed.
pub async fn sync_site_origins(
    db: &PgPool,
    http: &reqwest::Client,
    server_ips: &[String],
    encryption_key: &[u8; 32],
) -> Result<usize, AppError> {
    let stale: Vec<(String, bool)> = sqlx::query_as(
        "SELECT r.hostname, COALESCE(d.ssl_enabled, false) FROM cf_tunnel_routes r \
         JOIN domains d ON d.id = r.domain_id \
         WHERE r.kind = 'site' AND ( \
             (COALESCE(d.ssl_enabled, false) AND r.service = $1) OR \
             (NOT COALESCE(d.ssl_enabled, false) AND r.service = $2))",
    )
    .bind(WEB_HTTP)
    .bind(WEB_HTTPS)
    .fetch_all(db)
    .await?;
    if stale.is_empty() {
        return Ok(0);
    }
    let Some(tok) = zt::admin_token(db, encryption_key).await? else {
        return Ok(0);
    };
    let mut changed = 0;
    for (hostname, ssl) in stale {
        let req = RouteRequest {
            hostname: hostname.clone(),
            enabled: true,
            origin: Some(if ssl { "https" } else { "http" }.to_owned()),
            replace_records: false,
            service: None,
        };
        match apply(db, http, server_ips, &tok, &req).await {
            Ok(_) => {
                changed += 1;
                tracing::info!(hostname, ssl, "tunnel origin follows the site's certificate");
            }
            Err(e) => tracing::warn!(hostname, error = %e, "tunnel origin not updated"),
        }
    }
    Ok(changed)
}

/// A new site follows the panel through the tunnel.
///
/// When this server publishes its panel through the tunnel (a home server
/// behind NAT, or one that hides its address), a site created afterwards is
/// routed through the tunnel too: the A/AAAA records the Cloudflare
/// auto-setup just wrote are swapped for the tunnel CNAME, exactly as the
/// "Serve through Cloudflare Tunnel" switch does (and put back when it is
/// turned off). Without this, every new site on such a server pointed at an
/// address nothing answers on until the owner found the switch.
///
/// Does nothing when there is no tunnel, the panel is not routed through it,
/// there is no Cloudflare token, or the hostname is already routed. Returns
/// the notes of what was done; failures are logged and never fail the
/// domain creation.
pub async fn route_new_site_like_panel(
    db: &PgPool,
    http: &reqwest::Client,
    server_ips: &[String],
    encryption_key: &[u8; 32],
    hostname: &str,
) -> Vec<String> {
    let routes = match route_rows(db).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "tunnel auto-route: cannot read routes");
            return Vec::new();
        }
    };
    if !routes.iter().any(|r| r.kind == "panel")
        || routes.iter().any(|r| r.hostname.eq_ignore_ascii_case(hostname))
    {
        return Vec::new();
    }
    let tok = match zt::admin_token(db, encryption_key).await {
        Ok(Some(t)) => t,
        Ok(None) => return Vec::new(),
        Err(e) => {
            tracing::warn!(error = %e, "tunnel auto-route: no Cloudflare token");
            return Vec::new();
        }
    };
    let req = RouteRequest {
        hostname: hostname.to_owned(),
        enabled: true,
        origin: None,
        replace_records: true,
        service: None,
    };
    match apply(db, http, server_ips, &tok, &req).await {
        Ok((_, notes)) => {
            tracing::info!(hostname, ?notes, "new site routed through the Cloudflare Tunnel like the panel");
            notes
        }
        Err(e) => {
            tracing::warn!(hostname, error = %e, "tunnel auto-route failed; turn it on in Cloudflare → Tunnel");
            Vec::new()
        }
    }
}

pub async fn apply(
    db: &PgPool,
    http: &reqwest::Client,
    server_ips: &[String],
    tok: &AdminToken,
    req: &RouteRequest,
) -> Result<(Option<RouteRow>, Vec<String>), AppError> {
    let _guard = CHANGE_LOCK.lock().await;
    let row = require_tunnel(db).await?;
    let plan = plan(db, http, server_ips, tok, &row, req).await?;
    let mut notes = Vec::new();

    if !req.enabled {
        let Some(route) = plan.route else {
            return Ok((None, plan.preview.actions));
        };
        let mut managed: HashSet<String> = route_rows(db)
            .await?
            .into_iter()
            .map(|r| r.hostname)
            .collect();
        managed.insert(route.hostname.clone());
        let keep: Vec<RouteRow> = route_rows(db)
            .await?
            .into_iter()
            .filter(|r| r.hostname != route.hostname)
            .collect();
        write_ingress(http, &tok.token, &row, &managed, &keep).await?;
        notes.push(format!("Tunnel rule for {} removed", route.hostname));
        notes.extend(undo_dns(db, http, &tok.token, &route).await);
        sqlx::query("DELETE FROM cf_tunnel_routes WHERE id = $1")
            .bind(route.id)
            .execute(db)
            .await?;
        return Ok((None, notes));
    }

    if plan.preview.blocked {
        return Err(AppError::Validation(
            plan.preview
                .actions
                .last()
                .cloned()
                .unwrap_or_else(|| "The route cannot be added.".to_owned()),
        ));
    }
    if plan.preview.needs_replace_confirmation {
        return Err(AppError::Validation(format!(
            "{} {}: confirm replacing its record(s) with this tunnel's CNAME (replace_records).",
            plan.preview.hostname,
            if plan.dns == DnsState::OtherTunnel {
                "is served by another Cloudflare Tunnel"
            } else {
                "points at this server"
            }
        )));
    }
    let mut route = plan.route.expect("enable plans carry a route");
    let (zone_id, _zone_name) = plan.zone.clone().expect("unblocked plans carry a zone");

    // 1. Ingress first: once DNS points at the tunnel the rule must exist.
    let mut rows: Vec<RouteRow> = route_rows(db)
        .await?
        .into_iter()
        .filter(|r| r.hostname != route.hostname)
        .collect();
    rows.push(route.clone());
    let managed: HashSet<String> = rows.iter().map(|r| r.hostname.clone()).collect();
    write_ingress(http, &tok.token, &row, &managed, &rows).await?;
    notes.push(format!(
        "Tunnel rule {} → {}",
        route.hostname, route.service
    ));

    // 2. DNS.
    let target = cname_target(&row.tunnel_id);
    let dns_result: Result<(), AppError> = async {
        match plan.dns {
            DnsState::Ok => {
                if route.dns_record_id.is_none() {
                    route.dns_record_id = plan.records.iter().find(|r| r.record_type == "CNAME").map(|r| r.id.clone());
                    route.dns_created = false;
                }
                notes.push(format!("DNS: {} already points to the tunnel", route.hostname));
            }
            DnsState::Missing | DnsState::PointsHere | DnsState::OtherTunnel => {
                let mut replaced = Vec::new();
                if matches!(plan.dns, DnsState::PointsHere | DnsState::OtherTunnel) {
                    for r in plan.records.iter().filter(|r| matches!(r.record_type.as_str(), "A" | "AAAA" | "CNAME")) {
                        delete_record(http, &tok.token, &zone_id, &r.id).await.map_err(|e| e.into_app("replace the DNS record", Feature::Dns))?;
                        // The panel's own DNS sync must not try to update the record it no longer has.
                        let _ = sqlx::query("UPDATE dns_records SET cf_record_id = NULL WHERE cf_record_id = $1")
                            .bind(&r.id)
                            .execute(db)
                            .await;
                        replaced.push(ReplacedRecord { record_type: r.record_type.clone(), content: r.content.clone(), proxied: r.proxied, ttl: r.ttl });
                        notes.push(format!("DNS: removed {} {} {} (kept to put back later)", route.hostname, r.record_type, r.content));
                    }
                }
                let body = json!({
                    "type": "CNAME", "name": route.hostname, "content": target, "proxied": true, "ttl": 1,
                    "comment": "Amira Panel: Cloudflare Tunnel",
                });
                match create_record(http, &tok.token, &zone_id, &body).await {
                    Ok(rec) => {
                        route.dns_record_id = Some(rec.id);
                        route.dns_created = true;
                        let mut all = route.replaced_records.0.clone();
                        all.extend(replaced);
                        route.replaced_records = sqlx::types::Json(all);
                        notes.push(format!("DNS: created the proxied CNAME {} → {target}", route.hostname));
                    }
                    Err(e) => {
                        // Put back what was removed before failing.
                        for r in &replaced {
                            let _ = create_record(http, &tok.token, &zone_id, &json!({
                                "type": r.record_type, "name": route.hostname, "content": r.content, "proxied": r.proxied, "ttl": r.ttl,
                            }))
                            .await;
                        }
                        return Err(e.into_app("create the tunnel CNAME", Feature::Dns));
                    }
                }
            }
            DnsState::Conflict | DnsState::NoZone => unreachable!("blocked plans return early"),
        }
        Ok(())
    }
    .await;
    if let Err(e) = dns_result {
        // Take the rule back out: nothing half-done stays behind.
        let rows: Vec<RouteRow> = route_rows(db)
            .await?
            .into_iter()
            .filter(|r| r.hostname != route.hostname)
            .collect();
        let mut managed: HashSet<String> = rows.iter().map(|r| r.hostname.clone()).collect();
        managed.insert(route.hostname.clone());
        let _ = write_ingress(http, &tok.token, &row, &managed, &rows).await;
        return Err(e);
    }

    route.status = "active".to_owned();
    route.last_error = None;
    let saved: RouteRow = sqlx::query_as(
        "INSERT INTO cf_tunnel_routes (id, hostname, kind, domain_id, service, origin_server_name, no_tls_verify, zone_id, zone_name, \
         dns_record_id, dns_created, replaced_records, status, last_error) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) \
         ON CONFLICT (hostname) DO UPDATE SET kind = EXCLUDED.kind, domain_id = EXCLUDED.domain_id, service = EXCLUDED.service, \
         origin_server_name = EXCLUDED.origin_server_name, no_tls_verify = EXCLUDED.no_tls_verify, zone_id = EXCLUDED.zone_id, \
         zone_name = EXCLUDED.zone_name, dns_record_id = EXCLUDED.dns_record_id, dns_created = EXCLUDED.dns_created, \
         replaced_records = EXCLUDED.replaced_records, status = EXCLUDED.status, last_error = NULL, updated_at = NOW() \
         RETURNING *",
    )
    .bind(route.id)
    .bind(&route.hostname)
    .bind(&route.kind)
    .bind(route.domain_id)
    .bind(&route.service)
    .bind(&route.origin_server_name)
    .bind(route.no_tls_verify)
    .bind(&route.zone_id)
    .bind(&route.zone_name)
    .bind(&route.dns_record_id)
    .bind(route.dns_created)
    .bind(&route.replaced_records)
    .bind(&route.status)
    .bind(&route.last_error)
    .fetch_one(db)
    .await?;
    let _ = plan.known;
    Ok((Some(saved), notes))
}

async fn write_ingress(
    http: &reqwest::Client,
    token: &str,
    row: &TunnelRow,
    managed: &HashSet<String>,
    routes: &[RouteRow],
) -> Result<(), AppError> {
    let current = get_config(http, token, &row.cf_account_id, &row.tunnel_id)
        .await
        .map_err(|e| e.into_app("read the tunnel configuration", Feature::Tunnel))?;
    let rules: Vec<Value> = routes.iter().map(rule_for).collect();
    let cfg = merged_config(&current, managed, rules);
    put_config(http, token, &row.cf_account_id, &row.tunnel_id, &cfg)
        .await
        .map_err(|e| e.into_app("update the tunnel configuration", Feature::Tunnel))
}

/// Delete the CNAME the panel created and put back what it replaced.
async fn undo_dns(
    db: &PgPool,
    http: &reqwest::Client,
    token: &str,
    route: &RouteRow,
) -> Vec<String> {
    let mut notes = Vec::new();
    let Some(zone_id) = route.zone_id.as_deref() else {
        return notes;
    };
    if route.dns_created {
        if let Some(id) = route.dns_record_id.as_deref() {
            match delete_record(http, token, zone_id, id).await {
                Ok(()) => notes.push(format!(
                    "DNS: deleted the CNAME {} the panel created",
                    route.hostname
                )),
                Err(e) => notes.push(format!(
                    "DNS: the CNAME {} could not be deleted ({e}); delete it in Cloudflare",
                    route.hostname
                )),
            }
        }
    }
    for r in route.replaced_records.iter() {
        let body = json!({ "type": r.record_type, "name": route.hostname, "content": r.content, "proxied": r.proxied, "ttl": r.ttl });
        match create_record(http, token, zone_id, &body).await {
            Ok(rec) => {
                // Re-link the panel's own record, as the DNS sync had it.
                let _ = sqlx::query(
                    "UPDATE dns_records SET cf_record_id = $1 WHERE cf_record_id IS NULL AND domain_id = $2 AND record_type = $3 AND content = $4",
                )
                .bind(&rec.id)
                .bind(route.domain_id)
                .bind(&r.record_type)
                .bind(&r.content)
                .execute(db)
                .await;
                // The put-back record is the panel's record for this site: the
                // ownership ledger follows its NEW id (it kept the old, deleted
                // one, so deleting the domain with cleanup found nothing and the
                // A record stayed in Cloudflare).
                if let Some(domain_id) = route.domain_id {
                    let _ = sqlx::query(
                        "DELETE FROM cf_record_ownership WHERE domain_id = $1 AND zone_id = $2 AND record_type = $3 \
                           AND lower(name) = lower($4) AND content = $5 AND cf_record_id <> $6",
                    )
                    .bind(domain_id)
                    .bind(zone_id)
                    .bind(&r.record_type)
                    .bind(route.hostname.trim_end_matches('.'))
                    .bind(&r.content)
                    .bind(&rec.id)
                    .execute(db)
                    .await;
                    let domain_name: Option<String> = sqlx::query_scalar("SELECT domain FROM domains WHERE id = $1")
                        .bind(domain_id)
                        .fetch_optional(db)
                        .await
                        .ok()
                        .flatten();
                    if let Some(domain_name) = domain_name {
                        use crate::services::cloudflare_zones as cz;
                        cz::record_owned(
                            db,
                            cz::OwnedRecord {
                                domain_id,
                                zone_id,
                                cf_record_id: &rec.id,
                                record_type: &rec.record_type,
                                name: &rec.name,
                                content: &rec.content,
                                kind: cz::record_kind(&domain_name, &rec.record_type, &rec.name, &rec.content),
                                origin: cz::Origin::Created,
                                spf_added: Vec::new(),
                            },
                        )
                        .await;
                    }
                }
                notes.push(format!(
                    "DNS: put back {} {} {}",
                    route.hostname, r.record_type, r.content
                ));
            }
            Err(e) => notes.push(format!(
                "DNS: {} {} {} could not be put back ({e}); add it in Cloudflare",
                route.hostname, r.record_type, r.content
            )),
        }
    }
    notes
}

// ---------------------------------------------------------------------------
// Route candidates (for the UI)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct DnsView {
    pub state: DnsState,
    pub current: Vec<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub hostname: String,
    pub kind: RouteKind,
    pub domain_id: Option<Uuid>,
    pub owner: Option<String>,
    pub ssl: bool,
    pub zone: Option<Value>,
    pub dns: DnsView,
    pub route: Option<RouteRow>,
    pub supported: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoutesView {
    pub candidates: Vec<Candidate>,
    pub routes: Vec<RouteRow>,
    pub unmanaged_rules: Vec<Value>,
}

/// Every hostname with its DNS state. Zone and record lookups are cached
/// per zone so a server with many sites costs one listing per zone.
pub async fn routes_view(
    db: &PgPool,
    http: &reqwest::Client,
    ips: &[String],
    tok: Option<&AdminToken>,
) -> Result<RoutesView, AppError> {
    let row = tunnel_row(db).await?;
    let routes = route_rows(db).await?;
    let known = known_hostnames(db).await?;
    let target = row
        .as_ref()
        .map(|r| cname_target(&r.tunnel_id))
        .unwrap_or_default();

    // Zones of the account, once.
    #[derive(Deserialize)]
    struct Z {
        id: String,
        name: String,
    }
    let zones: Vec<Z> = match tok {
        Some(t) => zt::get::<Vec<Z>>(http, &t.token, "/zones?per_page=50&status=active")
            .await
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let zone_of = |h: &str| -> Option<&Z> {
        zones
            .iter()
            .filter(|z| h == z.name || h.ends_with(&format!(".{}", z.name)))
            .max_by_key(|z| z.name.len())
    };
    let mut cache: std::collections::HashMap<String, Vec<DnsRec>> =
        std::collections::HashMap::new();
    let mut candidates = Vec::new();
    for k in &known {
        let route = if matches!(k.kind, RouteKind::CodeEditor) {
            None
        } else {
            routes.iter().find(|r| r.hostname == k.hostname).cloned()
        };
        let zone = zone_of(&k.hostname);
        let dns = match (zone, tok) {
            (Some(z), Some(t)) => {
                if !cache.contains_key(&z.id) {
                    let recs: Vec<DnsRec> = zt::get(
                        http,
                        &t.token,
                        &format!(
                            "/zones/{}/dns_records?per_page=5000",
                            urlencoding::encode(&z.id)
                        ),
                    )
                    .await
                    .unwrap_or_default();
                    cache.insert(z.id.clone(), recs);
                }
                let at: Vec<DnsRec> = cache[&z.id]
                    .iter()
                    .filter(|r| r.name.eq_ignore_ascii_case(&k.hostname))
                    .cloned()
                    .collect();
                let state = if target.is_empty() && !at.is_empty() {
                    DnsState::Conflict
                } else {
                    classify_dns(&at, &target, ips)
                };
                let state = if target.is_empty() && at.is_empty() {
                    DnsState::Missing
                } else {
                    state
                };
                DnsView {
                    state,
                    current: at
                        .iter()
                        .filter(|r| matches!(r.record_type.as_str(), "A" | "AAAA" | "CNAME"))
                        .map(|r| json!({ "type": r.record_type, "content": r.content, "proxied": r.proxied }))
                        .collect(),
                }
            }
            _ => DnsView {
                state: DnsState::NoZone,
                current: Vec::new(),
            },
        };
        let supported = !matches!(k.kind, RouteKind::CodeEditor);
        candidates.push(Candidate {
            hostname: k.hostname.clone(),
            kind: k.kind,
            domain_id: k.domain_id,
            owner: k.owner.clone(),
            ssl: k.ssl,
            zone: zone.map(|z| json!({ "id": z.id, "name": z.name })),
            dns,
            route,
            supported,
            reason: (!supported).then(|| CODE_EDITOR_REASON.to_owned()),
        });
    }
    // Custom routes are candidates of their own.
    for r in routes.iter().filter(|r| r.kind == "custom") {
        candidates.push(Candidate {
            hostname: r.hostname.clone(),
            kind: RouteKind::Custom,
            domain_id: None,
            owner: None,
            ssl: r.service.starts_with("https"),
            zone: r
                .zone_id
                .as_ref()
                .map(|id| json!({ "id": id, "name": r.zone_name })),
            dns: DnsView {
                state: DnsState::Ok,
                current: Vec::new(),
            },
            route: Some(r.clone()),
            supported: true,
            reason: None,
        });
    }
    let unmanaged = match (row.as_ref(), tok) {
        (Some(row), Some(t)) => {
            let managed: HashSet<String> = routes.iter().map(|r| r.hostname.clone()).collect();
            get_config(http, &t.token, &row.cf_account_id, &row.tunnel_id)
                .await
                .map(|c| unmanaged_rules(&c, &managed))
                .unwrap_or_default()
        }
        _ => Vec::new(),
    };
    Ok(RoutesView {
        candidates,
        routes,
        unmanaged_rules: unmanaged,
    })
}

// ---------------------------------------------------------------------------
// Tunnel-only mode
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct TunnelOnlyView {
    pub enabled: bool,
    pub can_enable: bool,
    pub blockers: Vec<String>,
    pub unrouted: Vec<String>,
    pub will_close: Vec<String>,
    pub will_keep: Vec<String>,
    pub panel_routed: bool,
    pub warnings: Vec<String>,
}

pub async fn tunnel_only_view(
    db: &PgPool,
    http: &reqwest::Client,
) -> Result<TunnelOnlyView, AppError> {
    let row = tunnel_row(db).await?;
    let routes = route_rows(db).await?;
    let known = known_hostnames(db).await?;
    let routed: HashSet<&str> = routes.iter().map(|r| r.hostname.as_str()).collect();
    let mut blockers = Vec::new();
    let mut warnings = Vec::new();
    let enabled = row.as_ref().is_some_and(|r| r.tunnel_only);
    if row.is_none() {
        blockers.push("No tunnel is set up.".to_owned());
    } else {
        let (ready, _) = local_ready(http).await;
        if ready != Some(true) && !enabled {
            blockers.push(
                "cloudflared is not connected to Cloudflare right now (see the tunnel status)."
                    .to_owned(),
            );
        }
    }
    let panel_host = known
        .iter()
        .find(|k| matches!(k.kind, RouteKind::Panel))
        .map(|k| k.hostname.clone());
    let panel_routed = panel_host.as_deref().is_some_and(|h| routed.contains(h));
    // Amira Solo serves the panel on nginx 443 (by name), not on a port of
    // its own: closing 443 cuts the panel off unless it is routed.
    if !panel_routed && !enabled {
        blockers.push(match &panel_host {
            Some(h) => format!(
                "The panel host {h} is not routed through the tunnel: Amira Solo serves the panel on port 443, so closing 443 would lock you out. Route the panel host first."
            ),
            None => "The panel has no host name yet (Admin → Settings): set one and route it through the tunnel first — Amira Solo serves the panel on port 443.".to_owned(),
        });
    }
    let unrouted: Vec<String> = known
        .iter()
        .filter(|k| {
            matches!(k.kind, RouteKind::Site | RouteKind::Webmail)
                && !routed.contains(k.hostname.as_str())
        })
        .map(|k| k.hostname.clone())
        .collect();
    if !unrouted.is_empty() {
        warnings.push(format!(
            "{} site(s)/host(s) are not routed through the tunnel and stop answering when 80/443 close.",
            unrouted.len()
        ));
    }
    if routes.is_empty() {
        blockers.push("No hostname is routed through the tunnel yet.".to_owned());
    }
    warnings.push(
        "With the panel ports included, the fallback address https://<server-ip>:3080 and the code editor (ports 11000-11999) stop working; the panel stays reachable at its routed host name."
            .to_owned(),
    );
    warnings.push(
        "Let's Encrypt keeps working for routed hostnames (validation requests come through Cloudflare). Mail (25, 465, 587, 993, 995, 4190), DNS (53) and SSH stay open: Cloudflare Tunnel carries web traffic only."
            .to_owned(),
    );
    Ok(TunnelOnlyView {
        enabled,
        can_enable: blockers.is_empty(),
        blockers,
        unrouted,
        will_close: vec![
            "80/tcp (HTTP)".to_owned(),
            "443/tcp (HTTPS — sites, the panel and webmail directly)".to_owned(),
            "3080/tcp, 11000-11999/tcp (panel fallback port, code editor sessions) — only if you include them".to_owned(),
        ],
        will_keep: vec![
            "SSH".to_owned(),
            "mail (25, 465, 587, 993, 995, 4190)".to_owned(),
            "DNS (53)".to_owned(),
            "FTP/SFTP as set in Firewall".to_owned(),
        ],
        panel_routed,
        warnings,
    })
}

/// Switch tunnel-only mode.
pub async fn set_tunnel_only(
    db: &PgPool,
    http: &reqwest::Client,
    enabled: bool,
    include_panel: bool,
) -> Result<TunnelOnlyView, AppError> {
    let _guard = CHANGE_LOCK.lock().await;
    let row = require_tunnel(db).await?;
    if enabled {
        let view = tunnel_only_view(db, http).await?;
        if !view.can_enable && !row.tunnel_only {
            return Err(AppError::Validation(format!(
                "Tunnel-only mode cannot be turned on: {}",
                view.blockers.join(" ")
            )));
        }
        if include_panel && !view.panel_routed {
            return Err(AppError::Validation(
                "Route the panel host through the tunnel before closing the panel ports — otherwise you lock yourself out.".to_owned(),
            ));
        }
        helper(&["firewall", "web", "close"], None, Duration::from_secs(60)).await?;
        if include_panel {
            helper(
                &["firewall", "panel", "close"],
                None,
                Duration::from_secs(60),
            )
            .await?;
        } else if row.tunnel_only_panel {
            helper(
                &["firewall", "panel", "open"],
                None,
                Duration::from_secs(60),
            )
            .await?;
        }
    } else {
        helper(&["firewall", "web", "open"], None, Duration::from_secs(60)).await?;
        helper(
            &["firewall", "panel", "open"],
            None,
            Duration::from_secs(60),
        )
        .await?;
    }
    sqlx::query(
        "UPDATE cf_tunnels SET tunnel_only = $1, tunnel_only_panel = $2, updated_at = NOW()",
    )
    .bind(enabled)
    .bind(enabled && include_panel)
    .execute(db)
    .await?;
    tunnel_only_view(db, http).await
}

// ---------------------------------------------------------------------------
// Real visitor IPs: the web server's trusted proxy list
// ---------------------------------------------------------------------------

/// The list the helper last applied (`/etc/amira-cloudflared/real-ip.list`,
/// world-readable, written by the helper).
pub const REAL_IP_STATE: &str = "/etc/amira-cloudflared/real-ip.list";

/// Whether nginx trusts exactly what the panel would apply.
pub async fn real_ip_applied() -> bool {
    let mut want = real_ip::web_server_trusted(&real_ip::current());
    let have = tokio::fs::read_to_string(REAL_IP_STATE)
        .await
        .unwrap_or_default();
    let mut have: Vec<String> = have
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect();
    have.sort();
    want.sort();
    have == want
}

/// Write the trusted list to nginx (only when it changed).
pub async fn apply_real_ip(db: &PgPool) -> Result<(), AppError> {
    let trust = real_ip::reload(db).await;
    // MiraServe: the trusted proxies are part of its own configuration,
    // written from the same list.
    if crate::services::webserver::is_miraserve() {
        let _ = trust;
        return crate::services::webserver::miraserve::reload().await;
    }
    if real_ip_applied().await {
        return Ok(());
    }
    let list = real_ip::web_server_trusted(&trust).join("\n");
    helper(
        &["real-ip"],
        Some(&format!("{list}\n")),
        Duration::from_secs(60),
    )
    .await
    .map(|_| ())
}

/// Write nginx's trusted proxy list now, whatever was applied before (a
/// switch to Nginx: the file may be older than the panel's state).
pub async fn write_real_ip_nginx(db: &PgPool) -> Result<(), AppError> {
    let trust = real_ip::reload(db).await;
    let list = real_ip::web_server_trusted(&trust).join("\n");
    helper(&["real-ip"], Some(&format!("{list}\n")), Duration::from_secs(60)).await.map(|_| ())
}

/// `tasks::cloudflare_task`, daily: refresh Cloudflare's ranges, then nginx.
pub async fn refresh_ranges(db: &PgPool, http: &reqwest::Client) -> Result<bool, String> {
    let fetched = real_ip::fetch_published(http).await?;
    let changed = real_ip::stored_ranges(db)
        .await
        .is_none_or(|s| s.v4 != fetched.v4 || s.v6 != fetched.v6);
    let json = serde_json::to_string(&fetched).map_err(|e| e.to_string())?;
    real_ip::put_setting(db, real_ip::SETTING_RANGES, &json)
        .await
        .map_err(|e| e.to_string())?;
    apply_real_ip(db).await.map_err(|e| e.to_string())?;
    // Sites in origin lockdown allow exactly these ranges.
    if let Err(e) = crate::services::cloudflare_protection::refresh_origin_conf().await {
        tracing::warn!(error = %e, "Cloudflare lockdown ranges not updated");
    }
    // MiraServe's exempt list holds Cloudflare's ranges.
    if changed {
        crate::services::web_guard::exempt_inputs_changed().await;
    }
    Ok(changed)
}

// ---------------------------------------------------------------------------
// Background upkeep (tasks::cloudflare_task)
// ---------------------------------------------------------------------------

/// Routes of sites that no longer exist: remove their rule and the DNS the
/// panel created (the rows lost their domain via ON DELETE SET NULL).
///
/// Amira Solo has no Security Checkup framework, so amira-api's
/// `network.tunnel_connector` / `network.tunnel_origin_exposed` checks are
/// not ported; the tunnel status (`local_ready`, `service_active`) and the
/// tunnel-only preview cover the same ground on the Zero Trust page.
pub async fn cleanup_orphans(
    db: &PgPool,
    http: &reqwest::Client,
    key: &[u8; 32],
) -> Result<usize, AppError> {
    let orphans: Vec<RouteRow> =
        sqlx::query_as("SELECT * FROM cf_tunnel_routes WHERE kind = 'site' AND domain_id IS NULL")
            .fetch_all(db)
            .await?;
    if orphans.is_empty() {
        return Ok(0);
    }
    let Some(tok) = zt::admin_token(db, key).await? else {
        return Ok(0);
    };
    let mut n = 0;
    for r in orphans {
        // The site is gone: the records the route replaced (its A record to
        // this server's public address) must not come back. "Put back" is
        // for a route switched off on a site that stays; here it published
        // an untracked, unproxied A record — the home IP of a tunnel-only
        // server — for a deleted site.
        if let Err(e) = sqlx::query("UPDATE cf_tunnel_routes SET replaced_records = '[]'::jsonb WHERE id = $1")
            .bind(r.id)
            .execute(db)
            .await
        {
            tracing::warn!(hostname = %r.hostname, error = %e, "Could not clear the records to put back for a deleted site");
            continue;
        }
        let req = RouteRequest {
            hostname: r.hostname.clone(),
            enabled: false,
            origin: None,
            replace_records: false,
            service: None,
        };
        match apply(db, http, &[], &tok, &req).await {
            Ok((_, notes)) => {
                tracing::info!(hostname = %r.hostname, notes = ?notes, "Removed the tunnel route of a deleted site");
                n += 1;
            }
            Err(e) => {
                tracing::warn!(hostname = %r.hostname, error = %e, "Could not remove the tunnel route of a deleted site")
            }
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(host: &str, service: &str, sni: Option<&str>) -> RouteRow {
        let k = Known {
            hostname: host.to_owned(),
            kind: RouteKind::Site,
            domain_id: None,
            owner: None,
            ssl: true,
        };
        new_route(&k, service.to_owned(), sni.map(str::to_owned))
    }

    fn rec(t: &str, content: &str) -> DnsRec {
        DnsRec {
            id: format!("id-{content}"),
            record_type: t.to_owned(),
            name: "x".to_owned(),
            content: content.to_owned(),
            proxied: false,
            ttl: 1,
        }
    }

    #[test]
    fn rules_carry_sni_only_for_https() {
        let r = rule_for(&route(
            "shop.example.com",
            WEB_HTTPS,
            Some("shop.example.com"),
        ));
        assert_eq!(r["service"], "https://127.0.0.1:443");
        assert_eq!(r["originRequest"]["originServerName"], "shop.example.com");
        assert_eq!(r["originRequest"]["noTLSVerify"], true);
        let r = rule_for(&route("plain.example.com", WEB_HTTP, None));
        assert!(r.get("originRequest").is_none());
    }

    #[test]
    fn merge_keeps_foreign_rules_and_catch_all() {
        let current = json!({
            "warp-routing": {"enabled": false},
            "ingress": [
                {"hostname": "*.other.com", "service": "http://localhost:9000"},
                {"hostname": "old.example.com", "service": "http://127.0.0.1:80"},
                {"hostname": "app.example.com", "path": "^/api", "service": "http://localhost:3000"},
                {"service": "http://localhost:8080"}
            ]
        });
        let managed: HashSet<String> =
            ["old.example.com".to_owned(), "shop.example.com".to_owned()].into();
        let cfg = merged_config(
            &current,
            &managed,
            vec![rule_for(&route(
                "shop.example.com",
                WEB_HTTPS,
                Some("shop.example.com"),
            ))],
        );
        let ingress = cfg["ingress"].as_array().unwrap();
        assert_eq!(
            ingress[0]["hostname"], "shop.example.com",
            "panel rules first"
        );
        assert_eq!(ingress[1]["hostname"], "*.other.com");
        assert_eq!(ingress[2]["hostname"], "app.example.com");
        assert_eq!(
            ingress.last().unwrap()["service"],
            "http://localhost:8080",
            "existing catch-all kept last"
        );
        assert!(
            !ingress.iter().any(|r| r["hostname"] == "old.example.com"),
            "removed managed rule is gone"
        );
        assert_eq!(cfg["warp-routing"]["enabled"], false);
        let fresh = merged_config(&json!({}), &HashSet::new(), Vec::new());
        assert_eq!(fresh["ingress"], json!([{"service": "http_status:404"}]));
        let u = unmanaged_rules(&current, &managed);
        assert_eq!(u.len(), 3, "{u:?}");
    }

    #[test]
    fn dns_classification() {
        let target = "abc.cfargotunnel.com";
        let ips = vec![
            "198.51.100.33".to_owned(),
            "2001:db8:2:e3c4::1".to_owned(),
        ];
        assert_eq!(classify_dns(&[], target, &ips), DnsState::Missing);
        assert_eq!(
            classify_dns(&[rec("TXT", "v=spf1")], target, &ips),
            DnsState::Missing
        );
        assert_eq!(
            classify_dns(&[rec("CNAME", "ABC.cfargotunnel.com.")], target, &ips),
            DnsState::Ok
        );
        assert_eq!(
            classify_dns(
                &[
                    rec("A", "198.51.100.33"),
                    rec("AAAA", "2001:db8:2:e3c4:0::1")
                ],
                target,
                &ips
            ),
            DnsState::PointsHere
        );
        assert_eq!(
            classify_dns(
                &[rec("A", "198.51.100.33"), rec("A", "1.2.3.4")],
                target,
                &ips
            ),
            DnsState::Conflict
        );
        assert_eq!(
            classify_dns(&[rec("CNAME", "elsewhere.example.net")], target, &ips),
            DnsState::Conflict
        );
        assert_eq!(
            classify_dns(&[rec("CNAME", "1dad4f43-ce54.cfargotunnel.com.")], target, &ips),
            DnsState::OtherTunnel
        );
        assert_eq!(
            classify_dns(
                &[rec("CNAME", "x.cfargotunnel.com"), rec("A", "1.2.3.4")],
                target,
                &ips
            ),
            DnsState::Conflict
        );
        assert_eq!(
            classify_dns(&[rec("A", "198.51.100.33")], target, &[]),
            DnsState::Conflict,
            "unknown server address: never replace"
        );
    }

    #[test]
    fn custom_services_must_be_loopback() {
        assert_eq!(
            validate_custom_service("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_custom_service("https://localhost:8443/").unwrap(),
            "https://localhost:8443"
        );
        assert_eq!(
            validate_custom_service("http://[::1]:3000").unwrap(),
            "http://[::1]:3000"
        );
        for bad in [
            "http://10.0.0.5:80",
            "http://example.com:80",
            "http://127.0.0.1",
            "ftp://127.0.0.1:21",
            "http://127.0.0.1:80/admin",
            "http://u:p@127.0.0.1:80",
            "ssh://localhost:22",
            "127.0.0.1:80",
        ] {
            assert!(validate_custom_service(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn origins() {
        let site = |ssl| Known {
            hostname: "s.example.com".into(),
            kind: RouteKind::Site,
            domain_id: None,
            owner: None,
            ssl,
        };
        assert_eq!(
            origin_for(&site(true), "auto"),
            (WEB_HTTPS.to_owned(), Some("s.example.com".to_owned()))
        );
        assert_eq!(
            origin_for(&site(false), "auto"),
            (WEB_HTTP.to_owned(), None)
        );
        assert_eq!(origin_for(&site(false), "https").0, WEB_HTTPS);
        assert_eq!(origin_for(&site(true), "http").0, WEB_HTTP);
        let panel = Known {
            hostname: "panel.example.com".into(),
            kind: RouteKind::Panel,
            domain_id: None,
            owner: None,
            ssl: false,
        };
        assert_eq!(
            origin_for(&panel, "auto").0,
            WEB_HTTPS,
            "the panel is always HTTPS on 443 by name"
        );
        let webmail = Known {
            hostname: "webmail.example.com".into(),
            kind: RouteKind::Webmail,
            domain_id: None,
            owner: None,
            ssl: false,
        };
        assert_eq!(
            origin_for(&webmail, "auto"),
            (WEB_HTTPS.to_owned(), Some("webmail.example.com".to_owned()))
        );
    }

    #[test]
    fn webmail_and_panel_hosts() {
        assert_eq!(
            webmail_host_from_url("https://webmail.example.com").as_deref(),
            Some("webmail.example.com")
        );
        assert_eq!(
            webmail_host_from_url("https://WebMail.Example.com/?_task=mail").as_deref(),
            Some("webmail.example.com")
        );
        assert_eq!(webmail_host_from_url(""), None);
        assert_eq!(
            webmail_host_from_url("https://203.0.113.5"),
            None,
            "an address is not a routable host"
        );
        assert_eq!(routable_host("localhost"), None);
        assert_eq!(routable_host("203.0.113.5"), None);
        assert_eq!(
            routable_host("Panel.Example.com.").as_deref(),
            Some("panel.example.com")
        );
    }

    #[test]
    fn connectors_group_by_client() {
        let conns: Vec<CfTunnelConn> = serde_json::from_value(json!([
            {"colo_name": "sin01", "id": "c1", "client_id": "k1", "client_version": "2026.10.0", "opened_at": "2026-10-10T10:00:00Z", "origin_ip": "203.0.113.9"},
            {"colo_name": "hkg01", "id": "c2", "client_id": "k1", "client_version": "2026.10.0", "opened_at": "2026-10-10T09:59:00Z", "origin_ip": "203.0.113.9"},
            {"colo_name": "sin02", "id": "c3", "client_id": "k2", "client_version": "2026.9.0", "opened_at": "2026-10-10T11:00:00Z", "origin_ip": "203.0.113.10", "is_pending_reconnect": false},
            {"colo_name": "sin03", "id": "c4", "client_id": "k3", "is_pending_reconnect": true}
        ]))
        .unwrap();
        let c = connectors(&conns);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].colos, vec!["sin01", "hkg01"]);
        assert_eq!(c[0].opened_at.as_deref(), Some("2026-10-10T09:59:00Z"));
        assert_eq!(c[1].version.as_deref(), Some("2026.9.0"));
    }

    #[test]
    fn tunnel_api_fixtures_parse() {
        // GET /accounts/{id}/cfd_tunnel (trimmed from Cloudflare's API reference).
        let list: Vec<CfTunnel> = zt::parse_envelope(200, r#"{"success":true,"errors":[],"messages":[],"result":[
            {"id":"f70ff985-a4ef-4643-bbbc-4a0ed4fc8415","account_tag":"699d98642c564d2e855e9661899b7252","created_at":"2026-10-10T12:00:00Z",
             "deleted_at":null,"name":"amira-panel","status":"healthy","tun_type":"cfd_tunnel","remote_config":true,
             "connections":[{"colo_name":"DFW","id":"1bedc50d-42b3-473c-b108-ff3d10c0d925","is_pending_reconnect":false,
               "origin_ip":"85.12.78.6","opened_at":"2026-10-10T12:01:00Z","client_id":"1bedc50d-42b3-473c-b108-ff3d10c0d925","client_version":"2026.10.0"}]}]}"#).unwrap();
        assert_eq!(list[0].status.as_deref(), Some("healthy"));
        assert_eq!(connectors(&list[0].connections)[0].colos, vec!["DFW"]);
        // GET .../token returns the token as a string result.
        let t: String = zt::parse_envelope(
            200,
            r#"{"success":true,"errors":[],"messages":[],"result":"eyJhIjoiYWJjIn0="}"#,
        )
        .unwrap();
        assert_eq!(t, "eyJhIjoiYWJjIn0=");
        // GET .../configurations
        let cfg: Value = zt::parse_envelope(200, r#"{"success":true,"errors":[],"result":{"tunnel_id":"f70f","version":3,"config":{"ingress":[{"hostname":"a.example.com","service":"https://127.0.0.1:443"},{"service":"http_status:404"}]},"source":"cloudflare"}}"#).unwrap();
        assert_eq!(cfg["config"]["ingress"][1]["service"], "http_status:404");
        // A DNS-only token on a tunnel endpoint (what the live check sees).
        let e = zt::parse_envelope::<Vec<CfTunnel>>(403, r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"messages":[],"result":null}"#).unwrap_err();
        assert!(e.is_permission());
    }

    #[test]
    fn versions_and_names() {
        assert_eq!(
            parse_version("cloudflared version 2026.10.0 (built 2026-10-05-1743 UTC)").as_deref(),
            Some("2026.10.0")
        );
        assert_eq!(parse_version("garbage"), None);
        assert!(validate_name("amira-panel_1.x").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("has space").is_err());
        assert!(validate_name(&"a".repeat(65)).is_err());
    }
}
